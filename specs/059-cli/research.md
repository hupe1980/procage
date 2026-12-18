# Research: the `procage` command and the policy JSON Schema

Date: 2026-12-18. Host: macOS 27.2 (arm64), Rust 1.100.1; Linux lanes in
Docker (`rust:1.99`, tier T1 and T2).

## R1. How comparable tools shape their command line

| Tool | Shape | Settings | Exit status |
|---|---|---|---|
| `sandbox-exec` (macOS, deprecated) | `sandbox-exec -f profile.sb CMD…` | an SBPL file or `-p` string | the command's (it execs it) |
| bubblewrap | `bwrap [OPTIONS…] CMD…`, one flag per mount | flags only | the command's; 1 for its own errors |
| firejail | `firejail [--profile=…] CMD`, profiles in `/etc/firejail` | profile files, user overrides | the command's |
| Anthropic sandbox-runtime | `srt "CMD"` | `~/.srt-settings.json` by default, `--settings FILE` | the command's |
| `codex sandbox` | `codex sandbox macos\|linux [--full-auto] -- CMD` | the agent's config | the command's |
| nono | `nono run --allow DIR --read DIR … -- CMD`, `--profile NAME`, `--dry-run` | profiles, flags | the command's; 1 for its own errors |
| GNU `env`, `timeout`, `nohup` | wrapper | — | 125 wrapper failed, 126 not executable, 127 not found; `timeout` 124 |

Decisions taken from this:

- **Shape**: `procage run [flags] -- CMD…`, as nono and `codex sandbox`;
  the policy from a file (`-p`) or a frozen preset; flags only add to it
  and are listed. `--dry-run` as nono.
- **No settings file by default** (unlike `srt`): a file found in the home
  directory changes what a run allows without appearing on the command
  line; spec FR-016 rules it out.
- **Exit codes** as GNU `env`/`timeout` (125/126/127) plus
  `diff`-style 0/1/2 for the analysis commands. bwrap and nono's
  "1 for our own error" cannot be told apart from a command that exits 1.

Sources: the tools' READMEs and help as of 2026-12
([sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime),
[nono-cli](https://docs.rs/crate/nono-cli/0.9.0/source/README.md)),
GNU coreutils' manual for `env` and `timeout`.

## R2. Argument parsing: standard library

Grammar: seven subcommands, about twenty flags, repeated flags, `--`
before the command, positional operands. A hand-written parser over
`std::env::args_os()` keeps every path byte-exact (`OsString`), costs
about 250 lines including errors that name the flag, and its help text is
written by hand and pinned by golden tests. clap (with `derive`) would add
about ten crates; lexopt one crate for ~100 saved lines. Neither is worth a
crate in a security tool's graph (the spec's decision, confirmed).

## R3. The schema validator for the tests (dev-dependency)

| Crate | 2020-12 | Default dependency weight | Notes |
|---|---|---|---|
| `boon` 0.6.1 | full (JSON-Schema-Test-Suite, Bowtie badge) | about 45 crates: `regex`, `fluent-uri`, `url` with `idna` and the `icu` family, `ahash`, `appendlist`; no network, no build-time code generation beyond derives | MIT OR Apache-2.0; resources registered in-memory |
| `jsonschema` 0.66.1 | full (Bowtie) | default features pull `reqwest` + `rustls` + `aws-lc-rs`; `default-features = false` still ~40 crates | MIT; faster, irrelevant for ~100 documents |

**Decision: `boon`, dev-dependency of `procage-cli` only.** Value: the
two-way schema tests (FR-014) need a validator that implements 2020-12
exactly, including `$ref` to an embedded resource; writing one is out of
scope. Maturity: passes the official suite without the optional tests,
releases since 2023, used by other schema tools. Weight: no network
code, no build script; about 45 crates, most of them the `icu`/`idna` and
`regex` families that `url` and pattern support bring, none in the
published graph
(checked by `cargo tree -e normal -p procage-cli`). `cargo deny` accepts
its licenses (MIT, Apache-2.0, Unicode-3.0 for `idna`'s data).

## R4. Passing signals on: why the command needs `unsafe`

- The standard library has no way to wait for a signal, and
  `std::os::unix::process::ChildExt::send_signal` is unstable (feature
  `unix_send_signal`, issue 141975): compiling it on Rust 1.100.1 fails
  with E0658 (tried 2026-12-18).
- `signal-hook` would make receiving safe but not sending, and adds two
  crates.
- First design, measured and dropped: block `SIGINT`, `SIGTERM`,
  `SIGHUP` with `pthread_sigmask` and receive them with `sigwait` on a
  thread. The blocked mask is inherited across `fork` and `exec`, and
  the library's spawn does not reset it, so the caged command could not
  be interrupted: `procage run -- sh -c 'kill -TERM $$; echo alive'`
  printed `alive` and exited 0, where the plain command exits 143.
- **Decision**: a `sys` module in `procage-cli` with the `unsafe` calls
  behind safe functions: `sigaction` installs, for the three signals, a
  handler that only writes the signal number to a pipe
  (async-signal-safe; `SA_RESTART`); a thread reads the pipe; `kill`
  sends to the run's process group (`-pid`; the library starts every
  run's child as a process-group leader). No mask is blocked, and
  `exec` resets caught signals to their default, so the command starts
  with the signal state it has without procage (checked by a caged test
  in which the command's own `TERM` trap runs). The constitution names
  the module (2.5.0).
- A second signal ends the run (`Child::kill`), as a second Ctrl-C does
  in most runners; a command that handles `SIGINT` and exits keeps its
  own status.

## R5. Opening the report and receipt files

`OpenOptions` with `custom_flags(O_NOFOLLOW | O_NONBLOCK)`, mode `0600`,
`create` and `truncate`: a link at the path fails with `ELOOP`, a FIFO
does not block, and the file is checked to be regular (`fstat`) and set
to `0600` (`fchmod`) after the open. The standard library opens with
`O_CLOEXEC`, and the library passes only stdio to the child. `libc` is
named directly for the constant; it is already in the library's graph,
so the published graph does not change (amended FR-018).

Before opening, the command asks the cage itself, `Cage::explain_with(Op::Write,
path)`, whether the child may write the path (links resolved as a spawn
resolves them). Allowed, or not modelled, refuses the run (exit 125), so
neither the file nor its directory is one the child could replace.

## R6. Where the schema lives and how an editor finds it

- Files: `crates/procage-cli/schema/policy-v2.json` (format version 2)
  and `crates/procage-cli/schema/policy.json` (any version this build
  reads: `oneOf` of `$ref`s), JSON Schema 2020-12. They are packaged with
  the crate and embedded with `include_str!`.
- Addresses: `https://hupe1980.github.io/procage/schema/policy-v2.json`
  and `…/schema/policy.json` (`$id`), served from `site/static/schema/`;
  a test keeps those copies byte-identical to the crate's.
- `procage schema` prints `policy.json` **bundled**: the version schemas
  are embedded under `$defs`, each keeping its `$id`, which 2020-12
  defines as an embedded resource, so the printed document validates
  without network access. `procage schema 2` prints the version-2 file.
- What the schema cannot say exactly (a path's canonical form, glob
  syntax, Seatbelt operation names, syscall names) is a pattern where the
  pattern is exact (absolute: starts with `/`; grant names; ports
  1–65535) and otherwise left to the reader.

## R7. Error-to-exit mapping for `run`, measured

The library reports a program that cannot be executed from the child's
`exec` (std's close-on-exec error pipe) as `SpawnError::Io`: `ENOENT` for
a missing program, `EACCES` for a file without execute permission or a
program the policy does not let the child execute. The command maps
`NotFound` to 127, `PermissionDenied`/`ENOEXEC` to 126, any other spawn
or cage error to 125 (checked by the exit-code tests on every lane).

## R8. Overhead (SC-002)

Indicative, measured with the release build on the host above: see
`quickstart.md` for the numbers of the day.
