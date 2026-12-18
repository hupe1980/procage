# Contract: the `procage` command

Crate `procage-cli`, binary `procage` (`cargo install procage-cli`).
macOS and Linux. Arguments are read as OS strings; paths stay byte-exact.

## Synopsis

```text
procage check   POLICY [--target T] [--relax NAME]... [--accept CONSTRUCT]... [--json]
procage run     (-p POLICY | --preset NAME@V --workspace DIR)
                [--grant NAME=PATH]... [--read PATH]... [--write PATH]...
                [--allow-host HOST]... [--relax NAME]... [--accept CONSTRUCT]...
                [--no-violations] [--receipt FILE] [--report FILE]
                [--quiet] [--dry-run] [-C DIR] -- COMMAND [ARG]...
procage explain (-p POLICY | --preset NAME@V --workspace DIR)
                [--target T] [--grant NAME=PATH]... read|write|exec PATH [--json]
procage diff    OLD NEW [--target T]... [--json]
procage lower   (-p POLICY | --preset NAME@V --workspace DIR) --target T
procage schema  [--version N]
procage preset  [NAME@V --workspace DIR]
procage help [SUBCOMMAND] | --help | --version
```

- `T` is `macos`, `linux-t1`, `linux-t2` or `linux-t2:ABI` (Landlock ABI).
  Without `--target`, `check`, `explain` and `run` use this host (probed);
  `diff` compares on every target.
- `NAME` for `--relax`: `leave-out-protect`, `leave-out-hide`,
  `no-unix-sockets`, `signals-same-user`, `no-loopback`, `waive:CLASS`
  (the names the bindings use). `CONSTRUCT` for `--accept`: a construct
  name from the lowering table, accepted as approximated.
- `-` as `POLICY` reads standard input (`check`, `diff` one side).
- `--dry-run` prints the effective policy as JSON and exits 0 without
  running anything.
- `-C DIR`: the command's working directory (default: the preset's
  workspace, else the current directory).
- `--allow-host` needs a policy whose network setting is the proxy; the
  allowlist goes to the run's proxy.

## Exit codes

| Subcommand | 0 | 1 | 2 | other |
|---|---|---|---|---|
| `run` | the command's own status passes through (0–255) | | | 125: procage could not start the command under the cage (usage, invalid policy, gap, refused spawn, unsafe report path); 126: not executable; 127: not found; 128 + N: ended by signal N |
| `check` | enforceable as written (or with the named relaxations) | gaps remain | invalid document or usage | |
| `explain` | allowed | denied | error, or not modelled | |
| `diff` | no difference | differences | error | |
| `lower`, `schema`, `preset` | done | | error | |

A command that itself exits 125–127 is indistinguishable by status; the
report's `started` field tells them apart.

## JSON output

Every document has `"version": 1` (the output format's own version).
Readers ignore fields they do not know; new fields may be added in a
minor release, a removed or changed field bumps the version.

`check --json`:

```json
{
  "version": 1,
  "target": "linux-t2:6",
  "enforceable": false,
  "relaxed": [],
  "gaps": [
    {
      "construct": "fs-protect",
      "kind": "unsupported",
      "subject": "/w/.git",
      "accept": ["--relax leave-out-protect"],
      "lift": { "tier1": true, "landlock_abi": null }
    }
  ]
}
```

An invalid document: `{"version":1,"error":{"kind":"invalid","message":"…","line":3,"column":5}}` and exit 2.

`explain --json`: `{"version":1,"op":"write","path":"…","target":"macos","decision":"denied","by":{"kind":"hard-deny","class":"trust-handoff"},"remedy":["--relax waive:trust-handoff"],"caveat":null}`.

`diff --json`: `{"version":1,"entries":[{"target":"macos","direction":"b-allows","ops":["write"],"paths":["…"],"by":"…"}]}`.

Run report (`--report FILE`):

```json
{
  "version": 1,
  "started": true,
  "exit": { "code": 3, "signal": null },
  "added": ["--write /tmp/out"],
  "policy_writable_by_child": false,
  "violations": [
    {
      "process": "sh", "pid": 812, "operation": "file-write-create",
      "target": "/home/a/out", "denied_by": "not-granted", "repeats": 1,
      "suggestion": { "text": "allow write on /home/a/out", "weakens": false }
    }
  ],
  "receipt": { "…": "the library's receipt, unchanged" }
}
```

Paths that are not UTF-8 are written as arrays of byte values, as the
policy format writes them.

## Human output (diagnostic, not stable)

`run` prints its summary to standard error after the command exits,
unless `--quiet`: the enforcement state (as written, or the
approximations and relaxations), the additions made by flags, each
violation with its suggestion (`[weakens]` marked), and the coverage of
the violation record. Text from the child is escaped (control characters
as `\xNN`).

## Files

- `--receipt FILE`, `--report FILE`: created or truncated with mode 0600
  before the command starts, opened without following a link, kept closed
  to the child, written after the run ends. A path that `explain` says the
  child may write is refused (exit 125).
- Policies over 1 MiB are refused.

## The policy JSON Schema

- `schema/policy-v1.json`: version 1. `schema/policy.json`: accepts any
  version the reader accepts (`oneOf` on `version`). JSON Schema 2020-12.
  Each `$id` is the stable address on the documentation site.
- The files live in the policy crate's tree (packaged with it, read by its
  tests); the command embeds them at build time.
- A policy may carry `"$schema": "<address>"`; the reader ignores it, the
  writer omits it.
- Tests: presets (all versions), fixtures and generated policies validate;
  invalid fixtures fail in both the schema and the reader; every field of
  the format appears in the schema; every version the reader accepts has a
  schema. The validator is a dev-dependency.
- What only constructors check (path canonical form, glob syntax, name
  rules) is approximated in the schema by patterns where it is exact, and
  otherwise left to the reader, which is the authority.
