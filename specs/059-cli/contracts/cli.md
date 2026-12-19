# Contract: the `procage` command

Crate `procage-cli`, binary `procage` (`cargo install procage-cli`).
macOS and Linux. Arguments are read as OS strings; paths stay byte-exact.
The command reads no configuration file and no environment variable.

## Synopsis

```text
procage check   (POLICY | --preset NAME@V [--workspace DIR])
                [--target T] [--relax NAME]... [--accept CONSTRUCT]... [--json]
procage run     (-p POLICY | --preset NAME@V [--workspace DIR])
                [--grant NAME=PATH]... [--read PATH]... [--write PATH]...
                [--allow-host HOST]... [--relax NAME]... [--accept CONSTRUCT]...
                [--no-violations] [--receipt FILE] [--report FILE]
                [--quiet] [--dry-run] [-C DIR] -- COMMAND [ARG]...
procage explain (-p POLICY | --preset NAME@V [--workspace DIR])
                [--target T] [--grant NAME=PATH]... [--accept CONSTRUCT]...
                read|write|exec PATH [--json]
procage diff    OLD NEW [--target T]... [--accept CONSTRUCT]... [--json]
procage lower   (-p POLICY | --preset NAME@V [--workspace DIR])
                [--target T] [--accept CONSTRUCT]...
procage schema  [VERSION]
procage preset  [NAME@V [--workspace DIR]]
procage help [SUBCOMMAND] | procage SUBCOMMAND --help | procage --version
```

- `T` is `macos`, `linux-t1`, `linux-t2`, optionally with `:ABI` (the
  Landlock ABI; default 11, the newest the backend uses). Without
  `--target`, `check`, `explain` and `lower` use this host (probed);
  `diff` compares on `macos`, `linux-t1` and `linux-t2`.
- `NAME` for `--relax`: `leave-out-protect`, `leave-out-hide`,
  `no-unix-sockets`, `signals-same-user`, `no-loopback`, `waive:CLASS`
  (the names the bindings use). `CONSTRUCT` for `--accept`: a construct
  name of the lowering table (accepted as an approximation), or
  `spawn-snapshot` for every spawn-snapshot construct.
- `POLICY`: a file, or `-` for standard input (`check`, `diff` one side,
  `-p -`). At most 1 MiB is read.
- `NAME@V`: `minimal`, `agent_readonly`, `agent_workspace`, `build`, at a
  version (1–4). The version is required. The workspace presets require
  `--workspace DIR`; a relative `DIR` is resolved against the current
  directory and must exist.
- Flags may come in any order before `--` (`run`) or between operands.
  `--flag=value` and `--flag value` are both accepted.
- `--dry-run` prints the effective policy (the input plus what the flags
  add) as JSON on standard output and exits 0 without making a cage or
  running anything. It is the policy to move into a file. What `--relax`
  relaxes on a host is not in it: the receipt's digest is of the policy
  that ran, the effective one with those relaxations applied (listed under
  `relaxed` in the report).
- `-C DIR`: the command's working directory (default: the policy's
  `workdir`, as in the library).
- `--read PATH` / `--write PATH`: add a tree rule (`FsRule::tree`) on the
  absolute form of `PATH`.
- `--allow-host HOST`: adds an entry to the policy's proxy allowlist
  (`net.proxy`); a policy whose network is not the proxy is refused with
  the setting to add.

## Exit codes

| Subcommand | 0 | 1 | 2 | other |
|---|---|---|---|---|
| `run` | the command's own status passes through (0–255) | | | 125: procage could not start the command under the cage (usage, invalid policy, gap, refused spawn, unsafe report path); 126: not executable; 127: not found; 128 + N: ended by signal N |
| `check` | enforceable as written (or with the named relaxations and approximations) | gaps remain, or this host cannot cage | invalid document or usage | |
| `explain` | allowed | denied | error, or not modelled | |
| `diff` | no difference | differences | error, or no target comparable | |
| `lower`, `schema`, `preset`, `help` | done | | error | |

A command that itself exits 125–127 is indistinguishable by status; the
report's `started` field tells them apart.

**Signals during `run`.** The first `SIGINT`, `SIGTERM` or `SIGHUP`
procage receives is passed to the run's process group; a second one ends
the run at once. When the command exits, every process left in the run is
ended. If procage ended the run, it exits 128 + the first signal's
number; otherwise the command's status passes through.

## JSON output

Every document has `"version": 1` (the output format's own version).
Readers ignore fields they do not know; new fields may be added in a
minor release, a removed or changed field bumps the version. Paths that
are not UTF-8 are written as arrays of byte values, as the policy format
writes them.

`check --json`:

```json
{
  "version": 1,
  "target": "linux-t2:6",
  "host": false,
  "enforceable": false,
  "relaxed": [
    { "construct": "fs-protect", "subject": "/w/.git", "relaxation": "leave-out-protect",
      "lift": { "tier1": true, "tier1_with_snapshot": false, "landlock_abi": null } }
  ],
  "approximated": [],
  "gaps": [
    {
      "construct": "hd-secrets",
      "kind": "unsupported",
      "subject": null,
      "message": "…the library's one-line description…",
      "accept": ["--relax waive:secrets"],
      "lift": { "tier1": true, "tier1_with_snapshot": true, "landlock_abi": null }
    }
  ],
  "error": null
}
```

`kind` is `approximation`, `unsupported` or `unrepresentable`. `lift` is
`null` on macOS; it is the library's lift (`procage::policy::lift`):
`tier1_with_snapshot` says tier T1 enforces the construct only with
`--accept spawn-snapshot` (a hard-deny class under a writable tree is
enforced on T1 through the spawn snapshot). `approximated` lists, for an enforceable Linux policy,
what the plan enforces less exactly than written (`{"construct",
"note"}`, accepted with `--accept`). A host that cannot cage (already sandboxed, a profile
over its limits): `enforceable: false`, no gaps, `error: {"message",
"hint"}`, exit 1. An invalid document: `{"version":1,"error":{"kind":
"invalid","message":"…","hint":null}}` and exit 2.

`explain --json`:

```json
{
  "version": 1,
  "op": "write",
  "path": "/w/.git/hooks/pre-commit",
  "target": "macos",
  "decision": "denied",
  "by": { "kind": "hard-deny", "class": "trust-handoff" },
  "caveat": null,
  "remedy": {
    "changes": [ { "waive": "trust-handoff" } ],
    "accept": []
  }
}
```

The path is made absolute against the working directory. On the host,
its longest existing part is resolved (links, `..`), and a path whose
directory does not exist yet is answered for its form, with a `note:`
line; with `--target` it is asked as written and, if the target matches
another form, asked again in that form, with a `note:` line.

`decision`: `allowed`, `denied`, `not-modelled`. `by.kind`: `rule` (with
`rule`, the policy's rule), `grant` (`name`), `hard-deny` (`class`),
`base` (`base`), `layer`, `setting` (`name`), `unhandled`, `default`,
`none`. A change is `{"add": RULE}`, `{"remove": RULE}` or
`{"waive": CLASS}`, rules in the policy format.

`diff --json`:

```json
{
  "version": 1,
  "targets": [
    { "target": "macos", "compared": true, "error": null,
      "entries": [ { "direction": "loosens", "ops": ["write"], "paths": {"subpath": "/w"},
                     "by": { "kind": "rule", "rule": {"access":"write","target":{"subpath":"/w"}} } } ],
      "settings": ["network"] }
  ]
}
```

`direction`: `loosens` (NEW allows more) or `tightens`. `ops` lists the
modelled operations and the plan's own operation names. `paths` is
`"every"` or one of `literal`, `subpath`, `regex`, `ancestors`, `grant`,
`class`, `glob`, `other`.

Run report (`--report FILE`):

```json
{
  "version": 1,
  "started": true,
  "exit": { "code": 3, "signal": null },
  "ended_by_signal": null,
  "added": [ { "flag": "--write", "value": "/tmp/out" } ],
  "relaxed": [],
  "policy_writable_by_child": false,
  "coverage": "denials are reported",
  "violations": [
    {
      "process": "sh", "pid": 812, "operation": "file-write-create", "kind": "write",
      "target": "/home/a/out", "denied_by": "not granted by the policy", "repeats": 1,
      "suggestion": { "text": "allow writing /home/a/out", "weakens": false }
    }
  ],
  "error": null,
  "receipt": { "…": "the library's receipt, unchanged" }
}
```

A run that did not start has `started: false`, `exit: null`,
`receipt: null` and `error: {"message", "hint"}`.

## Human output (diagnostic, not stable)

`run` prints its summary to standard error after the command exits,
unless `--quiet`: the enforcement state (as written, or the
approximations and relaxations), the additions made by flags, each
violation with its suggestion (`[weakens]` marked), and the coverage of
the violation record. Every error prints the library's message and, on
a line of its own, its `hint`. Text that is not the command's own (paths,
process names, operations) is escaped: control characters as `\xNN`.

## Files

- `--receipt FILE`, `--report FILE`: created or truncated with mode 0600
  before the command starts, opened without following a link, refused if
  not a regular file, kept closed to the child, written after the run
  ends. A path the cage lets the child write is refused (exit 125).
- Policies over 1 MiB are refused.

## The policy JSON Schema

- `crates/procage-cli/schema/policy-v2.json`: version 2.
  `crates/procage-cli/schema/policy.json`: accepts any version the reader
  accepts (`oneOf` of `$ref`s). JSON Schema 2020-12. Each `$id` is the
  stable address on the documentation site
  (`https://hupe1980.github.io/procage/schema/…`), where
  `site/static/schema/` serves identical copies.
- The command embeds them at build time; `procage schema` prints
  `policy.json` with every version schema bundled under `$defs`.
- A policy may carry `"$schema": "<address>"`; the reader ignores it, the
  writer omits it (spec 055).
- Tests: presets (all versions), the reference policies and fixtures
  validate; invalid fixtures fail in both the schema and the reader; the
  schema's properties are exactly the keys the writer emits; every
  version the reader accepts has a schema. The validator is a
  dev-dependency.
