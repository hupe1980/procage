+++
title = "Command line"
description = "The procage command: run a command in a sandbox and see what was denied, check a policy against a host, explain a path, diff policies, print the JSON Schema."
weight = 82

[extra]
seo_title = "procage CLI: run commands in a sandbox from the shell"
group = "Guides"
nav = "Command line"
+++

`procage` is a thin front end to the library: every answer it prints is the library's. It is optional; the library and the Python and Node.js packages never use it.

```sh
brew install hupe1980/tap/procage        # macOS (Apple silicon) and Linux
cargo install procage --features cli     # or from source
```

It reads no configuration file and no environment variable, so a command line means the same thing on every machine.

| Command | What it does | Exit status |
|---|---|---|
| `procage run` | Runs a command in a cage, passes its status through, shows what was denied | the command's; 125, 126, 127 |
| `procage check` | Is a policy valid, and can this host (or a target) enforce it? | 0 yes, 1 gaps, 2 invalid |
| `procage explain` | Why a path is allowed or denied, and the edit that changes it | 0 allowed, 1 denied, 2 error or not modelled |
| `procage diff` | What one policy allows that another does not, per target | 0 same, 1 differs, 2 error |
| `procage lower` | The Seatbelt profile or the Linux plan (diagnostic) | 0, 2 |
| `procage schema` | The policy format's JSON Schema | 0, 2 |
| `procage preset` | Lists the presets, or prints one as a policy file | 0, 2 |

`procage help COMMAND` prints each command's options and exit codes; the exit codes are stable.

## Run a command in a cage

```sh
procage run --preset agent_workspace --workspace . -- make test
procage run -p policy.json --write /tmp/out -- ./build.sh
```

The policy is a file (`-p FILE`, `-` for standard input) or a preset (`--preset NAME`). The command starts in `-C DIR`, else the policy's `workdir`, else the current directory. Its standard streams are yours and its exit status is `procage`'s. After it exits, a summary goes to standard error (`-q` silences it; `--no-violations` records none):

```text
procage: policy.json: exit status 3; enforced as written
procage: 2 denials; each suggestion is shown, never applied (the command chose what to attempt):
  sh (pid 65216) file-write-create /private/tmp/procage-demo.txt: not granted by the policy
    suggestion: allow writing /private/tmp/procage-demo.txt
  cat (pid 65217) file-read-data /Users/me/.ssh/known_hosts: denied by the secrets hard-deny class
```

Each denial names the rule that denied it and, where one exists, the narrowest change that would allow it on the next run ([`procage::suggest`](@/docs/violations.md)); a change that lifts a protection is marked `[weakens]`. Nothing is applied. Paths are printed with control characters escaped (`\x1b`), so a file name cannot rewrite your terminal. On macOS every denial is reported; on Linux, refused system calls (file denials there are not observable; see [violations](@/docs/violations.md)).

### Additions and consent

Flags add to the policy for one run, and the summary, the `--dry-run` output and the receipt's policy digest all include them:

- `--read PATH`, `--write PATH`: a tree the command may read, or read and write.
- `--allow-host HOST`: a host for the policy's [egress allowlist](@/docs/proxy.md) (only for a policy that already uses the proxy).
- `--grant NAME=PATH`: binds a grant the policy declares.

Nothing is weakened unless you name it, as with [`Cage::fit`](@/docs/fitting.md):

- `--relax NAME`: `leave-out-protect`, `leave-out-hide`, `no-unix-sockets`, `signals-same-user`, `no-loopback`, `no-data-limit`, `no-run-memory-limit`, or `waive:CLASS` for a [hard-deny class](@/docs/hard-deny.md).
- `--accept CONSTRUCT`: an approximation by construct name, or `spawn-snapshot` for every construct Linux tier T1 enforces through its mount snapshot.

`--cgroup DIR` (Linux) weakens nothing: it names your cgroup v2 directory for the runs' own, which `limits.run_memory_bytes` [needs](@/docs/linux.md#memory-limit-for-the-run). `procage check` and `procage explain` take it too.

`--profile-cache DIR` (macOS) keeps compiled policies in `DIR`, so that later runs skip the compile (about 8 ms). `DIR` must be yours alone: [who can write it decides what your runs may do](@/docs/macos.md#profile-cache). `procage check` and `procage explain` take it too.

When the host cannot enforce the policy, nothing runs: `procage` exits 125 and lists each gap with the argument that would accept it. `--dry-run` prints the effective policy as JSON and runs nothing.

### Exit status

| Status | Meaning |
|---|---|
| 0–255 | the command's own status |
| 128+N | the command was ended by signal N, or procage ended the run after receiving signal N |
| 125 | procage could not start the command: a usage error, an invalid policy, a capability gap, an unsafe report path |
| 126 | the program cannot be executed (not executable, or the policy does not let the command execute it) |
| 127 | the program was not found |

### Signals

The first `SIGINT`, `SIGTERM` or `SIGHUP` is passed to the command's process group; a second one ends the run at once. When the command exits, every process left in the run is ended, as when the library's `Child` is dropped. The receipt and report are written in both cases.

### Receipts and reports

`--receipt FILE` writes the run's [receipt](@/docs/receipts.md) (policy digest, backend and tier, what was accepted). `--report FILE` writes one JSON document for scripts: the exit status, what the flags added, what was relaxed, the denials with their suggestions, and the receipt. Its `version` and that of every `--json` output follow the [stability rules](@/docs/stability.md): new fields may appear.

```sh
if ! procage run -q --report report.json -p policy.json -- ./step.sh; then
  jq '.violations[] | .target' report.json
fi
```

A report or receipt path the cage lets the command write is refused (the command could plant a link there). The file is opened before the command starts, without following a link, with mode 0600. `procage` also warns when the command may write its own policy file.

## Check a policy

```sh
procage check policy.json                    # this host, as run would build the cage
procage check policy.json --target linux-t2  # another target, without running anything
```

```text
policy.json: not enforceable as written on linux-t2:11: 1 capability gap(s)
  - hd-trust-handoff on Linux T2 (Landlock ABI 11): not supported: a write rule reaches the class's names, and tier T2 (Landlock without namespaces) cannot deny inside a writable tree. …
      accept: --relax waive:trust-handoff
      lift: tier T1 (user namespaces) with --accept spawn-snapshot would enforce it
```

`--target` takes `macos`, `linux-t1` or `linux-t2`, optionally with a Landlock ABI (`linux-t2:6`; default 11, the newest the backend uses). An invalid document exits 2 with the place of the error; `--json` prints one document for tools.

## Explain a path

```sh
procage explain -p policy.json write ~/.ssh/config
```

```text
write /Users/me/.ssh/config: denied on macos
  by: the trust-handoff hard-deny class
  to allow it, change the policy (all of these):
    - add to "waive": "trust-handoff" (weakens a hard deny)
    - add to "waive": "secrets" (weakens a hard deny)
    - add to "fs": {"access":"write","target":{"literal":"/Users/me/.ssh/config"}} (for one run: --write /Users/me/.ssh/config)
```

The answer is [`Cage::explain`](@/docs/explain.md)'s: the rule that decides, any caveat, and the narrowest change, said as a policy edit. On the host the path is resolved as a spawn would; with `--target` it is asked as written, in the form the target matches.

## Diff two policies

```sh
procage diff old.json new.json
```

Lists, per target, what the new policy allows that the old one does not and the reverse. Without `--target` it compares macOS, Linux T1 and Linux T2, and lists a target where either policy does not lower as not compared.

## Edit with a schema

`procage schema` prints the JSON Schema (draft 2020-12) of the policy format, with each format version's schema bundled, so it validates offline. The same files are published here:

- [`/schema/policy.json`](https://hupe1980.github.io/procage/schema/policy.json): every format version this release reads.
- [`/schema/policy-v2.json`](https://hupe1980.github.io/procage/schema/policy-v2.json): format version 2.

Name it in a policy file and editors that speak JSON Schema complete and check it; the library's reader ignores the key:

```json
{
  "$schema": "https://hupe1980.github.io/procage/schema/policy.json",
  "version": 2
}
```

The schema is editor support; `procage check` is the authority on what a policy is.

## Start from a preset

```sh
procage preset                                          # the presets
procage preset agent_workspace --workspace . > policy.json
```

The printed policy is the preset as data; edit it and run it with `-p`. See [presets](@/docs/presets.md).
