# procage-cli

The `procage` command: run a command in a sandbox from the shell (macOS
Seatbelt, Linux Landlock, seccomp and namespaces), see what was denied, and
check, explain and diff [procage](https://crates.io/crates/procage) sandbox
policies. For AI agents' tools, CI jobs and build scripts.

```sh
cargo install procage-cli

procage run --preset agent_workspace@4 --workspace . -- make test
procage check policy.json --target linux-t2
procage explain -p policy.json write ~/.ssh/config
procage diff old.json new.json
procage schema > policy.schema.json
```

- `run` runs a command in a cage, passes its exit status through, and
  shows what the cage denied with the narrowest change that would allow
  each denial (shown, never applied). `--receipt` and `--report` write
  JSON for scripts.
- `check` says whether a policy is valid and whether this host, or a
  named target, enforces it as written; each capability gap comes with
  the argument that accepts it and what would lift it.
- `explain` and `diff` answer from the lowered policy, as
  `Cage::explain` and `explain::diff` do.
- `lower` prints the Seatbelt profile or the Linux plan; `preset` lists
  the presets or prints one as a policy file.
- `schema` prints the policy format's JSON Schema (2020-12), also
  published at <https://hupe1980.github.io/procage/schema/policy.json>.

The command is a thin front end: every answer is the library's, and it
reads no configuration file and no environment variable. It is optional;
the library and its Python and Node.js packages never need it.

Exit codes, output formats and every option:
<https://hupe1980.github.io/procage/docs/cli/>, or `procage help COMMAND`.

Licensed under either of Apache License 2.0 or MIT, at your option.
