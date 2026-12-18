+++
title = "Hard-deny classes"
description = "The thirteen hard-deny classes procage emits last in every policy (secrets, trust handoff, persistence, privilege, process access, terminal injection and more), how to waive one by name, and how Linux tiers enforce them."
weight = 40

[extra]
group = "Policies"
nav = "Hard-deny classes"
+++

Every policy carries a **hard-deny tier**: operations a caged child should never perform, whatever else the policy allows, such as reading SSH keys, planting a git hook or registering a launch agent. On macOS it is emitted last in the profile, so no allow rule overrides it. A class can be removed only by naming it in `Policy::waive`, and every waiver is listed in the plan and the [receipt](@/docs/receipts.md).

```rust
use procage::policy::{presets, AbsPath, HardDenyClass};

let workspace = AbsPath::new("/path/to/repo")?;
let mut policy = presets::agent_workspace::v4(&workspace);
// `git init`, `git clone` and `git worktree add` write git's control files:
// allow exactly that class.
policy.waive.insert(HardDenyClass::TrustHandoff);
```

## The classes

| Class (name) | Denies | Platforms |
|---|---|---|
| `fcntl-modify` | `fcntl` commands that modify a file through a read-only descriptor | macOS |
| `privilege` | setuid and setgid writes and execution; on Linux `no_new_privs`, always set | macOS, Linux |
| `service-handoff` | Handing work to unsandboxed services: Launch Services, Apple events, the pasteboard, XPC service lookups (macOS); the D-Bus buses and the systemd service managers' sockets, so no `systemd-run --user` (Linux) | macOS, Linux |
| `process-access` | Other processes' task ports, information, arguments and environment (`kern.procargs*` sysctls), and signals to them; the run's own processes stay readable. On Linux `ptrace`, `process_vm_*`, `pidfd_getfd`, `kcmp` | macOS, Linux |
| `rename-anchors` | Renaming a writable root or an ancestor of a protected or hidden path | macOS, Linux |
| `terminal-injection` | Pushing keystrokes into a terminal (`TIOCSTI`, `TIOCLINUX`) | macOS, Linux |
| `kernel-surface` | io_uring, `bpf`, `perf_event_open`, `userfaultfd`, keyrings | Linux |
| `namespaces` | Creating or entering namespaces, mount system calls | Linux |
| `socket-families` | `AF_VSOCK` and `AF_NETLINK` sockets, which bypass socket and file filters | Linux |
| `secrets` | Reading and writing credentials and private data in every home | macOS, Linux |
| `trust-handoff` | Writing files an unsandboxed tool later runs or reads as configuration (list version 2, below); creating, rewriting, removing or renaming `.git` | macOS, Linux |
| `persistence` | Writing launch agents, launch daemons and login items (macOS); autostart entries, systemd units and cron directories (Linux) | macOS, Linux |
| `container-engines` | Connecting to a container engine's socket (Docker, Podman, containerd, BuildKit, Incus, LXD; on macOS Docker Desktop, Colima, OrbStack, Lima, Rancher Desktop, Podman machines), which would start a container with your files mounted | macOS, Linux |

Waive only the class a job needs, for example `HardDenyClass::ContainerEngines` for a build that runs containers.

On Linux, other processes' `/proc` entries are not a class: the base grants no `/proc`, and a rule or grant that reaches them (on `/`, `/proc`, or a link to them) is the approximation `proc-other-processes`, accepted by name. It exposes their arguments, not their environment (R-25).

## The data-driven classes

`secrets`, `trust-handoff` and `persistence` are lists of paths, case-folded on macOS:

- **secrets** (version 1), in every home: `.ssh`, `.aws`, `.gnupg`, `.kube`, `.netrc`, `.git-credentials`, `.pypirc`, `.docker/config.json`, `.cargo/credentials.toml`, `.config/gcloud`, `.config/gh`; on macOS also the Keychains, browser profiles, Cookies, Mail, Messages and Safari; on Linux also browser profiles, `.local/share/keyrings` and `.password-store`.
- **trust-handoff** (version 2, in releases after 0.8), in any directory: `.git/hooks`, `.git/config`, `.gitmodules`, `.gitconfig`, shell startup files (`.bashrc`, `.zshrc`, `.profile`, …), `.envrc`, `.npmrc`, `.cargo/config.toml`, editor and agent directories (`.vscode`, `.idea`, `.cursor`, `.claude`, `.codex`, `.mcp.json`) and the entries in the table below; in every home: `.cargo/bin`, `.local/bin`, `.ssh/config` and the home entries below. Objects, refs, the index, logs, `HEAD` and the working tree stay writable.
- **persistence** (version 1): `Library/LaunchAgents` and `Library/LaunchDaemons` in every home and system-wide, and login items (macOS); `.config/autostart`, systemd user units, `/etc/systemd/system`, `/etc/cron.d`, `/var/spool/cron` and `/etc/xdg/autostart` (Linux).

### Trust-handoff list version 2

A location joins the list only if a program people commonly run outside the sandbox reads it automatically on a routine action (opening the folder in an editor or agent, entering the directory in a shell, a git command), its documented format can start a program, and the tool does not ask again after the content changes. Each entry was checked against its tool's documentation on 2026-12-18; lists are frozen and never loosen.

| Entry | Tool | Source | Starts a program through |
|---|---|---|---|
| `.git` (as an entry) | git | gitrepository-layout | a `.git` file or link points git at a directory of any name |
| `.git/commondir`, `.git/config.worktree` | git | gitrepository-layout, git-config | `commondir` redirects `config` and `hooks`; `config.worktree` is read with `extensions.worktreeConfig` |
| `.git/modules`, `.git/worktrees` (and the git directories below them, as entries; their `config`, `config.worktree`, `commondir`, `hooks`) | git | gitrepository-layout | the configuration and hooks of submodules and linked worktrees |
| `.githooks` | git (`core.hooksPath`) | git-config | hook scripts, when the repository's configuration names the directory |
| `.husky` | husky 9 | typicode.github.io/husky | hook scripts (`core.hooksPath=.husky/_`) |
| `.pre-commit-config.yaml` | pre-commit 4.7 | pre-commit.com | `repo: local` hooks' `entry` |
| `.lefthook`, `.lefthook-local` | lefthook 2.3 | lefthook.dev/configuration | script runners |
| `lefthook.yml`, `lefthook.yaml`, `lefthook.json`, `lefthook.jsonc`, `lefthook.toml`, `.lefthook.yml`, `.lefthook.yaml`, `.lefthook.json`, `.lefthook.jsonc`, `.lefthook.toml`, `.config/lefthook.yml`, `.config/lefthook.yaml`, `.config/lefthook.json`, `.config/lefthook.jsonc`, `.config/lefthook.toml` | lefthook 2.3 | lefthook.dev/configuration | `run`, `script` |
| `lefthook-local.yml`, `lefthook-local.yaml`, `lefthook-local.json`, `lefthook-local.jsonc`, `lefthook-local.toml`, `.lefthook-local.yml`, `.lefthook-local.yaml`, `.lefthook-local.json`, `.lefthook-local.jsonc`, `.lefthook-local.toml`, `.config/lefthook-local.yml`, `.config/lefthook-local.yaml`, `.config/lefthook-local.json`, `.config/lefthook-local.jsonc`, `.config/lefthook-local.toml` | lefthook 2.3 | lefthook.dev/configuration | `run`, `script` |
| `.bash_login`, `.zlogin` | bash, zsh | the shells' manuals | login shells run the file |
| `.gemini` | Gemini CLI | geminicli.com/docs | `mcpServers.*.command`, hooks |
| `.opencode`, `opencode.json`, `opencode.jsonc` | opencode | opencode.ai/docs/config | local MCP `command`, plugins |
| `.zed` | Zed | zed.dev/docs | `lsp.*.binary.path`, `context_servers.*.command` |
| `.continue` | Continue | docs.continue.dev | MCP server `command` |
| `.aider.conf.yml` | aider | aider.chat/docs/config | `test-cmd`, `lint-cmd` |
| `.kiro` | Kiro | kiro.dev/docs | MCP `command`, hook `command` |
| `.roo` | Roo Code | Roo Code docs | MCP `command` (`.roo/mcp.json`) |
| `.amazonq` | Amazon Q Developer | docs.aws.amazon.com/amazonq | MCP `command` |
| `.windsurf`, `.devin` | Windsurf, Devin Desktop | docs.devin.ai/desktop | hook `command`, MCP `command` |
| `.github/hooks`, `.github/copilot` | GitHub Copilot | docs.github.com (hooks reference) | hook `command` |
| `.devcontainer`, `.devcontainer.json` | Dev Containers | containers.dev | `initializeCommand` (runs on the host) |
| home `.config/git` | git | git-config | the global configuration (`core.fsmonitor`, `core.hooksPath`, aliases) |
| home `.config/fish` | fish | fishshell.com/docs | `config.fish`, `conf.d` |
| home `.config/zed` | Zed | zed.dev/docs | as `.zed` |
| home `.config/opencode/opencode.json`, `.config/opencode/opencode.jsonc`, `.config/opencode/config.json`, `.config/opencode/plugin`, `.config/opencode/plugins` | opencode | opencode.ai/docs/config, /docs/plugins | local MCP `command`, plugins |
| home `.codeium/windsurf/hooks.json`, `.codeium/windsurf/mcp_config.json`, `.config/devin/config.json`, `.config/devin/mcp_config.json` | Windsurf, Devin Desktop | docs.devin.ai/desktop | hooks, MCP `command` |
| home `.config/husky` | husky 9 | husky source | `init.sh`, sourced before every hook |
| home `.copilot/hooks`, `.copilot/settings.json`, `.copilot/config.json`, `.copilot/mcp-config.json`, `.copilot/installed-plugins` | GitHub Copilot CLI | docs.github.com (hooks reference) | hooks, MCP `command`, plugins; `config.json` holds the trusted folders |

In the home, a tool's directory that also holds sessions, logs or packages (`~/.copilot`, `~/.config/opencode`) is named by the files and directories that start programs, so the link check before each spawn stays small; packages installed there (`node_modules`) are left to the harness like a workspace's.

Not on the list, by decision: instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`: text a model reads, which no file rule can tell from an edit), project build, test and package files (`package.json`, `Makefile`, `build.rs`: running them is running the project), workspace interpreters and packages (`.venv`, `node_modules`), and tools that ask again when the content changes (direnv, Neovim's `exrc`, Junie). `.envrc` stays from version 1, since lists never loosen.

What version 2 changes for git in a cage: status, diff, commit, fetch, checkout and rebase in an existing repository, its submodules and worktrees keep working. Creating repositories, worktrees or submodules (`git init`, `clone`, `worktree add`, `submodule update --init`) needs the class waived; `git worktree add` worked under version 1 and now needs the waiver too. Create worktrees before the run, outside the cage, and cage the run inside the worktree. A submodule branch or tag named `config`, `hooks`, `commondir` or `config.worktree` cannot be updated in a cage. `npm install` in a husky project succeeds, without hooks: husky's install reports that it cannot write `.git/config`; set `HUSKY=0` to skip it. A repository whose `core.hooksPath` names another directory: protect that directory in the policy.

| procage | trust-handoff list |
|---|---|
| up to 0.8 | version 1 |
| releases after 0.8 | version 2 |

On macOS homes are the directories under `/Users`; on Linux `/root`, every directory under `/home`, `$HOME`, and any you add with `procage::linux::CageOptionsExt::with_home`. The authoritative lists are the constants in `procage_policy::presets`.

## How Linux enforces them

Landlock cannot deny inside a tree it allows:

- Where **no rule** can reach a class's paths, Landlock's default deny enforces the class exactly.
- Where one can, **tier T1** masks the paths that exist at spawn (trust-handoff and persistence paths read-only, secrets unreadable) and pins every existing `.git` under writable trees. Paths created later are not covered: an approximation, accepted with `LowerOptions::accept_spawn_snapshot()`.
- On tier T1 the git structure is covered too: every `.git` directory under a writable tree, its `modules` and `worktrees` directories and the git directories below them are pinned, and their control files are read-only. A `.git` symbolic link cannot be covered by a mount (it is followed); the [handoff audit](@/docs/audits.md) reports its change.
- **Tier T2** refuses a policy whose write rule reaches a class, unless the class is waived. Every writable tree reaches `trust-handoff` (a `.git` may appear anywhere), and a write rule on `~/.config` reaches its home entries. Secrets reached only by read rules are hidden by granting the trees around them entry by entry (accepted the same way). A grant bound to a path that reaches a class path is refused at spawn.

## The socket classes

`service-handoff` (on Linux) and `container-engines` deny connecting to sockets under every network setting. On macOS a rule matches the socket a path resolves to, so links such as `/var/run/docker.sock` are covered. On Linux with the network off, proxy-only or `Network::Ip`, and no `ipc.unix_sockets`, seccomp refuses every Unix socket; from Landlock ABI 9, with any of these and `ipc.unix_sockets`, Landlock refuses connecting outside its paths, so no cover is needed. Otherwise the cage looks for the sockets when it is made and at each spawn, in the system locations and every runtime directory (`/run/user/*`, `$XDG_RUNTIME_DIR`, `procage::linux::CageOptionsExt::with_runtime_dir`):

- **Tier T1** covers each socket it finds and the classes' directories as a whole (`/run/dbus`, `/run/podman`, `/run/containerd`, the runtime directory's `systemd` and `podman`). A socket bound later elsewhere is not covered: an approximation, accepted with `LowerOptions::accept_spawn_snapshot()`.
- **Tier T2** cannot keep out one socket: while one exists, the cage is refused with a gap naming it, and a spawn is refused if one appeared later. `Cage::fit` answers the gap with `no_unix_sockets()` (the network becomes `Network::Ip`) or by waiving the class.
- An abstract D-Bus address is scoped out from Landlock ABI 6 (as is every abstract socket outside the cage); below ABI 6 it is a gap.

The lists (version 1; the authoritative constants are in `procage_policy::presets`):

| Class | Linux | macOS |
|---|---|---|
| `service-handoff` | `/run/dbus/system_bus_socket`, `/run/systemd/private`; in each runtime directory `bus` and `systemd/private`; directories `/run/dbus` and the runtime directory's `systemd`; abstract names starting `/tmp/dbus-` | the Mach services listed above |
| `container-engines` | `/run/docker.sock`, `/run/podman/podman.sock`, `/run/containerd/containerd.sock`, `/run/buildkit/buildkitd.sock`, `/var/lib/incus/unix.socket`, `/var/lib/lxd/unix.socket`, `/var/snap/lxd/common/lxd/unix.socket`; in each runtime directory `docker.sock`, `podman/podman.sock`, `containerd-rootless/api.sock`; directories `/run/podman`, `/run/containerd` and the runtime directory's `podman` | in every home `.docker/run/docker.sock`, `.colima/*/docker.sock`, `.colima/*/containerd.sock`, `.orbstack/run/docker.sock`, `.lima/*/sock/docker.sock`, `.rd/docker.sock`, `.local/share/containers/podman/machine/**/*.sock`; `/private/var/run/docker.sock` |

The paths are the default locations documented by D-Bus, systemd and the engines. Sockets at other paths, such as an engine named only by `DOCKER_HOST` or `CONTAINER_HOST`, are not covered: hide them in your policy.

## What remains the harness's job

The trust-handoff lists cover known locations. Anything else the child writes (build scripts, generated code, instruction files, a virtual environment) may later be run or trusted by an unsandboxed program: the harness must treat everything the sandbox wrote as untrusted (R-07). The [handoff audit](@/docs/audits.md) lists what a run created or changed, including git directories under any name (R-40). Run host git on caged output with `safe.bareRepository=explicit` and `core.fsmonitor` off.
