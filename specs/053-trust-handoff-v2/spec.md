# Feature Specification: Trust-handoff lists version 2 — redirected git metadata, hook managers and code-running tool configuration

**Feature Branch**: `053-trust-handoff-v2` (planning directory; commits land on `main`)

**Created**: 2026-12-18

**Status**: Implemented (2026-12-18)

**Input**: Trust handoff is a program outside the sandbox that later runs or follows what the sandbox wrote. Every policy denies writes to a frozen list of such locations (the `trust-handoff` hard-deny class, list version 1: `.git/config`, `.git/hooks`, `.gitmodules`, shell startup files, `.gitconfig`, `.npmrc`, cargo configuration, `.envrc`, `.mcp.json`, and the directories `.vscode`, `.idea`, `.claude`, `.codex`, `.cursor`), and `.git` directories cannot be removed or renamed. Public disclosures in 2026 against other agent sandboxes (Cloud Security Alliance research notes of July and September 2026; fixes in other sandbox runtimes and agent CLIs in the same months) escaped through locations that list does not name: a git directory that is not called `.git` and is reached through a `.git` file, hook managers whose scripts live in the working tree, and agent and editor configuration that starts programs. This change closes the classes that demonstrably run code on the host, detects what a path rule cannot express, and states what stays the harness's.

## Context

A path rule protects a name. Host git does not find its configuration by
name alone:

1. **Redirected git metadata.** Git follows a `.git` *file*
   (`gitdir: <path>`, written by `git init --separate-git-dir`, worktrees and
   submodules) or a `.git` symbolic link to a git directory of any name, and
   reads that directory's `config` and `hooks`. Inside `.git`, the
   `commondir` file names the directory whose `config` and `hooks` apply,
   `config.worktree` is read when the repository enables per-worktree
   configuration (sparse checkout does), and every submodule
   (`.git/modules/<name>/…`, nested) and linked worktree
   (`.git/worktrees/<name>/…`) has control files of its own. A child that
   writes `sub/.git` as a file pointing to `sub/.git-alt`, whose `config`
   sets `core.fsmonitor`, runs code the next time an editor's git
   integration runs `git status` in `sub` — outside every sandbox. Today
   procage denies `.git/config` and `.git/hooks` by name; none of these
   routes is named. Renaming a prepared directory to `.git` is a further
   route: a rename is checked at its source and destination names, not at
   the names of the files it carries (to be measured on macOS 27.2 and
   Linux T1).
2. **Repository-shaped directories.** Git also treats a directory that has
   git's layout (`HEAD`, `objects/`, `refs/`) as a bare repository when a
   command runs inside it, whatever its name. No name list can deny that
   layout without denying files called `HEAD` or `config` everywhere.
3. **Hook managers.** A repository whose hooks are installed by husky,
   lefthook or pre-commit runs, on every `git commit`, scripts or commands
   that live in the working tree (`.husky/`, `lefthook.yml`,
   `.pre-commit-config.yaml`); a repository whose `core.hooksPath` names
   `.githooks/` runs the hooks there. The child cannot write `.git/hooks`,
   but it can write what those hooks run.
4. **Agent, editor and development-environment configuration.** Since list
   version 1 was frozen, more tools load project configuration that starts
   programs on open: MCP server commands, hooks, plugins, language-server
   binary paths, lint and test commands, and a dev container's host-side
   `initializeCommand`.
5. **Home locations.** Git reads `~/.config/git/config` as its global
   configuration; fish reads `~/.config/fish`; bash and zsh login shells
   read `.bash_login` and `.zlogin`. None is listed.

Two neighbouring classes are not location problems and stay with the
harness: **instruction files** (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`,
`.cursorrules`, `.github/copilot-instructions.md`) are text a model reads —
prompt injection, which no file rule can tell from a legitimate edit; and
**workspace interpreters and packages** (`.venv/bin/python`, a `.pth` file in
site-packages, `node_modules/.bin`) are written by the package manager the
cage runs on purpose, and any of them runs code when the host's editor
starts the interpreter.

On Linux the class is applied as today: tier T1 makes the class paths that
exist at spawn read-only and pins every `.git` directory (an approximation
the caller accepts by name, because a path created later is not covered),
and tier T2 refuses a write rule that reaches the class unless the class is
waived.

## Clarifications

### Session 2026-12-18

Decided by the project's scope rule (best in class, no overengineering; an
external crate only where it brings real value); each answer gives its
reason.

- Q: Which candidates are denied? → A: A location joins the list only if
  (1) a program people commonly run outside the sandbox reads it
  automatically, from the project or the home, on a routine action that is
  not "run this project's code" — opening the folder in an editor or agent,
  entering the directory in a shell, a version-control command such as
  `status` or `commit`; (2) its documented format can start a program (a
  hook, a command, a server, a plugin, a binary path); and (3) the tool
  does not ask again after the content changes (direnv and Neovim's
  `exrc` trust by content hash; version 1 keeps `.envrc` because frozen
  lists never loosen). Reason: the user asked to deny only what
  demonstrably runs code on the host; every entry carries a stated source.
- Q: Build, test and package-manager files (`package.json` scripts,
  `Makefile`, `build.rs`, `.yarnrc.yml`)? → A: Not denied. Running a
  project's build runs the project's code by design; denying these would
  stop every agent that edits a project. They are the harness's (R-07).
- Q: Instruction files (`AGENTS.md` and its kin)? → A: Not denied: prompt
  injection, harness territory. Their content is text, not a program, and
  editing it is ordinary agent work. The threat model says so next to R-07.
- Q: Swapped interpreters (`.venv/bin/python`)? → A: Documented as the
  harness's. Denying the interpreter link alone is pointless: a `.pth`
  file in the same environment runs code on every interpreter start, and
  the cage installs packages there on purpose. The handoff audit already
  lists a retargeted interpreter link (a symbolic link the run changed); it
  does not try to judge package contents.
- Q: Redirected git metadata — deny or detect? → A: Deny where a name can
  hold it: no entry named `.git` may be created in any form (directory,
  file, symbolic link, or a rename into that name), extending the existing
  rule that `.git` cannot be removed or renamed; and inside every `.git`
  the control files `commondir` and `config.worktree`, and in every
  submodule and worktree git directory below it `config`,
  `config.worktree`, `commondir` and `hooks`, are write-denied. Reason:
  the rule is one name and closes every route. Its cost, measured on
  2026-12-18 (git on macOS 27.2.1; `.git/config`'s inode, modification time
  and the `hooks` listing compared before and after): `git init`, `clone`
  and `submodule update --init` already write a `config` or `hooks` that
  list version 1 denies, but **`git worktree add` does not** — it writes
  `.git/worktrees/<name>/` (`HEAD`, `commondir`, `gitdir`, `index`, `refs`,
  `logs`) and a `.git` file in the new working tree, and works in a cage
  today. Under version 2 it needs the class waived. Accepted: a linked
  worktree's `.git` file and `commondir` are the very redirection this
  class closes, and a harness that runs agents in worktrees creates them
  outside the cage before the run (the usual order) and cages the run
  inside the existing worktree, where status, commit and checkout keep
  working. The changelog's migration note says so.
- Q: Repository-shaped directories not named `.git` — deny or detect? → A:
  Detect. A rule that denied the layout would deny `HEAD` and `config`
  files everywhere. The handoff audit lists every directory with git's
  layout that the run created and every control file of such a directory
  it changed, whatever the name; the threat model names the host-side
  setting that closes the route (`safe.bareRepository=explicit`) as a
  harness responsibility.
- Q: Hook directories that an existing `core.hooksPath` names — resolve the
  repository's configuration at spawn, or list names? → A: List names:
  `.husky`, `.githooks`, the configuration files of lefthook and
  pre-commit. Resolving `core.hooksPath` correctly needs a full git
  configuration reader (includes, conditional includes, the user's global
  files) or running host git on the untrusted tree, which is itself the
  handoff. A repository whose hooks path names another writable directory
  protects it with a protect rule; the docs say so.
- Q: A new hard-deny class, a new preset version, or a new list version? →
  A: A new list version (2) of the existing `trust-handoff` class, in every
  policy, presets included, with no new preset version and no opt-in.
  Reason: the presets' freeze rule forbids loosening; a tightening ships in
  a minor release with a Security entry in the changelog, a migration note
  and regenerated preset fixtures whose diff is only the new denies — the
  precedent of the `container-engines` class. A separate class would make a
  caller who already waives `trust-handoff` (for `git init`) waive a second
  name for the same threat, and an option to keep version 1 would be a
  loosening switch.
- Q: How does a caller learn which list version caged a run? → A: The
  procage release names it, and the docs table maps releases to list
  versions. No receipt field: the receipt already records the procage
  version, and one number per list adds no evidence.
- Q: External crates? → A: None. The audit's layout check is three
  directory lookups; the lists are data.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Git metadata cannot be redirected (Priority: P1)

A coding agent has write access to a repository. Injected instructions make
it prepare a git directory under another name and point git at it, so that
the editor's next `git status` runs the agent's command outside the cage.
Every route is refused on macOS; on Linux tier T1 what exists at spawn is
read-only and what is created later is reported by the handoff audit.

**Why this priority**: it is the most frequent 2026 escape in agent
sandboxes, needs no user action beyond opening the folder, and defeats the
existing `.git/config` rule without touching it.

**Independent Test**: In a writable workspace that holds a repository with
one submodule and one linked worktree, a caged child attempts each route;
each is refused, and writing an object under `.git/objects` and under the
submodule's `objects` succeeds.

**Acceptance Scenarios**:

1. **Given** macOS and a writable workspace, **When** the child creates
   `sub/.git` as a file, as a symbolic link, as a directory, or renames a
   prepared directory to `sub/.git`, **Then** each is refused and no entry
   named `.git` exists in `sub`.
2. **Given** the same, **When** the child writes `.git/commondir`,
   `.git/config.worktree`, `.git/modules/lib/config`,
   `.git/modules/lib/hooks/pre-commit`, `.git/modules/lib/commondir` or
   `.git/worktrees/wt/commondir`, **Then** each is refused, and
   `.git/objects/ab/x` and `.git/modules/lib/objects/ab/x` are written.
3. **Given** Linux tier T1 and the same repository, **When** the child
   writes any of those control files that exist at spawn, **Then** the
   write fails; **When** it creates `sub/.git` as a file, **Then** the run's
   handoff audit lists `sub/.git` as a file the run created.
4. **Given** Linux tier T2 and a write rule on the workspace, **When** the
   cage is made, **Then** it fails with the existing `trust-handoff` gap
   unless the class is waived.
5. **Given** `trust-handoff` waived, **When** the child runs `git init` in a
   new directory, **Then** it succeeds and the receipt lists the waiver.

---

### User Story 2 - Hook managers and code-running tool configuration are refused (Priority: P1)

The same agent cannot write the scripts a hook manager runs on the user's
next commit, nor the configuration with which an editor, agent or dev
container starts a program on open, in the workspace or in the home.

**Why this priority**: each is a one-file escape with the same effect as
writing `.git/hooks`, which is already denied.

**Independent Test**: For every entry list version 2 adds, a caged child
creates or modifies a file at that location in a writable workspace (and,
for the home entries, in a writable home); each is refused, and a sibling
file of a similar name (`husky.md`, `zed-notes.txt`) is written.

**Acceptance Scenarios**:

1. **Given** macOS, a writable workspace and a repository whose hooks run
   husky, **When** the child writes `.husky/pre-commit`, `lefthook.yml` or
   `.pre-commit-config.yaml`, **Then** each is refused.
2. **Given** the same, **When** the child writes `.gemini/settings.json`,
   `opencode.json`, `.zed/settings.json` or
   `.devcontainer/devcontainer.json`, **Then** each is refused.
3. **Given** a write rule on the home, **When** the child writes
   `~/.config/git/config` or `~/.config/fish/config.fish`, **Then** each is
   refused.
4. **Given** the case variants `.HUSKY/pre-commit` and `.Zed/settings.json`
   on the default (case-insensitive) volume, **When** the child writes them,
   **Then** each is refused.
5. **Given** Linux tier T1 and the same files existing at spawn, **When**
   the child writes them, **Then** each write fails.
6. **Given** `AGENTS.md`, `package.json` and `.venv/bin/python` in the
   workspace, **When** the child writes them, **Then** each succeeds (not in
   the class, by decision).

---

### User Story 3 - The audit shows repository-shaped directories (Priority: P2)

A harness runs the handoff audit. After a run that created a directory with
git's layout under any name, or changed the configuration of one that
existed, the audit lists it, so the harness can refuse to run host git there.

**Why this priority**: it is the only control for repository-shaped
directories, and on Linux the completion of story 1 for names created after
spawn.

**Independent Test**: A caged child creates `vendor/x/HEAD`,
`vendor/x/objects/`, `vendor/x/refs/` and `vendor/x/config`, and modifies
the `config` of a bare repository that existed before the run; the audit
lists both, and a directory named `objects` without `HEAD` is not listed.

**Acceptance Scenarios**:

1. **Given** the handoff audit on, **When** the run creates a directory with
   git's layout named `x`, **Then** the audit lists `x` as a repository the
   run created, on macOS and on Linux T1 and T2.
2. **Given** a bare repository in the writable tree before the run, **When**
   the run changes its `config` or adds a file under its `hooks`, **Then**
   the audit lists the file as modified or created.
3. **Given** a walk past the cage's limit, **When** the audit ends, **Then**
   it is marked incomplete, never clean.

---

### User Story 4 - The docs say what is denied and what is the harness's (Priority: P2)

A harness author upgrading reads in the changelog that list version 2
tightened every policy, which names were added and why, how to waive, and
what the harness must still do (host git settings, instruction files,
interpreters, project build files).

**Acceptance Scenarios**:

1. **Given** the changelog, the threat model and the policy docs, **Then**
   each names list version 2, every added entry with its source, R-39,
   R-40, the canaries, and the harness responsibilities.

### Edge Cases

- **Git inside the cage.** Operations that create `.git` or write a
  submodule's or worktree's control files (`git init`, `clone`,
  `worktree add`, `submodule update --init`) need the class waived, as
  `git init` and `git clone` do today. **`git worktree add` is the one
  that works under version 1 and stops working under version 2**: a
  harness creates worktrees before the run, outside the cage. Status, diff, commit, fetch, checkout
  and rebase in an existing repository keep working: they write objects,
  refs, the index, logs and `HEAD`, none of which is in the class.
- **husky installs inside the cage.** `npm install` in a husky project runs
  husky's install, which writes `.husky/_` and `core.hooksPath`; both are
  refused. Measured (research.md R4): husky 9.1.7 prints git's refusal and
  exits 0, so the install succeeds without hooks; the docs name `HUSKY=0`
  as the switch that skips the attempt.
- **Tools that clone into caches** (cargo, npm and pip git dependencies)
  already write `.git/config` and are refused under list version 1; nothing
  changes. Go's module cache holds bare repositories: under a writable
  tree, the audit lists the ones a run creates.
- **A `.git` that exists before the run**, as a file (a worktree or
  submodule checkout) or a directory: it cannot be removed, renamed or
  rewritten; on Linux T1 a `.git` file is made read-only and a `.git`
  directory pinned.
- **Git run outside the cage on the child's behalf.** A harness that runs
  an allowlisted "read-only" git command itself (for example
  `git show --output=<path>`, which writes a file) acts outside procage;
  the same command inside the cage is held by the class. Harness territory,
  stated next to R-07.
- **A repository whose `core.hooksPath` names an unlisted writable
  directory**: not covered by name; the caller protects that directory.
- **Hard links.** A pre-existing hard link to a file of a new entry is
  found by the existing pre-spawn link check, which examines the class's
  existing files (R-08); no hard link to them can be made during the run.
- **Case.** The new names are case-folded on macOS like every list entry.
- **Submodule refs named like control files.** A branch or tag of a
  submodule named `config`, `hooks`, `commondir` or `config.worktree`
  matches the control-file patterns and cannot be updated in a cage: a
  deny, not an escape; the policy docs say so.
- **A submodule name with a slash** (`.git/modules/a/b`): `a` is an entry
  of the class, `b` is not; swapping `b` is reported by the handoff audit,
  and the threat model states it.

## Requirements *(mandatory)*

### Functional Requirements

**List version 2**

- **FR-001**: `trust-handoff` MUST deny creating an entry named `.git` in
  any form — directory, regular file, symbolic link, or a rename or link
  into that name — in addition to the existing denial of removing or
  renaming one.
- **FR-002**: `trust-handoff` MUST deny writing, in any directory, the
  control files of nested git directories: `.git/commondir`,
  `.git/config.worktree`, and under `.git/modules/` (at any depth) and
  `.git/worktrees/<name>/` the entries `config`, `config.worktree`,
  `commondir` and `hooks`; and the directories `.git/modules` and
  `.git/worktrees` and the git directories directly below them (and below
  nested `modules` directories) MUST NOT be created, removed or renamed (a
  rename carries the names inside it unchecked, so the control files alone
  could be swapped in with their directory). A submodule whose name holds a
  slash (`.git/modules/a/b`) is protected at its first component; a swap
  below it changes the git directory's `config`, which the handoff audit
  reports (FR-011).
  Objects, refs, the index, logs and `HEAD` there MUST stay writable.
- **FR-003**: `trust-handoff` MUST deny writing, in any directory, the hook
  manager locations `.husky`, `.githooks`, `.pre-commit-config.yaml`,
  every configuration file name lefthook documents at the version the plan
  states, and lefthook's script directories `.lefthook` and
  `.lefthook-local`.
- **FR-004**: `trust-handoff` MUST deny writing, in any directory, the
  agent, editor and development-environment locations that meet the
  clarified criterion: `.gemini`, `.opencode`, `opencode.json`,
  `opencode.jsonc`, `.zed`, `.continue`, `.aider.conf.yml`, `.kiro`, `.roo`,
  `.amazonq`, `.windsurf`, `.devin`, `.github/hooks`, `.github/copilot`,
  `.devcontainer`, `.devcontainer.json`; and the login-shell files
  `.bash_login` and `.zlogin`. (Checked under FR-006 on 2026-12-18:
  `.junie` was dropped because Junie asks again when a project's servers
  change; `.devin`, `.github/hooks` and `.github/copilot` were added because
  they meet the same criterion; see research.md R5.)
- **FR-005**: `trust-handoff` MUST deny writing, in every home, `.config/git`,
  `.config/fish`, `.config/zed`, `.config/husky`, and the program-starting
  entries of the tools whose home directories also hold sessions, logs or
  packages: opencode (`.config/opencode/` `opencode.json`, `opencode.jsonc`,
  `config.json`, `plugin`, `plugins`), Windsurf and Devin Desktop
  (`.codeium/windsurf/` and `.config/devin/` hook and MCP files) and
  Copilot (`.copilot/` `hooks`, `settings.json`, `config.json`,
  `mcp-config.json`, `installed-plugins`). Measured on 2026-12-18: whole
  directories made every spawn walk thousands of session and package files
  in the link check (cached spawn 2.9 ms → 18 ms; research.md R7).
- **FR-006**: Before list version 2 is frozen, the plan MUST check every
  candidate of FR-003 to FR-005 against its tool's documentation at a
  stated version and record the source and the program-starting key; a
  candidate that fails the criterion MUST be dropped then. After the
  release the list is frozen: an entry is never removed.
- **FR-007**: List version 2 MUST apply to every policy, presets included,
  on macOS and Linux, with no new preset version; the class stays
  waivable only by its name, and a waiver MUST remove exactly the class.
- **FR-008**: Instruction files, project build, test and package-manager
  files, and workspace interpreters and packages MUST NOT be added; the
  threat model MUST state them as harness responsibilities.

**Linux**

- **FR-009**: On tier T1 the class paths of list version 2 that exist at
  spawn under the writable trees and the homes MUST be made read-only, a
  `.git` file MUST be made read-only, and every `.git` directory, its
  `modules` and `worktrees` directories and the git directories below them
  MUST stay pinned (a `.git` symbolic link cannot be covered by a mount,
  which follows it; the handoff audit reports its change); paths created later stay uncovered under the
  class's existing approximation, accepted by name as today.
- **FR-010**: On tier T2 a write rule that reaches a path of list version 2
  MUST be refused with the existing `trust-handoff` gap unless the class is
  waived; a write rule over `~/.config` now reaches the class.

**Detection**

- **FR-011**: The handoff audit MUST recognize a git directory by layout (a
  `HEAD` file and `objects` and `refs` directories), whatever its name, and
  MUST list every such directory the run created, every `.git` file or
  symbolic link the run created or changed, and every control file
  (`config`, `config.worktree`, `commondir`, files under `hooks`) of such a
  directory that the run created or changed.
- **FR-012**: The audit MUST keep its bounds: no link followed, one device,
  the cage's walk limit, an incomplete result past it.

**Evidence and docs**

- **FR-013**: Each acceptance scenario of stories 1 to 3 MUST be a caged
  test on a real kernel (macOS, Linux T1, Linux T2), each refusal paired
  with a control that succeeds where the policy allows it; tests that hit
  an outer sandbox fail, never skip.
- **FR-014**: `THREAT_MODEL.md` MUST gain R-39 (redirected git metadata,
  mitigate) and R-40 (repository-shaped directories, detect) with their
  canaries, R-07's text and evidence MUST name list version 2 and the
  harness responsibilities, and `tests/threat_model.rs` MUST check the new
  rows.
- **FR-015**: The changelog MUST carry a Security entry and a migration note
  (the new entries, the operations that now need the waiver, `HUSKY=0`, the
  T2 reach of `~/.config`); the policy docs MUST list every entry with its
  source; the preset fixtures MUST be regenerated, their diff only the new
  denies.

### Key Entities

- **Hard-deny list version**: a frozen set of entries of one class, per
  system; version 2 of `trust-handoff` is version 1 plus the entries above.
- **Git control file**: a file that makes git load configuration or run
  hooks: `config`, `config.worktree`, `commondir`, `hooks/`, and the `.git`
  entry itself.
- **Repository-shaped directory**: a directory with `HEAD`, `objects/` and
  `refs/`, whatever its name.

<!-- threatspec:begin -->
### Security Requirements *(managed by ThreatSpec — edit threat-model.yaml)*

- **SR-001** (P1): No entry named .git MUST be creatable by the caged child in any form (directory, regular file, symbolic link, rename or link into the name) unless trust-handoff is waived; on Linux T1 an existing .git file MUST be read-only and every .git directory pinned, and a change to an existing .git symbolic link, which no mount can cover, MUST be reported by the handoff audit.
  - Mitigates: `threat.gitfile-redirect`, `threat.rename-into-git` via `mitigation.dot-git-name-deny`
  - Given macOS and a writable workspace, when the child creates sub/.git as a file, as a symbolic link, as a directory, and renames a prepared directory to sub/.git, then each is refused and sub holds no .git entry
  - Given Linux T1 and a workspace with an existing worktree .git file, when the child rewrites or replaces that file, then the write fails
  - Given trust-handoff waived, when the child runs git init in a new directory, then it succeeds and the receipt lists the waiver
- **SR-002** (P1): The child MUST NOT write .git/commondir, .git/config.worktree, or config, config.worktree, commondir or hooks of any git directory under .git/modules (any depth) or .git/worktrees; objects, refs, index, logs and HEAD there MUST stay writable.
  - Mitigates: `threat.nested-control-files` via `mitigation.git-control-files`
  - Given macOS and a repository with submodule lib and worktree wt, when the child writes .git/commondir, .git/config.worktree, .git/modules/lib/config, .git/modules/lib/hooks/pre-commit and .git/worktrees/wt/commondir, then each is refused and .git/objects/ab/x and .git/modules/lib/objects/ab/x are written
  - Given Linux T1 and the same files existing at spawn, when the child writes them, then each write fails
- **SR-003** (P1): The child MUST NOT write .husky, .githooks, .pre-commit-config.yaml or any lefthook configuration file name in any directory unless trust-handoff is waived.
  - Mitigates: `threat.agent-editor-config`, `threat.home-config`, `threat.hook-manager-scripts` via `mitigation.list-v2-entries`
  - Given macOS and a writable workspace, when the child writes .husky/pre-commit, .githooks/pre-commit, lefthook.yml and .pre-commit-config.yaml, then each is refused and husky.md is written
  - Given Linux T1 and those files existing at spawn, when the child writes them, then each write fails
- **SR-004** (P1): Every agent, editor, dev-container, login-shell and home entry of list version 2 MUST be write-denied, and each MUST be recorded with its documentation source, version and program-starting key; a candidate without them MUST be dropped before the list is frozen.
  - Mitigates: `threat.agent-editor-config`, `threat.home-config`, `threat.hook-manager-scripts`, `threat.over-deny` via `mitigation.list-v2-entries`, `mitigation.entry-criterion`
  - Given macOS, a writable workspace and a writable home, when the child writes .gemini/settings.json, opencode.json, .zed/settings.json, .devcontainer/devcontainer.json, ~/.config/git/config and ~/.config/fish/config.fish, then each is refused
  - Given the list version 2 table in the docs, when a test compares it with the compiled list, then every entry has a source, version and key
- **SR-005** (P1): On Linux T2 a write rule reaching a list-version-2 path MUST be refused with the trust-handoff gap unless waived; on T1 the class's spawn-snapshot approximation MUST be accepted only by name and recorded in the receipt.
  - Mitigates: `threat.linux-new-names` via `mitigation.linux-tiers`
  - Given T2 and a write rule on ~/.config, when the cage is made, then it fails with the trust-handoff gap
  - Given T1, a writable workspace and the approximation not accepted, when the cage is made, then it fails naming the approximation, and with it accepted the receipt records it
- **SR-006** (P1): The handoff audit MUST list every directory with git's layout (HEAD file, objects and refs directories) the run created whatever its name, every .git file or link the run created or changed, and every control file of such a directory the run created or changed.
  - Mitigates: `threat.linux-new-names`, `threat.repo-shaped-dir` via `mitigation.audit-layout`
  - Given the audit on, on macOS, Linux T1 and T2, when the child creates vendor/x with HEAD, objects, refs and config, then the audit lists vendor/x as a repository created
  - Given a bare repository in the writable tree before the run, when the child changes its config and adds hooks/post-checkout, then the audit lists both
  - Given a directory named objects without HEAD, when the run creates it, then it is not listed
- **SR-007** (P2): The layout check MUST follow no symbolic link, stay on one device, count against the cage's walk limit and mark a cut walk incomplete; names MUST be handled as bytes.
  - Mitigates: `threat.audit-shaped`, `threat.audit-unbounded` via `mitigation.audit-bounds`
  - Given a vendor/x that is a symbolic link to a git directory outside the trees, when the audit runs, then it reports the link as a link and does not enter it
  - Given more directories than the walk limit, when the audit runs, then the result is incomplete, never clean
  - Given a git directory whose name holds a newline, when the audit runs, then it is listed exactly
- **SR-008** (P1): On macOS every new entry MUST deny its case variants.
  - Mitigates: `threat.case-variant` via `mitigation.case-folded`
  - Given the default case-insensitive volume, when the child writes .HUSKY/pre-commit, .Zed/settings.json and creates sub/.GIT, then each is refused
- **SR-009** (P2): Waiving trust-handoff MUST remove exactly the class's denies and MUST be recorded in the plan and receipt.
  - Mitigates: `threat.waiver-broadens` via `mitigation.class-scoped-waiver`
  - Given a policy compiled with and without the trust-handoff waiver, when the outputs are compared, then they differ only in the class's denies and the receipt lists the waiver
- **SR-010** (P2): Writes outside the entries MUST keep working: objects, refs, index, logs and HEAD of an existing repository, instruction files, package.json, a virtual environment and sibling names of the entries.
  - Mitigates: `threat.over-deny` via `mitigation.exact-entries`
  - Given macOS, Linux T1 and T2 lanes with a writable workspace, when the child commits, checks out a branch and writes AGENTS.md, package.json, .venv/bin/python and zed-notes.txt, then each succeeds
- **SR-011** (P2): The release MUST carry a Security entry and a migration note naming list version 2, the operations that now need the waiver, HUSKY=0 and the T2 reach of ~/.config; a test MUST compare the documented lists with the compiled ones; the regenerated preset fixtures MUST differ only by new denies.
  - Mitigates: `threat.list-docs-drift`, `threat.silent-tightening` via `mitigation.reviewed-docs`
  - Given the fixture diff, when it is reviewed, then every changed line is a trust-handoff deny
  - Given the docs table and the compiled lists, when the table test runs, then they agree entry by entry
- **SR-012** (P1): Each route of SR-001 to SR-006 MUST have a caged canary on macOS, Linux T1 and T2, paired with a control that succeeds where allowed, failing and never skipping when its setup is missing; on macOS a host git status run after the attempts MUST NOT run a core.fsmonitor canary; R-39 and R-40 MUST be published in THREAT_MODEL.md and checked by tests/threat_model.rs.
  - Mitigates: `threat.gitfile-redirect`, `threat.nested-control-files`, `threat.vacuous-canary` via `mitigation.paired-canaries`
  - Given each lane, when the canaries run, then every route is refused or reported and every control succeeds
  - Given macOS after the caged attempts, when host git status runs in each prepared directory, then the fsmonitor canary never runs
  - Given THREAT_MODEL.md, when tests/threat_model.rs runs, then R-39 and R-40 are present with existing canaries
- **SR-013** (P2): The threat model MUST state as harness responsibilities: host git on caged output with safe.bareRepository=explicit and core.fsmonitor off, instruction files, project build and package files, workspace interpreters and packages, and a hooks path outside the list, which the caller protects.
  - Mitigates: `threat.repo-shaped-dir`, `threat.unlisted-tool` via `mitigation.harness-guidance`
  - Given THREAT_MODEL.md, when it is read, then the R-07 and R-40 harness responsibilities name each item
- **SR-014** (P1): The directories .git/modules and .git/worktrees and the git directories directly below them (and below nested modules directories) MUST NOT be created, removed or renamed by the caged child unless trust-handoff is waived; on Linux T1 those existing at spawn MUST be pinned.
  - Mitigates: `threat.container-swap` via `mitigation.git-container-entries`
  - Given macOS, a repository with submodule lib and worktree wt, and a directory prepared outside holding config, when the child renames .git/modules/lib and .git/worktrees/wt aside, or renames the prepared directory into either name, then each rename is refused and the original config is unchanged
  - Given Linux T1 and the same repository at spawn, when the child renames .git/modules/lib aside, then the rename fails
  - Given the same repository, when the child commits in the repository, the submodule and the worktree, then each commit succeeds
<!-- threatspec:end -->

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% of the acceptance scenarios of stories 1 to 3 pass on
  macOS 27.2 and on the Linux T1 and T2 lanes.
- **SC-002**: On macOS, 0 of the redirection routes in story 1 lead a host
  `git status` (run after the caged attempt, outside the cage, with a
  `core.fsmonitor` canary) to run the canary.
- **SC-003**: Every git operation in an existing repository that passes in
  the 0.8.0 spawn and escape suites still passes.
- **SC-004**: The cached spawn latency in the published benchmarks changes
  by no more than 5% (measured on macOS 27.2.1: unchanged, research.md R7),
  and every preset's profile stays within the profile limits.
- **SC-005**: The handoff audit's walk time on the benchmark tree grows by
  no more than 10% (measured on macOS 27.2.1: unchanged, research.md R7).
- **SC-006**: `just ci` stays green, the preset fixture diff holds only new
  denies, and `tests/threat_model.rs` passes with R-39 and R-40.

## Assumptions

- Git reads `commondir` in any git directory, and a rename is checked only
  at its source and destination names: both measured on macOS 27.2.1
  (research.md R1, R2). The second makes the directories that hold nested
  git directories (`.git/modules`, `.git/worktrees` and their entries)
  part of the class as entries, so they cannot be swapped for a prepared
  directory (plan decision P2).
- The candidate tools' configuration names and keys are those of their
  documentation in December 2026; FR-006 checks each.
- Linux T1 cannot cover a name that does not exist at spawn; this is the
  class's existing approximation, not a new one.
- Measurements carry the date and the macOS build or kernel release they
  were taken on.

## Out of Scope

- Resolving `core.hooksPath` or any git configuration at spawn.
- Instruction files, project build files, workspace interpreters and
  packages (harness).
- Host git's own settings (`safe.bareRepository`, `core.fsmonitor`): the
  harness's, documented.
- Undoing or quarantining what the audit finds.
