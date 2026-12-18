# Research: Trust-handoff lists version 2

Measured on 2026-12-18, macOS 27.2.1 (Apple git 2.54.0, husky 9.1.7,
Node 26.15); documentation read the same day. Seatbelt measurements use a
minimal profile (`(allow default)` plus the deny under test) run with
`sandbox-exec`, so they isolate the rule; the caged canaries repeat each one
through procage.

## R1. Does git honour `commondir` outside linked worktrees?

**Yes.** A bare-layout directory `g.git` (made by `git init --bare`) with a
`commondir` file naming another repository's `.git`, and a working tree
whose `.git` file says `gitdir: …/g.git`: `git -C w config --get
user.marker` printed the value set only in the other repository. Git's
`setup.c` (`get_common_dir_noenv`) reads `<gitdir>/commondir` for whatever
git directory it resolved, and `gitrepository-layout` lists `commondir` as
an ordinary `$GIT_DIR` entry.

Consequence: `commondir` is a control file in every git directory, top
level, submodule and worktree alike (FR-002 as specified).

`config.worktree` is read only when `extensions.worktreeConfig` is set in
`config` (git-config, FILES). Denied anyway: the extension is one line in a
file a pre-existing repository may already carry (sparse checkout sets it).

## R2. Is a rename checked only at its source and destination names?

**Yes, on macOS 27.2.1.** With `(deny file-write* (regex "^(.*/)?\.git$"))`:

| Attempt | Result |
|---|---|
| `mv prep sub/.git` (rename into the name) | EPERM |
| `ln -s ../prep sub/.git` | EPERM |
| `mkdir sub/.git` | EPERM |
| write `sub/.git` as a file | EPERM |
| `ln prep/config sub/.git` (hard link into the name) | EPERM |
| `mv r r2` where `r/.git` exists (carrying the name) | allowed |

Carrying a name inside a renamed directory is not checked. For the
version-1 names this is harmless: none of them can be created anywhere, so
no prepared directory can hold one. It is **not** harmless for the
control files of nested git directories, whose names (`config`, `hooks`)
are only denied below `.git/modules/` and `.git/worktrees/`:

| Attempt, with `.git/modules/**/config` denied by name | Result |
|---|---|
| write `.git/modules/lib/config` | EPERM |
| `mv .git/modules/lib .git/modules/old; mv /tmp/evil .git/modules/lib` (`/tmp/evil/config` prepared outside) | **allowed**; `config` is now the child's |

The same swap works for `.git/worktrees/<name>`. Hence decision P2 in the
plan: the git directories below `.git/modules/` and `.git/worktrees/`, and
those two directories, can be neither created, removed nor renamed.

On Linux tier T1 the same swap is held by pinning those directories (a
mount point cannot be renamed, `EBUSY`); a directory created later is not
pinned (the class's spawn-snapshot approximation) and the handoff audit
reports the changed control files (R-40).

## R3. Git operations under the version-2 denies (macOS 27.2.1)

A minimal profile with the plan's macOS rules (entries `.git`,
`.git/modules`, `.git/modules/*`, `.git/worktrees`, `.git/worktrees/*`;
subtrees of the control files) and a repository with one submodule and one
linked worktree:

| Operation | Result |
|---|---|
| `add`, `commit`, `checkout -b`, `status` in the repository | ok |
| the same inside the submodule (`.git/modules/lib/…`) | ok |
| the same inside the linked worktree | ok |
| `git gc` | ok |
| `git worktree add ../wt2` | refused: `could not create directory of '.git/worktrees/wt2'` |

As the spec's clarification records, `git worktree add` (and `worktree
remove`/`prune`) need the class waived under version 2.

## R4. husky's install in a cage

`npx husky` (husky 9.1.7, the `prepare` script's command) with
`.git/config` and `.husky` denied printed `error: could not write config
file .git/config: Operation not permitted` and **exited 0**; `npm install
--offline` with `"prepare": "husky"` exited 0. With `HUSKY=0` husky prints
`HUSKY=0 skip install`. So an install in a cage does not fail; it only
leaves the hooks unconfigured, which is the point. The docs name `HUSKY=0`
to silence the message.

## R5. Candidate list against the tools' documentation (FR-006)

Criterion (spec, Clarifications): read automatically on a routine action,
a documented key that starts a program, no re-ask after a content change.

| Entry | Tool, version or doc date | Program-starting key | Auto-load / trust | Verdict |
|---|---|---|---|---|
| `.husky` | husky 9.1.7 | hook scripts `.husky/<hook>` (via `core.hooksPath=.husky/_`) | every git hook; none | keep |
| `.githooks` | git 2.54 (`core.hooksPath`) | hook scripts | every git hook once the repository's existing config names it; none | keep (see note 1) |
| `.pre-commit-config.yaml` | pre-commit 4.7.0 | `repo: local`, `entry` | every `git commit` once installed; none | keep |
| `lefthook`, `.lefthook`, `.config/lefthook`, `lefthook-local`, `.lefthook-local`, `.config/lefthook-local` × `.yml .yaml .json .jsonc .toml`; directories `.lefthook`, `.lefthook-local` | lefthook 2.3.3 (`internal/config/loader.go`) | `run`, `script` (scripts in the directories) | every git hook; none | keep (30 files, 2 directories) |
| `.gemini` | Gemini CLI, docs of 2026-11-09 | `mcpServers.*.command`, `hooks` | at start; folder trust off by default, once per folder | keep |
| `.opencode`, `opencode.json`, `opencode.jsonc` | opencode, current docs | `mcp.*.command` (local), plugins in `.opencode/plugins` | at start, searched from the working directory upwards; no trust prompt | keep |
| `.zed` | Zed ≥ 0.218 | `lsp.*.binary.path`, `context_servers.*.command` | after worktree trust, once per path | keep |
| `.continue` | Continue, current docs | `mcpServers` `command` | on open; none | keep |
| `.aider.conf.yml` | aider 0.86 | `test-cmd` (at start), `lint-cmd` (`auto-lint` on by default) | at start; none | keep |
| `.kiro` | Kiro, current docs | `mcpServers.*.command`, hook `command` | at session start; none | keep |
| `.roo` | Roo Code, current docs | `mcpServers.*.command` (`.roo/mcp.json`) | on open; none | keep |
| `.amazonq` | Amazon Q Developer IDE docs | MCP `command` (`default.json`, `mcp.json`) | after workspace trust, once | keep |
| `.junie` | Junie CLI, docs of 2026-12-15 | `mcpServers.*.command` | new **or modified** project servers need approval | **drop** (re-asks) |
| `.windsurf` | Windsurf / Devin Desktop docs | `hooks.json` `command` | Restricted Mode, trusted once | keep |
| `.devin` | Devin Desktop (Windsurf's successor) docs | `hooks.v1.json` `command`, `mcp_config.json` `command` | as Windsurf | keep (added, note 2) |
| `.github/hooks`, `.github/copilot` | GitHub Copilot hooks reference | `"type": "command"` (`bash`, `command`) | at start or `/cd` into the repository | keep (added, note 2) |
| `.devcontainer`, `.devcontainer.json` | Dev Container spec; VS Code docs of 2026-12-15 | `initializeCommand` (runs on the host) | after the first "Reopen in Container", on every start; no re-ask | keep |
| `.bash_login`, `.zlogin` | bash, zsh manuals | the file is code | login shells (macOS Terminal opens login shells) | keep |
| home `.config/git` | git-config (XDG global file) | `core.fsmonitor`, `core.hooksPath`, aliases, filters | every git command | keep |
| home `.config/fish` | fish 4 | `config.fish`, `conf.d/*.fish` | every shell start | keep |
| home `.config/zed` | Zed | as `.zed`; global settings are not gated by trust | on start | keep |
| home `.config/opencode` (`opencode.json`, `opencode.jsonc`, `config.json`, `plugin`, `plugins`) | opencode | as `opencode.json`; plugins | on start | keep the entries (note 3) |
| home `.codeium/windsurf` (`hooks.json`, `mcp_config.json`) | Windsurf | hook and MCP `command` | on start | keep the files (note 3) |
| home `.config/devin` (`config.json`, `mcp_config.json`) | Devin Desktop | `config.json` hooks, `mcp_config.json` | on start | keep the files (added, notes 2, 3) |
| home `.config/husky` | husky 9.1.7 | `init.sh`, sourced before every hook, before the `HUSKY=0` check | every git hook | keep (added, note 2) |
| home `.copilot` (`hooks`, `settings.json`, `config.json`, `mcp-config.json`, `installed-plugins`) | GitHub Copilot CLI | `hooks/*.json`, `settings.json` `hooks`, MCP `command`, plugins; `config.json` holds the trusted folders | at start | keep the entries (added, notes 2, 3) |
| home `.huskyrc` | husky 9.1.7 | none (prints a deprecation warning) | — | not added |
| `mise.toml` and kin | mise | `[hooks] enter` | trust keyed by path; re-ask on change not documented | not added (unverified) |

Notes:

1. One reading of the documentation drops `.githooks` because only
   `core.hooksPath` makes git run it and that setting lives in a denied
   file. That reasoning misses the threat: the repository's configuration
   *already* names `.githooks` before the run (the convention the entry
   exists for), and the child then only writes the scripts, exactly as with
   `.husky`. Kept.
2. Added beyond the spec's candidates because they meet the same criterion
   with a documented key: Devin Desktop is Windsurf under its new name
   (same hook format, new directories); Copilot loads repository hooks
   from `.github/hooks` and `.github/copilot/settings*.json` and user hooks
   from `~/.copilot`; husky sources `~/.config/husky/init.sh` before every
   hook, even with `HUSKY=0`. The spec's FR-004/FR-005 record them.
3. A home directory that also holds sessions, logs or installed packages
   is named by its program-starting entries instead of as a whole (R7):
   on the measuring machine `~/.config/opencode` held 3,929 entries
   (`node_modules`) and `~/.copilot` 949 (`session-state`, `logs`), and the
   link check walks every class path before each spawn. Packages in a
   tool's home are left to the harness like a workspace's.

Sources (read 2026-12-18): git-scm.com/docs/git-config and
gitrepository-layout; typicode.github.io/husky; pre-commit.com;
lefthook.dev/configuration; geminicli.com/docs (trusted folders, hooks);
opencode.ai/docs (config, plugins); zed.dev/docs/worktree-trust;
docs.continue.dev (MCP); aider.chat/docs/config/aider_conf.html;
kiro.dev/docs (MCP, hooks); Roo Code docs (MCP);
docs.aws.amazon.com/amazonq (MCP in the IDE);
junie.jetbrains.com/docs (MCP configuration); docs.devin.ai/desktop
(hooks); docs.github.com/en/copilot/reference/hooks-reference;
containers.dev (spec, JSON reference); fishshell.com/docs; the bash and zsh
manuals.

## R6. Profile size and cost

Version 2 adds 55 names in any directory, 18 home paths, 8 nested
git-control patterns and 5 git entries (`.git` was already a rule): 86
more case-folded patterns in the class's two rules. libsandbox refuses a
single regex string longer than 1024 bytes (measured), and its compile
cost grows with the number of regex filters, so the lowering joins the
patterns into alternations below that limit (`^/(.*/)?(a|b|…)(/.*)?$`):
the class compiles to 9 regexes instead of 110. Every preset
compiles through libsandbox (the preset and kernel-facts suites), and the
fixtures' diff is the class's lines of each preset.

## R7. Performance (macOS 27.2.1, `just bench`, medians of 3 to 4 runs)

| case | list v1 | list v2 |
|---|---|---|
| cached cage | 2.44–2.55 ms | 1.93–2.42 ms |
| new policy per spawn (profile compile) | 12.4–13.3 ms | 13.4–15.2 ms |
| handoff audit, 2000 files | 15.8–16.3 ms | 12.8–16.3 ms |

The cached cage is unchanged (SC-004). The audit is unchanged: the walk
matches names against precomputed split names, and the layout check reads
the directory entries the walk already lists (SC-005). A new policy costs
about 1–2 ms more per compile; one filter per pattern cost 32 ms, which
the grouping removed.

Whole home directories were measured first: `~/.config/opencode` held
3,929 entries and `~/.copilot` 949 on the measuring machine (package
caches and logs), and the link check walks the class's home paths on every
spawn: cached spawn 2.9 ms → 18 ms, audit 15 ms → 100 ms. The home entries
are therefore the tools' program-starting files and directories (R5 note
3), not the tools' whole directories.
