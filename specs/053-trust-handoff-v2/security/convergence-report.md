## Security Convergence — 053-trust-handoff-v2

Judged on `bc93760` (clean) · 2026-12-18T19:35:29Z

| Metric | Value |
|---|---|
| Threats (active) | 18 |
| Open blocking threats | 0  |
| Threats waiting only on CI | 0  |
| Security requirements | 14 |
| verified | 14 |
| pending CI (passing local run of the CI command) | 0  |
| implemented, unverified | 0  |
| partial | 0  |
| missing | 0  |
| covered by decision (not blocking) | 0  |
| Expired decisions | 0  |
| Planning drift (spec.md, plan.md) | none |

**Status: CONVERGED**

| Requirement | Verdict | Method | Evidence | Judged on | Justification |
|---|---|---|---|---|---|
| SR-001 | verified | test | `crates/procage/tests/escape_macos.rs::r39_git_metadata_cannot_be_redirected` | `bc93760` | macOS refuses sub/.git as file, symbolic link, directory, rename and hard link into the name and sub/.GIT, and rewriting or renaming wt/.git; no .git exists in sub afterwards; with the class waived git init and mkdir sub/.git succeed. tests/escape_linux.rs::r39_git_metadata_cannot_be_redirected shows on T1 the existing wt/.git read-only, .git pinned, a .git created later listed by the audit, and T2 refusing the cage. |
| SR-002 | verified | test | `crates/procage/tests/escape_macos.rs::r39_git_metadata_cannot_be_redirected` | `bc93760` | macOS refuses .git/commondir, .git/config.worktree, the submodule's config, hooks/pre-commit and commondir, and the worktree's commondir and config.worktree, while commits, checkouts and object writes in the repository, the submodule and the worktree succeed; the Linux r39 canary shows the existing control files read-only on T1 with objects, refs and HEAD written. |
| SR-003 | verified | test | `crates/procage/tests/escape_macos.rs::r07_list_v2_entries_are_refused_in_a_writable_workspace` | `bc93760` | Every name of the compiled list, including .husky, .githooks, .pre-commit-config.yaml and all lefthook names, is refused EPERM in a writable workspace, writes inside existing .husky and .lefthook directories too, while husky.md and lefthook.md are written; tests/escape_linux.rs::r07_list_v2_entries_are_protected shows existing ones read-only on T1. |
| SR-004 | verified | test | `crates/procage/tests/escape_macos.rs::r07_list_v2_home_entries_are_refused` | `bc93760` | Under a write rule on the real home every version-2 home entry that can be probed (always .config/git and .config/fish) is refused and nothing is left behind, with a control file in .config written; crates/procage-policy/tests/presets.rs::the_documented_list_version_2_is_the_compiled_one checks the docs table (entry, tool, source, key) against the compiled lists in both directions; research.md R5 records each source and version. |
| SR-005 | verified | test | `crates/procage-policy/tests/presets.rs::the_t1_trust_handoff_approximation_is_accepted_only_by_name` | `bc93760` | On T1 the approximation is a gap until accepted and then recorded in the plan's degradations (which the receipt lists); tests/escape_linux.rs::r07_list_v2_entries_are_protected shows T2 refusing a write rule on ~/.config with hd-trust-handoff, and r39 the workspace refused on T2. |
| SR-006 | verified | test | `crates/procage/tests/escape_macos.rs::r40_repository_shaped_directories_are_reported` | `bc93760` | A caged child creates vendor/x with HEAD, objects, refs and config and changes an existing bare repository's config and hooks; the audit lists vendor/x as a repository, its config created, the bare config modified and the hook created, and not data/objects; the same canary passes on Linux T1 and T2 (tests/escape_linux.rs::r40_repository_shaped_directories_are_reported) and tests/audit.rs::git_directories_are_found_by_layout. |
| SR-007 | verified | test | `crates/procage/src/audit.rs::tests::git_directories_are_found_by_layout` | `bc93760` | A symbolic link to a git directory outside the tree is not entered (nothing below it listed), a git directory whose name holds a newline is listed exactly, and a walk cut at the limit is incomplete; the layout check uses symlink_metadata only. |
| SR-008 | verified | test | `crates/procage/tests/escape_macos.rs::r07_list_v2_entries_are_refused_in_a_writable_workspace` | `bc93760` | On the default case-insensitive volume existing/.HUSKY/pre-commit, existing/.Zed/settings.json and LEFTHOOK.YML are refused; r39 refuses mkdir sub/.GIT. |
| SR-009 | verified | test | `crates/procage-policy/tests/presets.rs::the_trust_handoff_waiver_removes_exactly_the_class` | `bc93760` | The waived profile of agent_workspace v3 lacks exactly the two trust-handoff deny lines and adds nothing; the waiver's recording in plan and receipt is the existing, unchanged behaviour (receipts suite). |
| SR-010 | verified | test | `crates/procage/tests/escape_macos.rs::r39_git_metadata_cannot_be_redirected` | `bc93760` | Commits, checkouts and status in the repository, its submodule and its worktree and object writes succeed under the cage; r07_list_v2_entries_are_refused_in_a_writable_workspace writes AGENTS.md, package.json, .venv/bin/python, zed-notes.txt and .github/workflows/ci.yml; the Linux canaries write objects, refs and HEAD on T1 and the control files with the class waived on every tier. |
| SR-011 | verified | test | `crates/procage-policy/tests/presets.rs::the_documented_list_version_2_is_the_compiled_one` | `bc93760` | The docs table agrees with the compiled lists entry by entry; the regenerated preset fixtures differ only in the two trust-handoff deny lines (reviewed: every preset fixture diff is the names rule and the git-entries rule replacing the unlink rule); CHANGELOG [Unreleased] carries the Security entry with the migration note (worktree add, HUSKY=0, the T2 reach of ~/.config). |
| SR-012 | verified | test | `crates/procage/tests/threat_model.rs::gate` | `bc93760` | R-39 and R-40 are published with canaries on macOS and Linux that exist and pass; the macOS r39 canary runs host git status in each targeted directory after the attempts and asserts the fsmonitor canary never ran, with a control showing the canary runs when git is pointed at the prepared directory. |
| SR-013 | verified | review | `crates/procage/THREAT_MODEL.md:250` | `bc93760` | The R-07 and R-40 harness responsibilities name host git with safe.bareRepository=explicit and core.fsmonitor off, instruction files, project build and package files, workspace interpreters and packages, and a hooks path outside the list protected by the caller. |
| SR-014 | verified | test | `crates/procage/tests/escape_macos.rs::r39_git_metadata_cannot_be_redirected` | `bc93760` | Renaming .git/modules/lib and .git/worktrees/wt aside, renaming a prepared directory into .git/modules, creating .git/worktrees/new and a link in .git/modules are refused while commits in all three still work; on Linux T1 renaming .git/modules/lib, .git/worktrees/wt and .git/modules fails (pinned) with the submodule config unchanged. |
