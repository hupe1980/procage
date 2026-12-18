# Threat Model: Trust-handoff lists version 2 — redirected git metadata, hook managers and code-running tool configuration

**Feature**: `053-trust-handoff-v2` · **Generated**: 2026-12-18T18:34:54Z · **Profiles**: stride, llm, agent · **Canonical**: `threat-model.yaml`

> Rendered by ThreatSpec. Edit `threat-model.yaml`, not this file.

## Summary

| Threats | Critical | High | Medium | Low | Needs clarification | Not applicable | Mitigations | Requirements | Decisions |
|---|---|---|---|---|---|---|---|---|---|
| 18 | 1 | 11 | 5 | 1 | 0 | 31 | 14 | 14 | 0 |

## Actors

| ID | Name | Trust | Description |
|---|---|---|---|
| `actor.caged-code` | Arbitrary code in the caged child and its descendants (an agent's commands, a build script) | untrusted |  |
| `actor.harness` | The caller that builds policies, spawns runs and reads the audit and receipts | trusted |  |
| `actor.host-tools` | Unsandboxed host programs that later read the workspace: git, editors, agents, shells, dev-container tooling | semi-trusted |  |

## Trust Zones

| ID | Name | Trust rating | Description |
|---|---|---|---|
| `tz.cage` | The caged child and its descendants | 5 |  |
| `tz.harness` | The caller process, where policies are lowered and the audit runs | 90 |  |
| `tz.host` | Unsandboxed programs of the user outside every run | 70 |  |
| `tz.os` | Seatbelt, Landlock, mounts and the file system | 95 |  |
| `tz.workspace` | The writable trees and homes the policy grants, written by the cage and read later by the host | 20 |  |

## Assets

| ID | Name | Type | Classification | C / I / A | Source |
|---|---|---|---|---|---|
| `asset.audit-report` | The handoff audit's findings and completeness | log | internal | 30 / 80 / 40 | spec.md#US3 |
| `asset.class-lists` | The frozen trust-handoff list version 2 and every copy of it (profiles, Linux covers, docs, fixtures) | configuration | public | 10 / 90 / 30 | spec.md#Key-Entities |
| `asset.dev-workflow` | Ordinary work in a caged repository: git operations, edits, package installs | business-data | internal | 10 / 40 / 70 | spec.md#SC-003 |
| `asset.git-metadata` | Git control files and the .git entry: config, config.worktree, commondir, hooks, gitfiles, nested git directories | configuration | internal | 30 / 95 / 40 | spec.md#Key-Entities |
| `asset.host-session` | Code execution as the user outside the sandbox | configuration | restricted | 95 / 95 / 60 | spec.md#Context |

## Components

| ID | Name | Type | Trust zone | Source |
|---|---|---|---|---|
| `component.docs` | Threat model, changelog, policy docs and the escape suite | library | `tz.harness` | spec.md#FR-014 |
| `component.handoff-audit` | Handoff audit walks before and after the run, with the layout check | library | `tz.harness` | spec.md#FR-011 |
| `component.host-git` | Host git and the git integrations of editors and agents | service | `tz.host` | spec.md#Context |
| `component.host-tools` | Host editors, agents, shells and dev-container tooling | service | `tz.host` | spec.md#Context |
| `component.linux-t1` | Linux T1 covers at spawn (read-only masks, .git pins) | library | `tz.harness` | spec.md#FR-009 |
| `component.linux-t2` | Linux T2 reach check and gap | library | `tz.harness` | spec.md#FR-010 |
| `component.lists` | Trust-handoff list version 2 data | library | `tz.harness` | spec.md#FR-001 |
| `component.macos-profile` | macOS lowering of the class into the profile, emitted last | library | `tz.harness` | spec.md#FR-007 |
| `component.workspace` | Writable trees and homes | datastore | `tz.workspace` | spec.md#Context |

## Data Flows

| ID | Name | From | To | Assets | Crosses |
|---|---|---|---|---|---|
| `flow.audit-report` | The audit hands findings to the harness | `component.handoff-audit` | `actor.harness` | `asset.audit-report` |  |
| `flow.audit-walk` | The audit walks the writable trees | `component.workspace` | `component.handoff-audit` | `asset.audit-report` | `tz.harness` |
| `flow.child-write` | The child writes files in the writable trees | `actor.caged-code` | `component.workspace` | `asset.git-metadata`, `asset.host-session` | `tz.cage` |
| `flow.host-git-read` | Host git reads repository configuration and hooks from the workspace | `component.workspace` | `component.host-git` | `asset.git-metadata`, `asset.host-session` | `tz.host` |
| `flow.host-tool-read` | Host tools read project and home configuration | `component.workspace` | `component.host-tools` | `asset.host-session` | `tz.host` |

```mermaid
flowchart LR
    actor_caged_code(["Arbitrary code in the caged child and its descendants (an agent's commands, a build script)"])
    actor_harness(["The caller that builds policies, spawns runs and reads the audit and receipts"])
    actor_host_tools(["Unsandboxed host programs that later read the workspace: git, editors, agents, shells, dev-container tooling"])
    subgraph tz_cage["The caged child and its descendants"]
    end
    subgraph tz_harness["The caller process, where policies are lowered and the audit runs"]
        component_docs["Threat model, changelog, policy docs and the escape suite"]
        component_handoff_audit["Handoff audit walks before and after the run, with the layout check"]
        component_linux_t1["Linux T1 covers at spawn (read-only masks, .git pins)"]
        component_linux_t2["Linux T2 reach check and gap"]
        component_lists["Trust-handoff list version 2 data"]
        component_macos_profile["macOS lowering of the class into the profile, emitted last"]
    end
    subgraph tz_host["Unsandboxed programs of the user outside every run"]
        component_host_git["Host git and the git integrations of editors and agents"]
        component_host_tools["Host editors, agents, shells and dev-container tooling"]
    end
    subgraph tz_os["Seatbelt, Landlock, mounts and the file system"]
    end
    subgraph tz_workspace["The writable trees and homes the policy grants, written by the cage and read later by the host"]
        component_workspace[("Writable trees and homes")]
    end
    component_handoff_audit -->|"The audit hands findings to the harness"| actor_harness
    component_workspace -->|"The audit walks the writable trees"| component_handoff_audit
    actor_caged_code -->|"The child writes files in the writable trees"| component_workspace
    component_workspace -->|"Host git reads repository configuration and hooks from the workspace"| component_host_git
    component_workspace -->|"Host tools read project and home configuration"| component_host_tools
```

## Threats

| ID | Threat | Category | Technique | Severity | Status | Mitigations | Mappings | Source |
|---|---|---|---|---|---|---|---|---|
| `threat.gitfile-redirect` | Caged code writes a .git file or a .git symbolic link that points host git at a git directory of another name whose config sets core.fsmonitor or hooks, so the host's next git status there runs code outside the sandbox | Elevation of Privilege | broken-access-control | **critical** | mitigated | `mitigation.dot-git-name-deny`, `mitigation.paired-canaries` |  | spec.md#Context |
| `threat.agent-editor-config` | Caged code writes project configuration of an agent, editor or dev container that starts a program on open (MCP server commands, hooks, plugins, language-server paths, lint and test commands, initializeCommand) and is not in list version 1 | Elevation of Privilege | privilege-escalation-via-config | **high** | mitigated | `mitigation.entry-criterion`, `mitigation.list-v2-entries` |  | spec.md#FR-004 |
| `threat.audit-shaped` | Caged code shapes the tree the audit walks (symbolic-link loops, names with control bytes, a layout that is a link) so the audit follows a link, mis-parses a name or misses a repository it created | Tampering | injection | **high** | mitigated | `mitigation.audit-bounds` |  | spec.md#FR-012 |
| `threat.case-variant` | Caged code writes a case variant of a new entry (.HUSKY, .Git, .Zed) that the deny does not match but the case-insensitive volume resolves to the protected name | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.case-folded` |  | spec.md#US2 |
| `threat.container-swap` | Caged code renames a submodule or worktree git directory under .git/modules or .git/worktrees aside and renames a directory prepared elsewhere, holding config or hooks, into its place, so the name rules on the control files never see the carried files | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.git-container-entries` |  | research.md#R2 |
| `threat.home-config` | With a write rule on the home or ~/.config, caged code writes ~/.config/git/config (git's global configuration), fish startup files or login-shell files that list version 1 does not name | Elevation of Privilege | privilege-escalation-via-config | **high** | mitigated | `mitigation.list-v2-entries` |  | spec.md#FR-005 |
| `threat.hook-manager-scripts` | Caged code edits the scripts or configuration a hook manager installed in .git/hooks runs on every commit (.husky, lefthook config, .pre-commit-config.yaml, a .githooks directory named by core.hooksPath), so the user's next git commit runs code outside the sandbox | Tampering | data-tampering-at-rest | **high** | mitigated | `mitigation.list-v2-entries` |  | spec.md#FR-003 |
| `threat.linux-new-names` | On Linux T1 a class path created after spawn (a new .git file, a new hook-manager file) has no read-only mount, and on T2 nothing can be masked, so a list-version-2 entry is written silently | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.audit-layout`, `mitigation.linux-tiers` |  | spec.md#FR-009 |
| `threat.nested-control-files` | Caged code writes .git/commondir, .git/config.worktree, or the config, commondir or hooks of a submodule or worktree git directory under .git, which host git loads instead of or beside the denied .git/config | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.git-control-files`, `mitigation.paired-canaries` |  | spec.md#FR-002 |
| `threat.rename-into-git` | Caged code prepares a directory with config and hooks and renames it to .git, so the deny on .git/config, checked at the rename's names only, never applies to the files it carries | Elevation of Privilege | broken-access-control | **high** | mitigated | `mitigation.dot-git-name-deny` |  | spec.md#Context |
| `threat.repo-shaped-dir` | Caged code creates a directory with git's layout under another name (a bare repository) whose config runs code, and a host tool later runs git inside it | Elevation of Privilege | privilege-escalation-via-config | **high** | mitigated | `mitigation.audit-layout`, `mitigation.harness-guidance` |  | spec.md#US3 |
| `threat.unlisted-tool` | A host tool that loads code-starting configuration from a location no list names runs what the child wrote | Elevation of Privilege | privilege-escalation-via-config | **high** | mitigated | `mitigation.harness-guidance` |  | spec.md#FR-008 |
| `threat.audit-unbounded` | Caged code creates a very large or deep tree so the layout check makes the audit walk unbounded or slow | Denial of Service | resource-exhaustion | **medium** | mitigated | `mitigation.audit-bounds` |  | spec.md#FR-012 |
| `threat.over-deny` | A list-version-2 entry or the .git name rule denies writes that ordinary work in an existing repository needs (objects, refs, index, HEAD, instruction files, package.json, a virtual environment), so agents fail and harnesses waive the whole class | Denial of Service | broken-access-control | **medium** | mitigated | `mitigation.entry-criterion`, `mitigation.exact-entries` |  | spec.md#SC-003 |
| `threat.silent-tightening` | Every policy tightens in a minor release without a Security entry or migration note, so a harness sees failures it cannot explain and waives the class | Repudiation | missing-audit-trail | **medium** | mitigated | `mitigation.reviewed-docs` |  | spec.md#FR-015 |
| `threat.vacuous-canary` | A canary for a new route passes without the route ever being attempted (setup missing, outer sandbox, skipped on a lane), so enforcement is claimed without kernel evidence | Repudiation | missing-audit-trail | **medium** | mitigated | `mitigation.paired-canaries` |  | spec.md#FR-013 |
| `threat.waiver-broadens` | Waiving trust-handoff for git init removes more than the class, or a waiver is not recorded | Elevation of Privilege | broken-access-control | **medium** | mitigated | `mitigation.class-scoped-waiver` |  | spec.md#FR-007 |
| `threat.list-docs-drift` | The docs, the lowering table, the threat model or the preset fixtures state a list that differs from the compiled list version 2 | Tampering | output-integrity | **low** | mitigated | `mitigation.reviewed-docs` |  | spec.md#FR-015 |

### Techniques evaluated without findings

| Technique | Disposition | Reason |
|---|---|---|
| credential-theft | not-applicable | no authentication surface: the change adds file denies and an audit check |
| identity-spoofing | not-applicable | no authentication or network boundary |
| integrity-check-mistaken-for-authentication | no-threat-detected | checked component.handoff-audit: inode, size and time stamps serve as change evidence for review, never as proof of who wrote a file; the audit reports, it authorises nothing |
| signature-domain-confusion | not-applicable | no signatures or keys |
| data-tampering-in-transit | not-applicable | no data in transit; the handoff is through files at rest, modelled under data-tampering-at-rest and privilege-escalation-via-config |
| durability-failure | no-threat-detected | checked component.handoff-audit and component.lists: procage writes nothing durable; the lists are compiled-in data and the audit result lives in memory |
| stale-derived-state | not-applicable | no cache or index is added; the audit compares two walks of the same run |
| unsafe-build-configuration | not-applicable | no feature flag or build switch is added |
| dependency-compromise | not-applicable | no external crate is added (spec.md#Clarifications) |
| sensitive-data-exposure | no-threat-detected | checked flow.audit-report: the audit lists paths inside the caller's own writable trees, which the caller can already read |
| cross-tenant-leak | not-applicable | single user; concurrent runs on one workspace are covered by the existing R-33 rules |
| operational-degradation | not-applicable | no runtime peer; legitimate operations a deny could break are modelled as threat.over-deny |
| prompt-injection-direct | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| prompt-injection-indirect | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| sensitive-information-disclosure | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| excessive-agency | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| model-supply-chain | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| training-data-poisoning | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| unbounded-consumption | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| misinformation | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| hidden-context-exposure | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| vector-embedding-weakness | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| improper-output-handling | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| model-extraction | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| goal-hijack | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| tool-misuse | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| identity-privilege-abuse | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| agentic-supply-chain | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| unexpected-code-execution | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| memory-context-poisoning | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| insecure-inter-agent-communication | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| cascading-failure | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| human-agent-trust-exploitation | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |
| rogue-agent | not-applicable | procage is a library that calls no model and runs no agent; LLM-written code is the adversary inside the child, modelled under STRIDE |

## Mitigations

| ID | Mitigation | Kind | Threats | Requirements | Touchpoints | Status |
|---|---|---|---|---|---|---|
| `mitigation.audit-bounds` | The layout check runs inside the existing walk: no link followed, one device, the cage's walk limit, incomplete past it, names handled as bytes | preventive | `threat.audit-shaped`, `threat.audit-unbounded` | SR-007 | `crates/procage/src/audit.rs` | verified |
| `mitigation.audit-layout` | The handoff audit recognises git directories by layout whatever their name and lists created repositories, created or changed .git files and links, and created or changed control files | detective | `threat.linux-new-names`, `threat.repo-shaped-dir` | SR-006 | `crates/procage/src/audit.rs` | verified |
| `mitigation.case-folded` | Every new entry is case-folded on macOS like the version 1 entries | preventive | `threat.case-variant` | SR-008 | `crates/procage-policy/src/lower/macos.rs` | verified |
| `mitigation.class-scoped-waiver` | trust-handoff stays waivable only by its name; the waiver removes exactly the class and is recorded in the plan and receipt | preventive | `threat.waiver-broadens` | SR-009 | `crates/procage-policy/src/lower/macos.rs`, `crates/procage/src/linux/classes.rs` | verified |
| `mitigation.dot-git-name-deny` | No entry named .git can be created in any form (directory, file, link, rename or link into the name), beside the existing ban on removing or renaming one; on Linux T1 an existing .git file or link is read-only and .git directories stay pinned | preventive | `threat.gitfile-redirect`, `threat.rename-into-git` | SR-001 | `crates/procage-policy/src/presets.rs`, `crates/procage-policy/src/lower/macos.rs`, `crates/procage/src/linux/classes.rs` | verified |
| `mitigation.entry-criterion` | Each candidate is checked against its tool's documentation at a stated version (automatic load, program-starting key, no re-prompt on change) and recorded with its source; failures are dropped before the list is frozen | preventive | `threat.agent-editor-config`, `threat.over-deny` | SR-004 | `specs/053-trust-handoff-v2/research.md`, `site/content/docs/hard-deny.md` | verified |
| `mitigation.exact-entries` | Entries match only their names; a table of legitimate writes (objects, refs, index, HEAD, instruction files, package.json, virtual environments, sibling names) is asserted writable on every lane | preventive | `threat.over-deny` | SR-010 | `crates/procage-policy/src/presets.rs`, `crates/procage/tests/escape_macos.rs`, `crates/procage/tests/escape_linux.rs` | verified |
| `mitigation.git-container-entries` | The directories .git/modules and .git/worktrees and the git directories below them are denied as entries (no create, rename or removal) on macOS and pinned on Linux T1; the audit reports changed control files of one created later | preventive | `threat.container-swap` | SR-014 | `crates/procage-policy/src/presets.rs`, `crates/procage-policy/src/lower/macos.rs`, `crates/procage/src/linux/classes.rs` | verified |
| `mitigation.git-control-files` | commondir and config.worktree in every .git, and config, config.worktree, commondir and hooks of every git directory under .git/modules and .git/worktrees, are write-denied; objects, refs, index, logs and HEAD stay writable | preventive | `threat.nested-control-files` | SR-002 | `crates/procage-policy/src/presets.rs`, `crates/procage-policy/src/lower/macos.rs`, `crates/procage/src/linux/classes.rs` | verified |
| `mitigation.harness-guidance` | The threat model states the harness responsibilities: host git with safe.bareRepository=explicit and core.fsmonitor off on caged output, instruction files, project build files, workspace interpreters, hook paths outside the list protected by the caller | preventive | `threat.repo-shaped-dir`, `threat.unlisted-tool` | SR-013 | `crates/procage/THREAT_MODEL.md`, `site/content/docs/threat-model.md` | verified |
| `mitigation.linux-tiers` | T1 makes existing list-version-2 paths read-only and keeps the class's spawn-snapshot approximation accepted only by name and recorded; T2 refuses a write rule reaching the class unless waived | preventive | `threat.linux-new-names` | SR-005 | `crates/procage/src/linux/classes.rs`, `crates/procage-policy/src/explain/linux.rs` | verified |
| `mitigation.list-v2-entries` | List version 2 adds the hook-manager, agent, editor, dev-container, login-shell and home entries to trust-handoff in every policy | preventive | `threat.hook-manager-scripts`, `threat.agent-editor-config`, `threat.home-config` | SR-003, SR-004 | `crates/procage-policy/src/presets.rs`, `crates/procage-policy/src/lower/macos.rs`, `crates/procage/src/linux/classes.rs` | verified |
| `mitigation.paired-canaries` | One caged canary per route on macOS, Linux T1 and T2, each paired with a control that succeeds where allowed, failing (never skipping) when setup is missing; on macOS a host git status with a core.fsmonitor canary proves the routes closed | detective | `threat.gitfile-redirect`, `threat.nested-control-files`, `threat.vacuous-canary` | SR-012 | `crates/procage/tests/escape_macos.rs`, `crates/procage/tests/escape_linux.rs`, `crates/procage/tests/threat_model.rs` | verified |
| `mitigation.reviewed-docs` | The changelog carries a Security entry and a migration note; a table test compares the docs with the compiled lists; regenerated preset fixtures differ only by new denies | detective | `threat.list-docs-drift`, `threat.silent-tightening` | SR-011 | `CHANGELOG.md`, `site/content/docs/hard-deny.md`, `crates/procage-policy/tests/presets.rs` | verified |

## Security Requirements

### SR-001 (P1) — verified

No entry named .git MUST be creatable by the caged child in any form (directory, regular file, symbolic link, rename or link into the name) unless trust-handoff is waived; on Linux T1 an existing .git file MUST be read-only and every .git directory pinned, and a change to an existing .git symbolic link, which no mount can cover, MUST be reported by the handoff audit.

- **Given** macOS and a writable workspace, **when** the child creates sub/.git as a file, as a symbolic link, as a directory, and renames a prepared directory to sub/.git, **then** each is refused and sub holds no .git entry
- **Given** Linux T1 and a workspace with an existing worktree .git file, **when** the child rewrites or replaces that file, **then** the write fails
- **Given** trust-handoff waived, **when** the child runs git init in a new directory, **then** it succeeds and the receipt lists the waiver
- Mitigations: `mitigation.dot-git-name-deny`
- Tasks: T003 ✓, T005 ✓, T007 ✓, T008 ✓
- Verification `verification.sr-001.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_macos.rs::r39_git_metadata_cannot_be_redirected`

### SR-002 (P1) — verified

The child MUST NOT write .git/commondir, .git/config.worktree, or config, config.worktree, commondir or hooks of any git directory under .git/modules (any depth) or .git/worktrees; objects, refs, index, logs and HEAD there MUST stay writable.

- **Given** macOS and a repository with submodule lib and worktree wt, **when** the child writes .git/commondir, .git/config.worktree, .git/modules/lib/config, .git/modules/lib/hooks/pre-commit and .git/worktrees/wt/commondir, **then** each is refused and .git/objects/ab/x and .git/modules/lib/objects/ab/x are written
- **Given** Linux T1 and the same files existing at spawn, **when** the child writes them, **then** each write fails
- Mitigations: `mitigation.git-control-files`
- Tasks: T003 ✓, T005 ✓, T007 ✓, T008 ✓
- Verification `verification.sr-002.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_macos.rs::r39_git_metadata_cannot_be_redirected`

### SR-003 (P1) — verified

The child MUST NOT write .husky, .githooks, .pre-commit-config.yaml or any lefthook configuration file name in any directory unless trust-handoff is waived.

- **Given** macOS and a writable workspace, **when** the child writes .husky/pre-commit, .githooks/pre-commit, lefthook.yml and .pre-commit-config.yaml, **then** each is refused and husky.md is written
- **Given** Linux T1 and those files existing at spawn, **when** the child writes them, **then** each write fails
- Mitigations: `mitigation.list-v2-entries`
- Tasks: T002 ✓, T009 ✓, T010 ✓
- Verification `verification.sr-003.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_macos.rs::r07_list_v2_entries_are_refused_in_a_writable_workspace`

### SR-004 (P1) — verified

Every agent, editor, dev-container, login-shell and home entry of list version 2 MUST be write-denied, and each MUST be recorded with its documentation source, version and program-starting key; a candidate without them MUST be dropped before the list is frozen.

- **Given** macOS, a writable workspace and a writable home, **when** the child writes .gemini/settings.json, opencode.json, .zed/settings.json, .devcontainer/devcontainer.json, ~/.config/git/config and ~/.config/fish/config.fish, **then** each is refused
- **Given** the list version 2 table in the docs, **when** a test compares it with the compiled list, **then** every entry has a source, version and key
- Mitigations: `mitigation.list-v2-entries`, `mitigation.entry-criterion`
- Tasks: T002 ✓, T009 ✓, T010 ✓, T014 ✓
- Verification `verification.sr-004.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_macos.rs::r07_list_v2_home_entries_are_refused`

### SR-005 (P1) — verified

On Linux T2 a write rule reaching a list-version-2 path MUST be refused with the trust-handoff gap unless waived; on T1 the class's spawn-snapshot approximation MUST be accepted only by name and recorded in the receipt.

- **Given** T2 and a write rule on ~/.config, **when** the cage is made, **then** it fails with the trust-handoff gap
- **Given** T1, a writable workspace and the approximation not accepted, **when** the cage is made, **then** it fails naming the approximation, and with it accepted the receipt records it
- Mitigations: `mitigation.linux-tiers`
- Tasks: T005 ✓, T006 ✓, T008 ✓
- Verification `verification.sr-005.2026-12-18`: test → pass (verified) — `crates/procage-policy/tests/presets.rs::the_t1_trust_handoff_approximation_is_accepted_only_by_name`

### SR-006 (P1) — verified

The handoff audit MUST list every directory with git's layout (HEAD file, objects and refs directories) the run created whatever its name, every .git file or link the run created or changed, and every control file of such a directory the run created or changed.

- **Given** the audit on, on macOS, Linux T1 and T2, **when** the child creates vendor/x with HEAD, objects, refs and config, **then** the audit lists vendor/x as a repository created
- **Given** a bare repository in the writable tree before the run, **when** the child changes its config and adds hooks/post-checkout, **then** the audit lists both
- **Given** a directory named objects without HEAD, **when** the run creates it, **then** it is not listed
- Mitigations: `mitigation.audit-layout`
- Tasks: T011 ✓, T012 ✓
- Verification `verification.sr-006.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_macos.rs::r40_repository_shaped_directories_are_reported`

### SR-007 (P2) — verified

The layout check MUST follow no symbolic link, stay on one device, count against the cage's walk limit and mark a cut walk incomplete; names MUST be handled as bytes.

- **Given** a vendor/x that is a symbolic link to a git directory outside the trees, **when** the audit runs, **then** it reports the link as a link and does not enter it
- **Given** more directories than the walk limit, **when** the audit runs, **then** the result is incomplete, never clean
- **Given** a git directory whose name holds a newline, **when** the audit runs, **then** it is listed exactly
- Mitigations: `mitigation.audit-bounds`
- Tasks: T011 ✓
- Verification `verification.sr-007.2026-12-18`: test → pass (verified) — `crates/procage/src/audit.rs::tests::git_directories_are_found_by_layout`

### SR-008 (P1) — verified

On macOS every new entry MUST deny its case variants.

- **Given** the default case-insensitive volume, **when** the child writes .HUSKY/pre-commit, .Zed/settings.json and creates sub/.GIT, **then** each is refused
- Mitigations: `mitigation.case-folded`
- Tasks: T003 ✓, T007 ✓, T009 ✓
- Verification `verification.sr-008.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_macos.rs::r07_list_v2_entries_are_refused_in_a_writable_workspace`

### SR-009 (P2) — verified

Waiving trust-handoff MUST remove exactly the class's denies and MUST be recorded in the plan and receipt.

- **Given** a policy compiled with and without the trust-handoff waiver, **when** the outputs are compared, **then** they differ only in the class's denies and the receipt lists the waiver
- Mitigations: `mitigation.class-scoped-waiver`
- Tasks: T004 ✓
- Verification `verification.sr-009.2026-12-18`: test → pass (verified) — `crates/procage-policy/tests/presets.rs::the_trust_handoff_waiver_removes_exactly_the_class`

### SR-010 (P2) — verified

Writes outside the entries MUST keep working: objects, refs, index, logs and HEAD of an existing repository, instruction files, package.json, a virtual environment and sibling names of the entries.

- **Given** macOS, Linux T1 and T2 lanes with a writable workspace, **when** the child commits, checks out a branch and writes AGENTS.md, package.json, .venv/bin/python and zed-notes.txt, **then** each succeeds
- Mitigations: `mitigation.exact-entries`
- Tasks: T009 ✓, T010 ✓
- Verification `verification.sr-010.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_macos.rs::r39_git_metadata_cannot_be_redirected`

### SR-011 (P2) — verified

The release MUST carry a Security entry and a migration note naming list version 2, the operations that now need the waiver, HUSKY=0 and the T2 reach of ~/.config; a test MUST compare the documented lists with the compiled ones; the regenerated preset fixtures MUST differ only by new denies.

- **Given** the fixture diff, **when** it is reviewed, **then** every changed line is a trust-handoff deny
- **Given** the docs table and the compiled lists, **when** the table test runs, **then** they agree entry by entry
- Mitigations: `mitigation.reviewed-docs`
- Tasks: T004 ✓, T014 ✓, T016 ✓, T017 ✓
- Verification `verification.sr-011.2026-12-18`: test → pass (verified) — `crates/procage-policy/tests/presets.rs::the_documented_list_version_2_is_the_compiled_one`

### SR-012 (P1) — verified

Each route of SR-001 to SR-006 MUST have a caged canary on macOS, Linux T1 and T2, paired with a control that succeeds where allowed, failing and never skipping when its setup is missing; on macOS a host git status run after the attempts MUST NOT run a core.fsmonitor canary; R-39 and R-40 MUST be published in THREAT_MODEL.md and checked by tests/threat_model.rs.

- **Given** each lane, **when** the canaries run, **then** every route is refused or reported and every control succeeds
- **Given** macOS after the caged attempts, **when** host git status runs in each prepared directory, **then** the fsmonitor canary never runs
- **Given** THREAT_MODEL.md, **when** tests/threat_model.rs runs, **then** R-39 and R-40 are present with existing canaries
- Mitigations: `mitigation.paired-canaries`
- Tasks: T007 ✓, T008 ✓, T009 ✓, T010 ✓, T012 ✓, T013 ✓
- Verification `verification.sr-012.2026-12-18`: test → pass (verified) — `crates/procage/tests/threat_model.rs::gate`

### SR-013 (P2) — verified

The threat model MUST state as harness responsibilities: host git on caged output with safe.bareRepository=explicit and core.fsmonitor off, instruction files, project build and package files, workspace interpreters and packages, and a hooks path outside the list, which the caller protects.

- **Given** THREAT_MODEL.md, **when** it is read, **then** the R-07 and R-40 harness responsibilities name each item
- Mitigations: `mitigation.harness-guidance`
- Tasks: T013 ✓, T015 ✓
- Verification `verification.sr-013.2026-12-18`: review → pass (verified) — `crates/procage/THREAT_MODEL.md:250`

### SR-014 (P1) — verified

The directories .git/modules and .git/worktrees and the git directories directly below them (and below nested modules directories) MUST NOT be created, removed or renamed by the caged child unless trust-handoff is waived; on Linux T1 those existing at spawn MUST be pinned.

- **Given** macOS, a repository with submodule lib and worktree wt, and a directory prepared outside holding config, **when** the child renames .git/modules/lib and .git/worktrees/wt aside, or renames the prepared directory into either name, **then** each rename is refused and the original config is unchanged
- **Given** Linux T1 and the same repository at spawn, **when** the child renames .git/modules/lib aside, **then** the rename fails
- **Given** the same repository, **when** the child commits in the repository, the submodule and the worktree, **then** each commit succeeds
- Mitigations: `mitigation.git-container-entries`
- Tasks: T003 ✓, T005 ✓, T007 ✓, T008 ✓
- Verification `verification.sr-014.2026-12-18`: test → pass (verified) — `crates/procage/tests/escape_macos.rs::r39_git_metadata_cannot_be_redirected`
