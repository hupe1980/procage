# Threat Model: A procage command to try, debug and script a policy, and a published JSON Schema

**Feature**: `059-cli` · **Generated**: 2026-12-18T23:03:08Z · **Profiles**: stride, llm, agent · **Canonical**: `threat-model.yaml`

> Rendered by ThreatSpec. Edit `threat-model.yaml`, not this file.

## Summary

| Threats | Critical | High | Medium | Low | Needs clarification | Not applicable | Mitigations | Requirements | Decisions |
|---|---|---|---|---|---|---|---|---|---|
| 16 | 0 | 2 | 9 | 5 | 0 | 28 | 13 | 13 | 0 |

## Actors

| ID | Name | Trust | Description |
|---|---|---|---|
| `actor.caged-code` | Arbitrary code in the command run under the cage and its descendants (an agent's commands, build scripts) | untrusted |  |
| `actor.registry-attacker` | Anyone who can publish a crate on crates.io or plant files a user may install | untrusted |  |
| `actor.user` | The developer or script that invokes procage and reads its output, report and exit status | trusted |  |

## Trust Zones

| ID | Name | Trust rating | Description |
|---|---|---|---|
| `tz.cage` | The caged command and its descendants | 5 |  |
| `tz.cli` | The procage process: the user's own, unconfined process that builds the cage, spawns and reports | 90 |  |
| `tz.registry` | crates.io and the release pipeline that publishes to it | 60 |  |
| `tz.user` | The user's files outside the cage, terminal and scripts | 90 |  |

## Assets

| ID | Name | Type | Classification | C / I / A | Source |
|---|---|---|---|---|---|
| `asset.binary` | The installed procage binary and its dependency graph | tool | internal | 30 / 90 / 30 | spec.md#FR-018 |
| `asset.effective-policy` | The policy a run is actually caged by: what was asked, nothing weaker | capability | internal | 10 / 95 / 20 | spec.md#FR-003 |
| `asset.exit-outcome` | The exit status and the report a script branches on | log | internal | 10 / 75 / 20 | spec.md#Clarifications |
| `asset.helper-claim` | The published claim that the library needs no sandbox helper binary | config | public | 0 / 60 / 0 | spec.md#Context |
| `asset.schema` | The published JSON Schema of the policy format | config | public | 0 / 50 / 20 | spec.md#FR-014 |
| `asset.terminal-summary` | The human summary the user reads after a run (enforcement state, violations, suggestions) | log | internal | 10 / 70 / 10 | spec.md#FR-005 |
| `asset.user-files` | Files of the user the command writes or reads outside the cage (report, receipt, policy files) | file | internal | 40 / 85 / 30 | spec.md#FR-006 |

## Components

| ID | Name | Type | Trust zone | Source |
|---|---|---|---|---|
| `component.analysis` | check, explain, diff, lower, preset: the library's reader, lowering, fit, explain and diff | application | `tz.cli` | spec.md#FR-008 |
| `component.cli` | Argument parsing (std only, OS strings) and subcommand dispatch | application | `tz.cli` | spec.md#FR-001 |
| `component.library` | The procage library the command links, which caged the child in the command's own process | library | `tz.cli` | spec.md#Context |
| `component.policy-reader` | The library's policy reader (versioned, refuses unknown fields; accepts an ignored $schema key) | library | `tz.cli` | spec.md#FR-015 |
| `component.release` | The release workflow that publishes procage-cli with the library | service | `tz.registry` | spec.md#FR-019 |
| `component.report-writer` | Human summary on standard error, receipt and JSON report files | application | `tz.cli` | spec.md#FR-006 |
| `component.run` | run: composes the effective policy, builds the cage (new or fit), spawns, forwards signals, collects violations and the receipt | application | `tz.cli` | spec.md#FR-002 |
| `component.schema` | Hand-written JSON Schema files, their tests, and their publication on the site and by procage schema | library | `tz.cli` | spec.md#FR-014 |

## Data Flows

| ID | Name | From | To | Assets | Crosses |
|---|---|---|---|---|---|
| `flow.args` | The user passes arguments, policy files and the command | `actor.user` | `component.cli` | `asset.effective-policy` | `tz.user`, `tz.cli` |
| `flow.install` | The user installs procage-cli from crates.io | `component.release` | `actor.user` | `asset.binary` | `tz.registry`, `tz.user` |
| `flow.policy-read` | The command reads a policy file (possibly in a tree an earlier caged run could write) | `tz.user` | `component.policy-reader` | `asset.user-files`, `asset.effective-policy` | `tz.user`, `tz.cli` |
| `flow.schema` | Editors and users fetch the schema from the site or from procage schema | `component.schema` | `actor.user` | `asset.schema` | `tz.cli`, `tz.user` |
| `flow.spawn` | The command cages and spawns the child through the library | `component.run` | `tz.cage` | `asset.effective-policy` | `tz.cli`, `tz.cage` |
| `flow.summary` | Summary to the terminal, report and receipt files, exit status to the script | `component.report-writer` | `actor.user` | `asset.terminal-summary`, `asset.exit-outcome`, `asset.user-files` | `tz.cli`, `tz.user` |
| `flow.violations` | Violations (child-chosen paths and process names) and the exit status return to the command | `tz.cage` | `component.run` | `asset.terminal-summary`, `asset.exit-outcome` | `tz.cage`, `tz.cli` |

```mermaid
flowchart LR
    actor_caged_code(["Arbitrary code in the command run under the cage and its descendants (an agent's commands, build scripts)"])
    actor_registry_attacker(["Anyone who can publish a crate on crates.io or plant files a user may install"])
    actor_user(["The developer or script that invokes procage and reads its output, report and exit status"])
    subgraph tz_cage["The caged command and its descendants"]
    end
    subgraph tz_cli["The procage process: the user's own, unconfined process that builds the cage, spawns and reports"]
        component_analysis["check, explain, diff, lower, preset: the library's reader, lowering, fit, explain and diff"]
        component_cli["Argument parsing (std only, OS strings) and subcommand dispatch"]
        component_library["The procage library the command links, which caged the child in the command's own process"]
        component_policy_reader["The library's policy reader (versioned, refuses unknown fields; accepts an ignored $schema key)"]
        component_report_writer["Human summary on standard error, receipt and JSON report files"]
        component_run["run: composes the effective policy, builds the cage (new or fit), spawns, forwards signals, collects violations and the receipt"]
        component_schema["Hand-written JSON Schema files, their tests, and their publication on the site and by procage schema"]
    end
    subgraph tz_registry["crates.io and the release pipeline that publishes to it"]
        component_release["The release workflow that publishes procage-cli with the library"]
    end
    subgraph tz_user["The user's files outside the cage, terminal and scripts"]
    end
    actor_user -->|"The user passes arguments, policy files and the command"| component_cli
    component_release -->|"The user installs procage-cli from crates.io"| actor_user
    tz_user -->|"The command reads a policy file (possibly in a tree an earlier caged run could write)"| component_policy_reader
    component_schema -->|"Editors and users fetch the schema from the site or from procage schema"| actor_user
    component_run -->|"The command cages and spawns the child through the library"| tz_cage
    component_report_writer -->|"Summary to the terminal, report and receipt files, exit status to the script"| actor_user
    tz_cage -->|"Violations (child-chosen paths and process names) and the exit status return to the command"| component_run
```

## Threats

| ID | Threat | Category | Technique | Severity | Status | Mitigations | Mappings | Source |
|---|---|---|---|---|---|---|---|---|
| `threat.policy-self-widening` | A caged run edits the policy file in a tree it may write, and the next procage run uses the widened policy | Elevation of Privilege | privilege-escalation-via-config | **high** | mitigated | `mitigation.writable-policy-warning` |  | spec.md#Edge-Cases |
| `threat.report-path-redirect` | Caged code plants a symbolic link at the report or receipt path, so the unconfined command writes or truncates another file of the user after the run | Tampering | data-tampering-at-rest | **high** | mitigated | `mitigation.report-open-first` |  | spec.md#Edge-Cases |
| `threat.ambient-config` | A configuration file or environment variable (planted by a caged run in a workspace or inherited from a shell) silently changes the policy or options of a later run | Elevation of Privilege | privilege-escalation-via-config | **medium** | mitigated | `mitigation.explicit-inputs` |  | spec.md#FR-016 |
| `threat.crate-name-squat` | Someone publishes procage-cli or a look-alike first, and users who follow the install line get another binary | Tampering, Spoofing | dependency-compromise | **medium** | open | `mitigation.reserve-and-scope` |  | spec.md#Assumptions |
| `threat.first-publish-token` | The API token needed for the new crate's first publish is broad or left valid, and leaks from the release pipeline | Tampering | dependency-compromise | **medium** | open | `mitigation.reserve-and-scope` |  | spec.md#Assumptions |
| `threat.new-dependency` | An argument-parsing or output crate added for convenience brings a compromised or vulnerable crate into a binary that cages untrusted code | Tampering | dependency-compromise | **medium** | open | `mitigation.std-only` |  | spec.md#Clarifications |
| `threat.schema-drift` | The schema accepts a document the reader refuses, omits a field, or lacks a version the reader accepts, and a tool or user treats the schema as the authority | Tampering | stale-derived-state | **medium** | mitigated | `mitigation.schema-two-way-tests` |  | spec.md#FR-014 |
| `threat.signal-mask-leaks` | A signal mask procage sets to receive signals on a thread is inherited by the caged command, so the forwarded SIGINT or SIGTERM never reaches it and the run cannot be interrupted | Denial of Service | resource-exhaustion | **medium** | mitigated | `mitigation.forward-and-end` |  | plan.md#5-run--runrs |
| `threat.silent-weakening` | The command runs a weaker cage than asked: it applies a relaxation or approximation on its own, or a flag adds rules the summary and the receipt do not show | Elevation of Privilege | broken-access-control | **medium** | mitigated | `mitigation.named-consent-only` |  | spec.md#FR-004 |
| `threat.suggestion-bait` | Caged code provokes denials (a shell start-up file, a hook directory) so that the printed suggestions lead the user to widen the policy | Elevation of Privilege | privilege-escalation-via-config | **medium** | mitigated | `mitigation.suggest-show-only` |  | spec.md#FR-005 |
| `threat.terminal-escape` | Caged code chooses paths or process names with terminal control sequences that rewrite or hide lines of the summary (a weakening suggestion, the enforcement state) | Tampering | output-integrity | **medium** | mitigated | `mitigation.escape-child-text` |  | spec.md#FR-017 |
| `threat.exit-confusion` | A script reads a refused cage or a signal death as the command's success, or a cage failure as the command's own status | Tampering | output-integrity | **low** | mitigated | `mitigation.exit-table` |  | spec.md#Clarifications |
| `threat.helper-claim-erodes` | The library or a binding starts relying on the binary (shelling out, looking it up), or docs present it as required, so the no-helper claim becomes false | Tampering | output-integrity | **low** | mitigated | `mitigation.no-library-dependency` |  | spec.md#Context |
| `threat.oversized-input` | A huge or endless policy document (a file or standard input) exhausts memory or hangs check and run | Denial of Service | resource-exhaustion | **low** | mitigated | `mitigation.input-cap` |  | spec.md#Edge-Cases |
| `threat.run-outlives-interrupt` | On Ctrl-C or termination the command exits while caged descendants keep running and no receipt is written | Denial of Service | resource-exhaustion | **low** | mitigated | `mitigation.forward-and-end` |  | spec.md#FR-007 |
| `threat.schema-key-loophole` | Accepting a $schema key loosens the reader: another unknown key or a non-string value is accepted, or the value changes how a policy is read | Tampering | injection | **low** | mitigated | `mitigation.schema-two-way-tests` |  | spec.md#FR-015 |

### Techniques evaluated without findings

| Technique | Disposition | Reason |
|---|---|---|
| credential-theft | not-applicable | no authentication surface in the command; the one-time publishing token of the release is modelled as threat.first-publish-token under dependency-compromise |
| identity-spoofing | not-applicable | no authentication and no network boundary in the command itself; a look-alike crate is modelled as threat.crate-name-squat |
| signature-domain-confusion | not-applicable | nothing is signed; receipts are unsigned records, as the library documents |
| integrity-check-mistaken-for-authentication | no-threat-detected | checked component.report-writer: the receipt carries a policy digest that identifies the effective policy; the command presents it as the caller's unsigned record, never as an attestation |
| data-tampering-in-transit | not-applicable | no data in transit; the command reads local files and writes local files |
| durability-failure | no-threat-detected | checked component.report-writer: a report cut short by a killed command is not valid JSON and readers refuse it; the exit status carries the outcome independently |
| unsafe-build-configuration | no-threat-detected | checked component.cli: the binary is built with one fixed feature set of the library (proxy on), which the CI build and tests exercise; no user-selectable features |
| missing-audit-trail | no-threat-detected | checked component.run: the receipt is the library receipt, its digest names the effective policy including command-line additions (threat.silent-weakening covers additions not shown) |
| sensitive-data-exposure | no-threat-detected | checked component.report-writer: reports and receipts are created with mode 0600; they hold no environment value or argument; violation paths are paths the child itself chose; policy paths only when the library option asks |
| cross-tenant-leak | not-applicable | single user per invocation; the command holds no state between runs |
| operational-degradation | not-applicable | no external dependency at run time; the command talks to no service |
| prompt-injection-direct | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| prompt-injection-indirect | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| sensitive-information-disclosure | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| excessive-agency | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| model-supply-chain | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| training-data-poisoning | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| unbounded-consumption | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| misinformation | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| hidden-context-exposure | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| vector-embedding-weakness | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| improper-output-handling | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| model-extraction | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| goal-hijack | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| tool-misuse | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| identity-privilege-abuse | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| agentic-supply-chain | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| unexpected-code-execution | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| memory-context-poisoning | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| insecure-inter-agent-communication | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| cascading-failure | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| human-agent-trust-exploitation | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |
| rogue-agent | not-applicable | the procage command calls no model and runs no agent; model-written code is the adversary inside the caged child, modelled under STRIDE |

## Mitigations

| ID | Mitigation | Kind | Threats | Requirements | Touchpoints | Status |
|---|---|---|---|---|---|---|
| `mitigation.escape-child-text` | Control characters in child-chosen text are escaped in human output; JSON output is escaped by the serializer | preventive | `threat.terminal-escape` | SR-003 | `crates/procage-cli/src/out.rs`, `crates/procage-cli/src/run.rs` | verified |
| `mitigation.exit-table` | The exit code table (passthrough, 128+N, 125, 126, 127; 0/1/2) is fixed, tested per case, and the report says whether the command started | preventive | `threat.exit-confusion` | SR-007 | `crates/procage-cli/src/main.rs`, `crates/procage-cli/src/run.rs` | verified |
| `mitigation.explicit-inputs` | The command reads no configuration file and no environment variable that changes a policy or option | preventive | `threat.ambient-config` | SR-006 | `crates/procage-cli/src/args.rs`, `crates/procage-cli/src/source.rs` | verified |
| `mitigation.forward-and-end` | SIGINT, SIGTERM and SIGHUP are caught by a handler that only writes their number to a pipe, read by one thread; no mask is blocked, so the command starts with its usual signal state; the first signal is passed to the run's process group, a second ends the run through the library; the files are written before exit | preventive | `threat.run-outlives-interrupt`, `threat.signal-mask-leaks` | SR-008 | `crates/procage-cli/src/sys.rs`, `crates/procage-cli/src/run.rs` | verified |
| `mitigation.input-cap` | Policy input is read up to 1 MiB and refused beyond | preventive | `threat.oversized-input` | SR-012 | `crates/procage-cli/src/source.rs` | verified |
| `mitigation.named-consent-only` | No relaxation or approximation without --relax or --accept; every rule a flag adds is listed in the summary, the report and --dry-run, and is in the policy the receipt's digest names | preventive | `threat.silent-weakening` | SR-002 | `crates/procage-cli/src/run.rs`, `crates/procage-cli/src/source.rs`, `crates/procage-cli/src/target.rs` | verified |
| `mitigation.no-library-dependency` | No library or binding code path starts or looks up the binary; docs describe it as optional and keep the no-helper claim | preventive | `threat.helper-claim-erodes` | SR-013 | `crates/procage/src`, `bindings`, `README.md`, `site/content/docs/cli.md` | verified |
| `mitigation.report-open-first` | Report and receipt files are created (mode 0600) before the command starts with O_NOFOLLOW and O_CLOEXEC, refused unless regular files, kept closed to the child, written after it ends; a path the cage lets the child write is refused | preventive | `threat.report-path-redirect` | SR-001 | `crates/procage-cli/src/run.rs` | verified |
| `mitigation.reserve-and-scope` | The release workflow publishes procage-cli with the library; its first publish uses a token scoped to that crate and revoked after Trusted Publishing is set; docs give the exact install line | preventive | `threat.crate-name-squat`, `threat.first-publish-token` | SR-011 | `.github/workflows/release.yml`, `crates/procage-cli/README.md` | required |
| `mitigation.schema-two-way-tests` | Tests check the schema against the reader in both directions and per version; the command validates only with the reader; the $schema key is a string, ignored, never emitted, and the only key added | preventive | `threat.schema-drift`, `threat.schema-key-loophole` | SR-009 | `crates/procage-cli/schema/policy-v2.json`, `crates/procage-cli/schema/policy.json`, `crates/procage-cli/tests/schema.rs`, `crates/procage-policy/src/format.rs` | verified |
| `mitigation.std-only` | No crate beyond the library's own graph and serde_json (libc is the library's); the schema validator is a dev-dependency; the dependency gate checks the graph | preventive | `threat.new-dependency` | SR-010 | `crates/procage-cli/Cargo.toml`, `justfile` | required |
| `mitigation.suggest-show-only` | Suggestions are printed as the library phrases them, weakening ones marked, under a heading that names the child as their source; nothing applies them | preventive | `threat.suggestion-bait` | SR-004 | `crates/procage-cli/src/run.rs` | verified |
| `mitigation.writable-policy-warning` | run asks explain whether the child may write the policy file and warns in the summary and the report when it may | detective | `threat.policy-self-widening` | SR-005 | `crates/procage-cli/src/run.rs` | verified |

## Security Requirements

### SR-001 (P1) — verified

run MUST open the receipt and report files before the command starts, with mode 0600 and without following a symbolic link, MUST keep them closed to the child, and MUST refuse (exit 125) a path the policy lets the child write.

- **Given** a policy that lets the child write DIR, **when** run is called with --report DIR/r.json, **then** nothing runs and the exit status is 125
- **Given** an existing symbolic link at the report path pointing to another file, **when** run is called, **then** it is refused and the link target is unchanged
- **Given** a command that replaces the report path with a link during the run, **when** the run ends, **then** the report is in the file opened at start and the link target is unchanged
- Mitigations: `mitigation.report-open-first`
- Tasks: T010 ✓, T011 ✓
- Verification `verification.sr-001.2026-12-18`: test → pass (verified) — `crates/procage-cli/tests/run.rs::report_files_are_safe_from_the_child`

### SR-002 (P1) — verified

run MUST NOT apply a relaxation or accept an approximation that is not named with --relax or --accept, and every rule added by --read, --write, --grant or --allow-host MUST appear in the summary, the report and --dry-run output, and in the policy whose digest the receipt holds.

- **Given** a policy with a gap on this host, **when** run is called without --relax, **then** nothing runs, exit 125, and the gap with its accepting argument is listed
- **Given** --write /tmp/x on a policy file, **when** run --dry-run is called and then run, **then** the printed policy holds the rule, the summary lists it, and the receipt digest equals the digest of the printed policy with the relaxations the report lists (none unless named with --relax) applied
- Mitigations: `mitigation.named-consent-only`
- Tasks: T006 ✓, T009 ✓, T011 ✓
- Verification `verification.sr-002.2026-12-18`: test → pass (verified) — `crates/procage-cli/tests/run.rs::additions_are_listed_and_in_the_receipts_digest`

### SR-003 (P1) — verified

Human output MUST escape control characters in every child-chosen text (paths, process names, operations) before writing it to the terminal.

- **Given** a caged command that is denied a path containing ESC [2K and a carriage return, **when** the summary is printed, **then** the bytes appear escaped and no line of the summary is overwritten
- Mitigations: `mitigation.escape-child-text`
- Tasks: T005 ✓, T011 ✓, T020 ✓
- Verification `verification.sr-003.2026-12-18`: test → pass (verified) — `crates/procage-cli/tests/run.rs::denials_are_escaped_and_suggestions_marked`

### SR-004 (P2) — verified

run MUST print suggestions without applying them, mark each weakening suggestion, and MUST NOT write any policy file.

- **Given** a run denied by a protect rule and by a missing grant, **when** the summary is printed, **then** both suggestions appear, the protect one marked as weakening, and the policy file is byte-identical
- Mitigations: `mitigation.suggest-show-only`
- Tasks: T009 ✓, T011 ✓
- Verification `verification.sr-004.2026-12-18`: test → pass (verified) — `crates/procage-cli/tests/run.rs::denials_are_escaped_and_suggestions_marked`

### SR-005 (P2) — verified

run MUST warn in the summary and set policy_writable_by_child in the report when the policy lets the child write the policy file.

- **Given** a policy file inside the workspace agent_workspace makes writable, **when** run is called, **then** the warning is printed and the report field is true
- Mitigations: `mitigation.writable-policy-warning`
- Tasks: T009 ✓, T011 ✓
- Verification `verification.sr-005.2026-12-18`: test → pass (verified) — `crates/procage-cli/tests/run.rs::a_policy_the_child_may_rewrite_is_called_out`

### SR-006 (P1) — verified

The command MUST NOT read any configuration file or environment variable that changes a policy or an option.

- **Given** procage-like files in the working directory and home and environment variables named PROCAGE_*, **when** run --dry-run is called, **then** the effective policy is identical to the one without them
- Mitigations: `mitigation.explicit-inputs`
- Tasks: T003 ✓, T021 ✓
- Verification `verification.sr-006.2026-12-18`: test → pass (verified) — `crates/procage-cli/tests/cli.rs::no_file_or_variable_changes_the_effective_policy`

### SR-007 (P1) — verified

Exit codes MUST follow the published table: run passes the command's status through, 128+N for signal N, 125 when the command was not started under the cage, 126 and 127 for not executable and not found; check, explain and diff return 0, 1 or 2; a refused cage MUST never exit 0.

- **Given** commands exiting 0, 1, 3, 125 and 255 and one killed by SIGTERM, **when** each is run, **then** procage exits 0, 1, 3, 125, 255 and 143, and the report's started field is true for all
- **Given** a gap, a missing program and a non-executable file, **when** run is called, **then** the exit statuses are 125, 127 and 126 and started is false
- Mitigations: `mitigation.exit-table`
- Tasks: T003 ✓, T007 ✓, T009 ✓, T011 ✓, T013 ✓, T015 ✓, T020 ✓
- Verification `verification.sr-007.2026-12-18`: test → pass (verified) — `crates/procage-cli/tests/run.rs::the_commands_status_passes_through`

### SR-008 (P2) — verified

On SIGINT, SIGTERM or SIGHUP run MUST pass the signal to the command, end every process of the run, write the receipt and report, and exit as specified.

- **Given** a command that forks a descendant ignoring SIGINT, **when** run receives SIGINT, **then** no process of the run remains, the receipt is written and the exit status is 130
- **Given** a caged command that traps SIGTERM and exits 7, **when** procage receives SIGTERM once, **then** the command's trap runs and procage exits 7
- **Given** a caged command that ignores SIGINT, **when** procage receives SIGINT twice, **then** the run ends after the second and procage exits 130
- Mitigations: `mitigation.forward-and-end`
- Tasks: T008 ✓, T011 ✓
- Verification `verification.sr-008.2026-12-18`: test → pass (verified) — `crates/procage-cli/tests/run.rs::an_interrupt_is_passed_on_and_ends_the_run`

### SR-009 (P2) — verified

The schema MUST accept every policy the library writes and every version the reader accepts, every invalid fixture MUST be refused by both, the command MUST validate only with the reader, and the reader MUST accept only a string $schema key in addition to the format's fields, ignore its value and never emit it.

- **Given** every preset version, the fixtures and generated policies, **when** they are validated against the schema, **then** all pass
- **Given** invalid fixtures (unknown field, version 0 and 99, relative path), **when** they are validated and read, **then** both refuse them
- **Given** a policy with $schema set to a number or with a second unknown key, **when** it is read, **then** it is refused; with a string $schema it is read and written back without it
- Mitigations: `mitigation.schema-two-way-tests`
- Tasks: T004 ✓, T016 ✓, T017 ✓
- Verification `verification.sr-009.2026-12-18`: test → pass (verified) — `crates/procage-cli/tests/schema.rs::valid_fixtures_pass_both`

### SR-010 (P1) — not verified (latest: pending-ci)

The procage-cli crate MUST add no crate to the published dependency graph beyond the procage library's own graph and serde_json; the schema validator MUST be a dev-dependency only.

- **Given** the published dependency graph of procage-cli, **when** the dependency gate runs, **then** every crate in it is procage, a crate of procage's own normal graph, or serde_json
- Mitigations: `mitigation.std-only`
- Tasks: T001 ✓, T023 ✓
- Verification `verification.sr-010.2026-12-18`: ci → pending (pending-ci) — `specs/059-cli/security/records/SR-010-20261218T230850Z.json`

### SR-011 (P1) — not verified (latest: pending-ci)

The release workflow MUST publish procage-cli together with the library; the first publish MUST use a token scoped to that crate that is revoked once Trusted Publishing is configured; the docs MUST name the exact install command.

- **Given** the first release with the command, **when** it is published, **then** procage-cli exists on crates.io from this repository, the token is revoked, and later releases publish it through Trusted Publishing
- Mitigations: `mitigation.reserve-and-scope`
- Tasks: T024 ✓, T026 ✓
- Verification `verification.sr-011.2026-12-18`: ci → pending (pending-ci) — `specs/059-cli/security/records/SR-011-20261218T230852Z.json`

### SR-012 (P3) — verified

The command MUST refuse a policy document larger than 1 MiB without reading further.

- **Given** an endless stream on standard input, **when** check - is called, **then** it fails with exit 2 after reading at most 1 MiB
- Mitigations: `mitigation.input-cap`
- Tasks: T004 ✓, T013 ✓
- Verification `verification.sr-012.2026-12-18`: test → pass (verified) — `crates/procage-cli/tests/cli.rs::check_stops_reading_after_one_mebibyte`

### SR-013 (P2) — verified

No code path of the library or the bindings MUST start, look up or require the procage binary, and the README and the site MUST describe it as optional while keeping the no-helper-binary claim.

- **Given** the library and bindings sources, **when** they are searched for spawning or locating procage, **then** nothing is found, and the library's tests pass with the binary absent
- Mitigations: `mitigation.no-library-dependency`
- Tasks: T022 ✓, T026 ✓
- Verification `verification.sr-013.2026-12-18`: review → pass (verified) — `crates/procage-cli/tests/cli.rs::the_library_never_starts_the_command`
