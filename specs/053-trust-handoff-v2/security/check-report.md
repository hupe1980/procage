## ThreatSpec Check Report

Feature: `specs/053-trust-handoff-v2` (from --feature-dir) · Model: `threat-model.yaml` · Enforcement: `warn`

| ID | Check | Severity | Location | Summary | Recommendation |
|---|---|---|---|---|---|
| F1 | C6 | MEDIUM | `threat-model.yaml#SR-001` | Requirement 'SR-001' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F2 | C6 | MEDIUM | `threat-model.yaml#SR-002` | Requirement 'SR-002' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F3 | C6 | MEDIUM | `threat-model.yaml#SR-003` | Requirement 'SR-003' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F4 | C6 | MEDIUM | `threat-model.yaml#SR-004` | Requirement 'SR-004' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F5 | C6 | MEDIUM | `threat-model.yaml#SR-005` | Requirement 'SR-005' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F6 | C6 | MEDIUM | `threat-model.yaml#SR-006` | Requirement 'SR-006' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F7 | C6 | MEDIUM | `threat-model.yaml#SR-007` | Requirement 'SR-007' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F8 | C6 | MEDIUM | `threat-model.yaml#SR-008` | Requirement 'SR-008' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F9 | C6 | MEDIUM | `threat-model.yaml#SR-009` | Requirement 'SR-009' has no verification entry (all tasks are done but nothing verifies it) | Run the converge command after implementation or record evidence |
| F10 | C6 | MEDIUM | `threat-model.yaml#SR-010` | Requirement 'SR-010' has no verification entry (all tasks are done but nothing verifies it) | Run the converge command after implementation or record evidence |
| F11 | C6 | MEDIUM | `threat-model.yaml#SR-011` | Requirement 'SR-011' has no verification entry (all tasks are done but nothing verifies it) | Run the converge command after implementation or record evidence |
| F12 | C6 | MEDIUM | `threat-model.yaml#SR-012` | Requirement 'SR-012' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F13 | C6 | MEDIUM | `threat-model.yaml#SR-013` | Requirement 'SR-013' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F14 | C6 | MEDIUM | `threat-model.yaml#SR-014` | Requirement 'SR-014' has no verification entry (all tasks are done but nothing verifies it; HIGH once converge has run) | Run the converge command after implementation or record evidence |
| F15 | C9 | MEDIUM | `spec.md` | spec.md changed since the model was generated: Feature Specification: Trust-handoff lists version 2 — redirected git metadata, hook managers and code-running tool configuration, User Scenarios & Testing › User Story 1 - Git metadata cannot be redirected (Priority: P1) | Re-run the model command; if you reviewed the edit and it changes nothing modelled, run `threatspec.sh rehash --feature-dir specs/053-trust-handoff-v2` |

**Metrics**

- threats: 18
- mitigations: 14
- requirements: 14
- requirements with tasks: 14
- requirements verified: 0
- decisions: 0
- threats by severity: critical 1, high 11, medium 5, low 1
- findings: medium 15

**Next actions**

- Resolve HIGH findings before implementation; MEDIUM may proceed with a note.
