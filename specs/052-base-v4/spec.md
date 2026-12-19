# Feature Specification: Base V4 — quiet records on macOS 27.2 and later

**Feature Branch**: `052-base-v4` (planning directory; commits land on `main`)

**Created**: 2026-12-18

**Status**: Implemented (2026-12-18); amended 2026-12-18 (FR-013, the trust-evaluation lookup); the release gate (T023: the CI lanes and macOS 27.3) is open

**Input**: Base V3 no longer keeps developer-tool records short on macOS 27.2. Measured on macOS 27.2.1 (26B131) with Xcode installed, the caged test that bounds V3's effect fails: V3 cuts the reports of the developer-tool set by about 52 % against V2, where it must cut at least 75 %. V3 is frozen, so the fix is a new base version, V4, measured on every supported macOS release, with a guard that catches the next point release early.

## Context

Base V3 (036) is V2 plus quiet denies (`(with no-report)`) of the benign
probes every program made on macOS 26.6.2. It allows nothing V2 does not.
Its caged test runs a developer-tool set (`ls`, a `sed`/`grep` pipe, `perl`,
`ruby`, `clang` building and running a program, `make --version`) under V2
and V3 and requires V3 to cut the reports (repeats included) by 90 % on
macOS 26 and 75 % elsewhere. It passed on macOS 26.6.2 (94.6 %) and on the
CI lane's macOS 27.0.1 (about 80 %).

Measured on 2026-12-18, macOS 27.2.1 (26B131), Xcode installed, procage
0.8.0, three runs of the set:

| Run | V2 reports | V3 reports | Cut |
|---|---|---|---|
| 1 | 2197 | 1053 | 52 % |
| 2 | 2204 | 1039 | 53 % |
| 3 | 2195 | 1039 | 53 % |

(An earlier run the same day: 2181→1039, 2179→1043, 2186→1048.) What V3
still reports, summed over the three runs (about a third per run):

| Reports | Operation and target |
|---|---|
| 1383 | `system-info` `vfs.disk-space` |
| 1164 | `mach-lookup` `com.apple.lsd.modifydb` |
| 72 + 72 | `file-read-data` `/Library/Developer/PrivateFrameworks/CoreDevice.framework/Versions/A` and `…/A/CoreDevice` |
| 37 | `file-read-metadata` `…/CoreDevice.framework/Versions/A/CoreDevice` |
| 45 | `file-read-data` `~/Library/Preferences/com.apple.dt.xcodebuild.plist` |
| 40 + 33 | `file-read-metadata` `~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist` and `…/com.apple.LaunchServices.plist` |
| 24 + 24 | `file-read-data` `/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A` and `…/A/CoreSimulator` |

Every command of the set still succeeds under V3 on 27.2.1 (the test
asserts it), so none of these denials stops a tool. About 80 reports per
run lie outside the ten printed entries and are not yet listed.

Two of the large entries are of a different kind:

- `com.apple.lsd.modifydb` is a target of the service-handoff class of the
  hard-deny tier. V3 left it reported on purpose (a LaunchServices handoff
  acts outside the sandbox), merged into one entry per process with a
  count. Apple's Xcode shim retries it for as long as it runs, so its count
  swings with host load.
- The LaunchServices and `xcodebuild` preference files lie in the user's
  home. V3 left the shim's reads of user preferences reported, since they
  name user files.

macOS 27.3 (26C62) shipped on 2026-12-14 with a change to privacy consent
(per-folder Full Disk Access, an "ask every time" choice). Its effect on
caged children of a command-line program started from a terminal is not
documented; it has not been measured. The CI lane labelled `xcode-27` ran
macOS 27.0.1 when 0.8.0 was released and may lag behind the newest point
release.

## Clarifications

### Session 2026-12-18

- Q: Change V3, or add V4? → A: Add V4. Bases are frozen once released: a
  change is a new version, never an edit. V1, V2 and V3 stay
  byte-identical, and presets v1–v3 with them.
- Q: Does "byte-identical" cover the hard-deny tier? → A: No. The
  hard-deny tier is not part of a base: its classes carry list versions of
  their own that apply to every policy, presets of every version included
  (the trust-handoff list version 2 of spec 053 regenerated the v1–v4
  preset fixtures, its diff only new denies). V4 itself changes no V1–V3
  rule and no preset v1–v3 line; presets v4 equal presets v3 apart from
  the base whatever list version both carry.
- Q: Quiet denies or allows? → A: Quiet denies only. Every command of the
  set succeeds under V3 on 27.2.1 with all of these refused, so no entry
  has the evidence an allow needs (a tool that fails without it). Allowing
  the free-space query or Apple's private device frameworks would widen
  what caged code reaches for no gain; an allow could also lead a tool
  further into code paths that make new requests. V4 allows nothing V3
  does not (amended below: but the trust-evaluation lookup, FR-013).
- Q: Is `com.apple.lsd.modifydb` silenced in V4? → A: No. It stays a
  reported hard-deny target, as in V3: a quiet rule never covers a target
  of the hard-deny tier or a data class. The record keeps it as one merged
  entry per process, and the bound (below) counts it apart.
- Q: Are the user's preference files silenced? → A: No. Reads under a home
  directory stay reported, as in V3: they name user files, and a harness
  may want to show or grant them.
- Q: How is the free-space query denied quietly? → A: With a filter on the
  information type (SBPL `info-type`), added as a typed filter of the
  policy IR, so only `vfs.disk-space` is quiet and every other
  `system-info` denial stays reported. That libsandbox compiles the filter
  on 26.6 and 27.x, and that it matches what the record names, is to be
  measured (a kernel fact). If it is not accepted, the query stays
  reported; V4 never quiets `system-info` as a whole.
- Q: How wide are the framework rules? → A: The two framework bundles
  only (`CoreDevice.framework` and `CoreSimulator.framework` under
  `/Library/Developer/PrivateFrameworks`), as subpaths, for reads and
  metadata. Not the whole of `/Library/Developer`, which V2 partly allows
  (`CommandLineTools`).
- Q: What decides the rest of the list (the unlisted tail)? → A: The full
  V3 record of the set on 27.2 and 27.3, listed in the research. An entry
  joins V4 only if all hold: every command still succeeds with it refused;
  it is no target of the hard-deny tier or a data class; it is not under a
  home directory, `/Volumes` or a temporary directory; it is named exactly
  (literal, subpath of one bundle, one service name, one information
  type), never by a broad prefix. Entries that fail a rule stay reported
  and are listed with the reason.
- Q: What is the bound, given that the shim's retries swing with load? →
  A: Two numbers per run, both printed: reports outside the hard-deny tier,
  and reports of the hard-deny tier. V4 must cut the first by at least
  90 % against V2 on every measured release (one of three runs, as in V3's
  test). The second is printed, not bounded: it measures a retry loop, not
  the base.
- Q: What happens to V3's failing test? → A: V3 is not changed. Its bound
  is documented as release-specific: 90 % on macOS 26 (where V3 was
  curated) and 75 % on 27.0 (measured on the CI lane). On 27.2 and later
  the V3 test keeps asserting that every command succeeds and that no V3
  quiet probe is reported, prints its cut, and leaves the bound to V4.
- Q: Do presets get v4? → A: Yes. Each preset (`minimal`,
  `agent_readonly`, `agent_workspace`, `build`) gets `v4`: its v3 on Base
  V4, pinned as fixtures. The Python and Node bindings accept version 4.
  Without them a preset user could not reach V4 without rebuilding the
  preset by hand.
- Q: What is V4 on Linux? → A: The same rules as V2 and V3: there are no
  such probes there. `explain` names the construct `base-v4`, exact on both
  Linux tiers, as it names `base-v3`.
- Q: When is V4 frozen? → A: On its first release. Before then it is
  measured on macOS 27.3 too; a benign probe 27.3 adds joins V4 under the
  rules above. A probe a later point release adds after V4 shipped needs a
  V5.
- Q: How is the next point release caught early? → A: Without new
  machinery: the macOS CI job also runs on a weekly schedule, so a new
  runner image is tested without a commit; the V4 test prints the macOS
  version and build and the ten largest remaining entries on every run,
  pass or fail, so a failing lane names the new probes. No list of
  expected entries is kept or diffed.
- Q: Does any of this need an external crate? → A: No. It is rules,
  constants, one typed filter, fixtures and tests in the existing crates.

### Session 2026-12-18 (amendment: HTTPS in a cage)

Found after implementation: on macOS 27.2.1, `/usr/bin/curl` in a cage on
V3 or V4 fails every HTTPS request ("unable to get local issuer
certificate"), through the run's proxy or loopback alike; the one denial
is the Mach lookup of `com.apple.TrustEvaluationAgent`. V4 is not
released, so it may still change (V1–V3 may not).

- Q: Does V4 gain an allow? → A: Yes, exactly one: `mach-lookup` of the
  global name `com.apple.TrustEvaluationAgent` (FR-013). It meets the bar
  the quiet-deny clarification set for an allow: a tool fails without it
  (measured, research R8). With it, curl succeeds and no other denial
  appears: `com.apple.SecurityServer`, `com.apple.ocspd` and keychain
  files are never requested; `com.apple.trustd` and `trustd.agent` are
  allowed since V1. Apple's App Sandbox allows the same lookup to every
  application (`application.sb`).
- Q: Does trust evaluation need the keychains or trust settings read in
  the child? → A: No. The agent runs outside the sandbox, as the user,
  and reads the trust settings itself; the child reads no keychain file.
  The user's keychains stay hard-denied secrets. The limit, documented:
  the answer reflects the user's and the administrator's trust settings
  (a certificate the user marked trusted is trusted in the cage too),
  which is what the same program does outside the cage.
- Q: What else is affected? → A: Nothing else measured: `git` over HTTPS
  (Xcode's, through `git-remote-http`) and `security verify-cert` work on
  V3 and V4 without it; `curl --cacert` with a CA file in the workspace
  works without it. The statements "V4 allows nothing V3 does not"
  (FR-001, FR-012, SR-001, SC-003, US2) become "nothing but this lookup".

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Developer-tool records stay short on macOS 27.2 and later (Priority: P1)

A harness runs `clang`, `make`, `git` and interpreters in a cage on base V4
with violations on, on any supported macOS release. Their records hold no
free-space queries and no probes of Apple's device and simulator
frameworks; what remains is denials worth showing (the LaunchServices
handoff, merged; the user's own files).

**Why this priority**: a record flooded with benign probes hides the
denials a user must see; this is the reason V3 exists, and on 27.2 it no
longer holds.

**Independent Test**: the developer-tool set under V2 and V4 on each
measured release; V4 cuts reports outside the hard-deny tier by at least
90 % against V2, every command succeeds, and no V4 quiet target appears in
any record.

**Acceptance Scenarios**:

1. **Given** base V4 on macOS 27.2.1, **When** the developer-tool set runs,
   **Then** every command succeeds, no record names `vfs.disk-space`,
   `CoreDevice.framework` or `CoreSimulator.framework`, and reports outside
   the hard-deny tier fall by at least 90 % against V2.
2. **Given** base V4, **When** `clang` runs, **Then**
   `com.apple.lsd.modifydb` is still reported, once per process with a
   repeat count, as service handoff.
3. **Given** base V4, **When** `/bin/ls` runs, **Then** its record is empty.
4. **Given** base V4 and a policy that grants read of
   `/Library/Developer`, **When** the child reads the CoreDevice bundle,
   **Then** the read succeeds (the policy's allow wins).

---

### User Story 2 - V4 hides nothing that matters and allows only the trust lookup (Priority: P1)

A security reviewer compares V4 with V3: the only differences are quiet
deny rules and the one allow of FR-013, every one named exactly, none on a hard-deny or data-class target,
none on user files. V4 changes no V1–V3 rule and no preset v1–v3 line.

**Why this priority**: a base that loosened, or a quiet rule that hid an
attack, would trade the record's value for silence.

**Independent Test**: for every reference policy, the V4 profile minus its
no-report rules and the FR-013 allow equals its V2 profile, and minus V4's
added quiet rules and that allow equals its V3 profile; fixtures of V1–V3 and presets v1–v3 match
unchanged; the escape suite passes on base V4 with reporting.

**Acceptance Scenarios**:

1. **Given** every reference policy on V4, **When** rendered, **Then**
   removing V4's added quiet lines and its one allow (FR-013) gives the V3
   profile.
2. **Given** the V4 quiet list, **When** compared with every hard-deny and
   data-class rule, **Then** no target is shared.
3. **Given** a quiet `system-info` rule of an information type other than
   `vfs.disk-space`, **When** a caged child queries free space, **Then** the
   denial is reported (the filter tells types apart; on macOS 27.2.1 no
   unprivileged call makes another type's check observable, so the kernel
   fact proves it this way round).

---

### User Story 3 - Upgrading is one name (Priority: P2)

A preset user changes `build::v3` to `build::v4` (or version 4 in Python or
Node) and gets the shorter record; nothing else changes. The docs say what
V4 silences, on which releases it was measured, and that it allows nothing
more than V3 but the trust-evaluation lookup (FR-013).

**Independent Test**: presets v4 equal presets v3 apart from the base, are
pinned as fixtures, and are reachable from both bindings.

---

### User Story 4 - A new macOS point release is caught before users notice (Priority: P2)

A maintainer learns from CI, within a week of a new runner image and
without a commit, that a point release added benign probes, and sees which.

**Independent Test**: the weekly run executes the V4 test; its output names
the macOS version, the build and the ten largest remaining entries.

### Edge Cases

- A policy that allows a V4 quiet target (a read grant covering the
  CoreDevice bundle; a raw layer allow of `system-info`): the allow wins,
  since quiet denies come first.
- macOS 26.6, where the new probes do not occur: V4's records equal V3's;
  the bound holds as there.
- A host without Xcode (only the Command Line Tools, or neither): the
  framework probes may not occur; the set without `clang` and `make` still
  runs and the bound applies to it.
- The `info-type` filter not accepted by some release's libsandbox: the
  free-space rule is left out of V4 before release (decided on the
  measurement), never replaced by an unfiltered quiet `system-info` deny.
- macOS 27.3's consent change: if a caged child of a terminal-started
  program fails, prompts, or shows new record classes there, the finding
  is recorded with the build; a sandbox denial precedes any consent check,
  which is to be confirmed by measurement.
- The record's cap: V4 changes no cap; fewer entries means fewer drops.
- A host where no per-user trust agent runs (a session without a GUI
  login): launchd answers the V4 lookup "unknown service" rather than the
  sandbox refusing it; curl then behaves as it does outside the cage.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: `Base::V4` MUST lower on macOS to V3's rules plus quiet
  denies of a fixed list of benign probes measured on macOS 27.2.1 and
  27.3, emitted with V3's quiet denies directly after `(deny default)`. It
  MUST allow nothing V3 does not, except the one lookup of FR-013.
- **FR-002**: The V4 quiet list MUST hold: `system-info` of information
  type `vfs.disk-space` (if the filter is accepted, FR-003); `file-read*`
  of the subpaths `/Library/Developer/PrivateFrameworks/CoreDevice.framework`
  and `/Library/Developer/PrivateFrameworks/CoreSimulator.framework`; and
  each further entry of the full 27.2/27.3 record that meets the rules of
  the clarifications (on 27.2.1: `mach-lookup` of `com.apple.analyticsd`,
  `com.apple.analyticsd.messagetracer` and `com.apple.system.logger`;
  services that act on or watch the host outside the cage, such as
  DiskArbitration, FSEvents, `coreservicesd` and distributed notifications,
  stay reported). Each entry MUST be documented with the release and
  build it was measured on.
- **FR-003**: The policy IR MUST gain a typed `info-type` filter for SBPL,
  rendered through the audited escaper; a kernel fact MUST show on each
  macOS lane that libsandbox compiles it and that the free-space query the
  tools make (`statfs`, `getfsstat`, `getattrlist` volume space; refused
  by rounding the figure, the call succeeds) under the quiet rule is
  refused and not reported, while a quiet rule of another information type
  leaves it reported.
- **FR-004**: `com.apple.lsd.modifydb`, every other hard-deny or data-class
  target, and every path under a home directory, `/Volumes` or a temporary
  directory MUST stay reported under V4.
- **FR-005**: On Linux `Base::V4` MUST lower as V2 and V3; `explain` MUST
  name the construct `base-v4`, exact on both tiers.
- **FR-006**: V4 MUST leave V1, V2 and V3 profiles and presets v1–v3
  byte-identical (a hard-deny list version, which tightens every policy, is
  not a base change). Presets MUST gain `v4` (each preset's v3 on Base V4),
  pinned as fixtures, and the Python and Node bindings MUST accept preset
  version 4 and base V4.
- **FR-007**: A caged macOS test MUST run the developer-tool set under V2
  and V4 and assert, in one of three runs, that reports outside the
  hard-deny tier fall by at least 90 %, that every command succeeds and
  that no V4 quiet target is reported. It MUST print, pass or fail, the
  macOS version and build, both counts per base (outside and inside the
  hard-deny tier) and the ten largest remaining entries.
- **FR-008**: V3's shrink test MUST keep V3 unchanged and document its
  bound per release: 90 % on macOS 26, 75 % on 27.0; on every other
  release (27.2 and later; 27.1 was never measured) it asserts success and
  the absence of V3's quiet probes and prints its cut.
- **FR-009**: The macOS CI job MUST also run on a weekly schedule, so a new
  runner image is tested without a commit.
- **FR-010**: The escape suite MUST pass on base V4 with violation
  reporting on every macOS lane, as it does on V3.
- **FR-011**: Before V4's first release it MUST be measured on macOS 26.6
  (CI), 27.0 (CI lane, or the newest image it runs), 27.2.1 (local) and
  27.3 (local, since the CI image may lag); the research MUST hold the full
  V3 and V4 records per release and the 27.3 consent finding.
- **FR-012**: Docs (crate, site, README) MUST list what V4 silences, the
  releases it was measured on, that it allows nothing more than V3 but
  the lookup of FR-013 (and why), and recommend V4 for developer tools.
- **FR-013**: `Base::V4` MUST allow on macOS exactly one Mach service
  beyond V3: `mach-lookup` of the global name
  `com.apple.TrustEvaluationAgent`, named exactly (no prefix). A caged
  test MUST show the lookup refused by the sandbox under V3 and allowed
  under V4, and, where the network reaches a public HTTPS host,
  `/usr/bin/curl` through the run's proxy failing certificate
  verification under V3 and succeeding under V4. V1–V3 stay unchanged;
  no keychain or trust-settings file is allowed.

### Key Entities

- **Base V4**: V3 plus a fixed list of quiet denies and one Mach allow
  (FR-013); frozen at its first release.
- **The V4 quiet list**: entries named exactly (an information type, a
  bundle subpath, a service name, a literal path), each with the release
  and build it was measured on.
- **Presets v4**: each preset's v3 on Base V4.
- **The developer-tool set**: the commands the shrink tests run, with
  `clang` and `make` where developer tools are installed.

<!-- threatspec:begin -->
### Security Requirements *(managed by ThreatSpec — edit threat-model.yaml)*

- **SR-001** (P1): V4 MUST allow nothing V3 does not except the one lookup of SR-008: for every reference policy, the V4 profile minus its added no-report rules and that allow MUST equal the V3 profile; V4 MUST leave the V1, V2 and V3 rules and presets v1-v3 byte-identical (a hard-deny list version tightens every policy and is not a base change); on Linux V4 MUST lower as V2; the escape suite MUST pass on base V4 with reporting.
  - Mitigates: `threat.v4-loosens` via `mitigation.strip-equals-v3`
  - Given every reference policy on V4, when its profile is rendered, then removing V4's added no-report lines and its one trust-evaluation allow gives its V3 profile
  - Given the frozen fixtures, when the tests run, then V1-V3 and presets v1-v3 match, their only differences from before V4 being hard-deny list versions
  - Given base V4 with violation reporting on a macOS lane, when the escape suite runs, then every canary is refused
- **SR-002** (P2): Every V4 quiet entry MUST be named exactly (one information type, one bundle subpath, one service name or one literal) and MUST NOT be a target of a hard-deny rule or data class, or lie under a home directory, /Volumes or a temporary directory; com.apple.lsd.modifydb MUST stay reported.
  - Mitigates: `threat.quiet-hides-attack` via `mitigation.quiet-list-rules`
  - Given the V4 quiet list, when compared with every hard-deny and data-class rule and the excluded roots, then no target is shared and no entry is an unfiltered operation
  - Given clang under base V4, when the record is read, then com.apple.lsd.modifydb is reported as service handoff
- **SR-003** (P2): The info-type filter MUST be proven on every macOS lane before V4 relies on it: it compiles, the vfs.disk-space query is refused without a report, and a system-info denial of a type the quiet rule does not name is still reported; otherwise V4 MUST NOT carry the free-space rule and MUST NOT quiet system-info as a whole. (Amendment: before macOS 27 statfs makes no such query; there the lane proves the filter compiles and the figure stays exact, and the rule is inert.)
  - Mitigates: `threat.info-type-misread` via `mitigation.info-type-fact`
  - Given a quiet deny of system-info for info-type vfs.disk-space, when a caged process queries free space with statfs, then the figure is rounded and no log line names the query
  - Given a quiet deny of system-info for info-type net.link.addr, when a caged process queries free space with statfs, then the query is refused and logged as system-info vfs.disk-space
- **SR-004** (P2): V4's quiet denies MUST come before every allow, so access the caller's policy grants is never refused by them.
  - Mitigates: `threat.quiet-overrides-allow` via `mitigation.quiet-first`
  - Given base V4 and a policy granting read of /Library/Developer, when the child reads the CoreDevice framework bundle, then the read succeeds
- **SR-005** (P2): Preset and binding version N MUST resolve to Base VN exactly, with no catch-all; an unknown preset version MUST be an error.
  - Mitigates: `threat.preset-version-mismatch` via `mitigation.exact-versions`
  - Given each preset at versions 1 to 4, when it is built in Rust, Python and Node, then its base is the version named
  - Given preset version 5, when requested from a binding, then it is an error
- **SR-006** (P2): V4 MUST be measured on macOS 26.6, 27.0, 27.2.1 and 27.3 before its first release, with the full records and the 27.3 consent finding recorded per build; the macOS CI job MUST run weekly, and the V4 test MUST print the macOS version, build and ten largest remaining entries on every run.
  - Mitigates: `threat.point-release-drift` via `mitigation.release-watch`
  - Given the weekly scheduled run, when the V4 test runs on each macOS lane, then its output names the build and the ten largest remaining entries
- **SR-007** (P3): The V4 bound MUST classify a denial as hard-deny tier by the rule that refused it, never by its target text, and MUST print both counts.
  - Mitigates: `threat.bound-masks-regression` via `mitigation.tier-by-rule`
  - Given a record holding one entry refused by a hard-deny rule and one refused by the default deny, both naming a LaunchServices file or service, when the test counts them, then the first counts inside the hard-deny tier and the second outside it
- **SR-008** (P2): Base V4 MUST allow on macOS exactly one Mach service beyond V3, the global name com.apple.TrustEvaluationAgent (no prefix), and no keychain or trust-settings file; under V3 the lookup MUST stay refused.
  - Mitigates: `threat.trust-agent-reach` via `mitigation.one-exact-trust-service`
  - Given a caged child on base V3 and on base V4, when it looks up com.apple.TrustEvaluationAgent, then the sandbox refuses it under V3 (BOOTSTRAP_NOT_PRIVILEGED) and not under V4
  - Given a network that reaches example.com and a cage on V3 and on V4 with the proxy allowing it, when /usr/bin/curl fetches https://example.com, then it fails certificate verification under V3 and returns HTTP 200 under V4
  - Given every reference policy on V4, when its profile is compared with V3's, then the only added allow is the mach-lookup of that one global name
<!-- threatspec:end -->

## Success Criteria *(mandatory)*

- **SC-001**: On macOS 26.6, 27.0, 27.2.1 and 27.3, reports outside the
  hard-deny tier under V4 fall by at least 90 % against V2 for the
  developer-tool set (to be measured; V3 on 27.2.1 is about 52 % for all
  reports), and no V4 quiet target is reported.
- **SC-002**: Every command of the set succeeds under V4 on every measured
  release.
- **SC-003**: For every reference policy, V4 minus its added quiet rules
  and the trust-evaluation allow equals V3; the V1–V3 and presets v1–v3 fixtures are not changed by V4
  (only by hard-deny list versions).
- **SC-004**: The escape suite passes on base V4 with reporting on both
  macOS CI lanes and on the local 27.2.1 and 27.3 hosts; `just ci` and the
  Linux lanes pass.
- **SC-005**: A weekly CI run exists and its V4 test output names the macOS
  build and the ten largest remaining entries.

## Assumptions

- `(with no-report)` keeps its measured meaning on every macOS 27 release
  (pinned by an existing kernel fact on every lane), and an allow later in
  the profile still overrides a quiet deny.
- The set's success under V3 on 27.2.1 means the tools survive the refused
  probes; a tool path outside the set (`xcodebuild` building a project,
  `simctl`, device tools) is out of scope and keeps the existing advice
  (grant it, or run it outside the cage).
- The CI `xcode-27` image's macOS version is whatever the provider ships;
  the lane step prints it, and local measurements cover newer releases.
