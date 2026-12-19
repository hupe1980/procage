# Research: 052-base-v4

All measurements on macOS 27.2.1 (26B131), Apple silicon, Xcode installed
(its Command Line Tools report `27.3-27C47`), procage 0.8.0 plus this
feature, outside any other sandbox, unless stated.

## R1 — The full V3 record of the developer-tool set (27.2.1)

Three runs of the set (`ls -la`, a `sed`/`grep` pipe, `perl -e 1`,
`ruby -e 1`, `clang` building and running a program, `make --version`)
under V3, summed:

| Reports | Operation and target | Rule |
|---|---|---|
| 1368 | `system-info` `vfs.disk-space` | default deny |
| 1164 | `mach-lookup` `com.apple.lsd.modifydb` | hard deny (service handoff) |
| 72 + 72 + 36 | `file-read-data` / `-metadata` under `/Library/Developer/PrivateFrameworks/CoreDevice.framework/Versions/A` | default deny |
| 24 + 24 + 12 | the same under `CoreSimulator.framework` | default deny |
| 45 | `file-read-data` `~/Library/Preferences/com.apple.dt.xcodebuild.plist` | default deny |
| 44 + 36 + 24 + 12 | `file-read-*` of `~/Library/Preferences/com.apple.LaunchServices/*.plist` | default deny |
| 24 | `file-write-create` `~/Library/Caches/com.apple.DeveloperTools/27.3-27C47` | default deny |
| 24 | `mach-lookup` `com.apple.DiskArbitration.diskarbitrationd` | default deny |
| 21 × 4 | `file-read-data` of the user's global, `ByHost` and `com.apple.dt.Xcode` preferences | default deny |
| 12 each | `mach-lookup` `com.apple.CoreServices.coreservicesd`, `com.apple.FSEvents`, `com.apple.distributed_notifications@Uv3`, `com.apple.lsd.mapdb` | default deny (`lsd.mapdb`: hard deny) |
| 6, 3, 3 | `mach-lookup` `com.apple.analyticsd.messagetracer`, `com.apple.analyticsd`, `com.apple.system.logger` | default deny |

Per run: V2 about 2,180 reports (1,790 outside the hard-deny tier, 392
inside), V3 about 1,040 (650 outside, 392 inside). Every command succeeds
under V2, V3 and V4. `ls`, `sed`/`grep` and `perl` leave empty records;
`ruby` (`/usr/bin/ruby` goes through the Xcode shim on 27.2), `clang` and
`make` each start `xcodebuild`, which makes every entry above.

**Decision**: the record above is the full list; nothing outside it.

## R2 — Which entries join V4 (the list rules)

| Entry | Joins? | Reason |
|---|---|---|
| `system-info` `vfs.disk-space` | yes | one information type (R3) |
| CoreDevice and CoreSimulator bundles | yes | one bundle subpath each; not under a home, `/Volumes` or a temporary directory |
| `analyticsd`, `analyticsd.messagetracer`, `system.logger` | yes | one service name each; logging and analytics, the class of V3's `logd` and `diagnosticd` |
| `com.apple.lsd.modifydb`, `com.apple.lsd.mapdb` | no | hard-deny target (service handoff) |
| `coreservicesd`, `distributed_notifications@Uv3` | no | they act outside the cage (LaunchServices, other processes' notifications), as V2 left LaunchServices out |
| `DiskArbitration` | no | it can mount, unmount and eject volumes: a service acting outside the cage |
| `FSEvents` | no | it reports file events of the whole host |
| user preferences, `~/Library/Caches` | no | under a home directory |

Every joined entry is named exactly; none is a hard-deny or data-class
target (checked by `v4_quiet_entries_follow_the_list_rules`).

**Alternatives considered**: quieting `DiskArbitration` and `FSEvents` too
(4 % fewer reports outside the tier): rejected, a harness may want to see
reaches for host-wide services, and the bound holds without them.

## R3 — The free-space query and the `info-type` filter

A test program called `statfs("/")`, `getfsstat` and `getattrlist` with
`ATTR_VOL_SPACEAVAIL` under `sandbox-exec`:

| Profile | `statfs` free blocks | `getfsstat` | `getattrlist` available bytes |
|---|---|---|---|
| none | 59,607,366 | — | — |
| `(allow default)` | 59,607,340 | — | — |
| `(allow default)(deny system-info (info-type "net.link.addr"))` | 59,607,339 | — | — |
| `(allow default)(deny system-info (info-type "vfs.disk-space"))` | 59,600,000 | 59,500,000 | 243,712,000,000 |
| `(allow default)(deny system-info)` | 59,600,000 | 59,600,000 | 244,121,600,000 |

(The figures move between calls as the disk changes; a refused query's
figures are multiples of 100,000 blocks.)

- The query is made by `statfs`, `fstatfs`-style volume calls, `getfsstat`
  and volume-space attributes of `getattrlist`. A refused query does not
  fail: the call succeeds with the free space rounded down. Every caller
  keeps working, which is why every command of the set succeeds.
- libsandbox compiles `(info-type "…")` and the kernel tells the types
  apart: a deny of `net.link.addr` leaves the free-space figure exact.
- libsandbox does not validate the type string (`"bogus.type"` compiles).
  procage emits only the constant `vfs.disk-space`; an unknown type would
  match nothing, so a typo can only fail to silence, never widen.
- The two types found in Apple's own profiles under
  `/System/Library/Sandbox/Profiles` are `net.link.addr` and
  `vfs.disk-space`.

**Decision**: `Filter::InfoType`; V4 quiets `vfs.disk-space` only. KF-M31
pins: it compiles, the query is refused (rounded) and not logged, and a
quiet rule of another type leaves it logged.

## R4 — "A query of another information type is reported"

On 27.2.1, `getifaddrs` returns `02:00:00:00:00:00` as every interface's
hardware address even without a sandbox, and `ifconfig` (entitled) is not
affected by a `net.link.addr` deny. No unentitled call made a
`net.link.addr` check observable. **Decision**: the fact and the spec's
scenario prove discrimination with the free-space query under a quiet rule
of the other type (it stays reported); the caged tests cannot make a
`net.link.addr` query and do not try.

## R5 — Base V4 on 27.2.1

The developer-tool set; the bound needs one of three runs, and the first
passed:

| Run | V2 outside / inside | V4 outside / inside | Cut outside |
|---|---|---|---|
| 1 | 1,791 / 392 | 94 / 12 | 94.8 % |

What V4 still reports (one run): the shim's reads of the user's
preferences (`com.apple.dt.xcodebuild.plist` 15, the LaunchServices plists
31, the global and Xcode preferences 28), `com.apple.lsd.modifydb` 8, and
the single host-service lookups of R2. No V3 or V4 quiet target appears.

Side effect, measured: under V4 Xcode's shim retries the LaunchServices
lookup far less (about 2 per `xcodebuild` instead of about 97; one
`make --version`: V3 0.94 s, V4 0.79 s). The retries run alongside the
shim's free-space queries; the cause is not established. The hard-deny
count is printed, not bounded.

## R6 — Releases still to measure

| Release | Where | Status |
|---|---|---|
| 26.6 | CI `macos-26` lane | statfs makes no free-space query (the figure stays exact under a deny default, nothing logged): V4's info-type rule compiles and is inert, so KF-M31 and the caged test expect no query before 27 (amendment); the rest of the lane is the release gate |
| 27.0 (or the newest image) | CI `xcode-27` lane | as above; the lane prints `sw_vers` |
| 27.2.1 (26B131) | local | measured (R1, R3, R5) |
| 27.3 (26C62) | local | not measured: the development host still runs 27.2.1; release gate, with the consent finding |

V4 is frozen at its first release; until then a benign probe 27.3 adds
joins it under the R2 rules.

## R7 — V3's bound per release

V3 is not changed. Its test asserts 90 % (all reports) on macOS 26, 75 % on
27.0, and on other releases (27.2 and later; 27.1 was never measured) asserts only that every command
succeeds and that no V3 quiet probe is reported, and prints its cut
(27.2.1: 52 % of all reports, 64 % outside the hard-deny tier).

## R8 — HTTPS in a cage (27.2.1, amendment)

`/usr/bin/curl` (Apple's build: LibreSSL, with the system's trust
anchors loaded through Security.framework) in a cage on
`agent_readonly` with `Network::Proxy(["example.com"])`, violations on:

| Base | `curl https://example.com` | Denials besides the user's preferences |
|---|---|---|
| V3 | exit 60, "unable to get local issuer certificate" | `mach-lookup com.apple.TrustEvaluationAgent` |
| V4 without the allow | exit 60, same | the same lookup |
| V4 with `com.apple.TrustEvaluationAgent` | exit 0, HTTP 200 | none |

The same on loopback (`Network::Loopback`) against a local `openssl
s_server` with a self-signed certificate: V3 reports the lookup, V4 does
not; both fail verification, as outside the cage (the certificate is not
trusted). `curl --cacert <file in the workspace>` succeeds under V3 and
V4 without the lookup (LibreSSL only). `git ls-remote https://github.com/…`
(Xcode's git) succeeds under V3 and V4. `security verify-cert -L` of a
public chain and of an Apple root succeeds under V3 and V4.
`com.apple.SecurityServer`, `com.apple.ocspd`, `/Library/Keychains`,
`/System/Library/Keychains` and `~/Library/Keychains` are not requested
by any of these runs. `/System/Library/Sandbox/Profiles/application.sb`
lists `com.apple.TrustEvaluationAgent` among the services every App
Sandbox application may look up.

Test: `spawn_macos.rs::v4_lets_tls_clients_evaluate_trust` (the lookup
returns 1100, `BOOTSTRAP_NOT_PRIVILEGED`, under V3, and anything else
under V4; curl end to end where the network allows).
