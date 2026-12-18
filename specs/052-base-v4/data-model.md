# Data model: 052-base-v4

| Entity | Fields | Rules |
|---|---|---|
| Base V4 (macOS) | V3's quiet rules, V4's three quiet rules, then V2's allows and the `com.apple.TrustEvaluationAgent` lookup | frozen at the first release; minus V4's three lines and that allow it is V3 for every policy |
| Base V4 (Linux) | V2's Landlock rules | equal to V2's plan |
| V4 quiet entry | operation, one exact filter (service name, bundle subpath or information type), measured release and build | not a hard-deny or data-class target; not under a home directory, `/Volumes` or a temporary directory; never an unfiltered operation |
| `Filter::InfoType` | the type string | rendered `(info-type "…")` through the escaper; a value that cannot be quoted is a lowering gap |
| Preset vN | name, version N | base is VN by an exhaustive match; v4 equals v3 apart from base and tag |
| Tool record (test) | reports outside and inside the hard-deny tier, entries | tier by `DeniedBy::HardDeny`, never by target text |
