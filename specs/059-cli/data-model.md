# Data model: the `procage` command

The command adds no type to the library. Its own records:

| Entity | Fields | Rules |
|---|---|---|
| Effective policy | the policy read (file or preset) + additions | additions are `(flag, value)` pairs, each listed in the summary, the report and `--dry-run`; the receipt's digest is taken over it |
| Addition | `flag` (`--read`, `--write`, `--allow-host`), `value` (path or host) | `--read`/`--write` add `FsRule::tree` on the absolute path; `--allow-host` needs `net: proxy` |
| Run report (v1) | `version`, `started`, `exit {code, signal}`, `ended_by_signal`, `added`, `relaxed`, `policy_writable_by_child`, `coverage`, `violations[] {process, pid, operation, kind, target, denied_by, repeats, suggestion {text, weakens}}`, `error {message, hint}`, `receipt` | readers ignore unknown fields; non-UTF-8 paths as byte arrays |
| Check result (v1) | `version`, `target`, `host`, `enforceable`, `relaxed[]`, `gaps[] {construct, kind, subject, message, accept[], lift}`, `error` | exit 0 / 1 / 2 |
| Explain result (v1) | `version`, `op`, `path`, `target`, `decision`, `by`, `caveat`, `remedy {changes[], accept[]}` | exit 0 / 1 / 2 |
| Diff result (v1) | `version`, `targets[] {target, compared, error, entries[] {direction, ops, paths, by}, settings[]}` | exit 0 / 1 / 2 |
| Policy schema | `policy-v2.json`, `policy.json` (2020-12) | `$id` under `https://hupe1980.github.io/procage/schema/` |

State transitions of a run: parsed → (dry-run: printed, exit 0) →
cage made (or 125) → files opened (or 125) → spawned (or 125/126/127) →
waiting (signals: forwarded, then ended) → exited → rest of the run ended
→ receipt and report written → summary → exit.
