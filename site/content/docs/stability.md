+++
title = "Stability and versions"
description = "What procage keeps stable: the versioned policy, receipt and CLI JSON formats, what a reader must accept, the Rust API rules and the MSRV policy."
weight = 115

[extra]
seo_title = "Stability: policy, receipt and JSON formats, MSRV · procage"
group = "Guides"
nav = "Stability"
+++

Every document procage writes or reads carries a `version`. A change that an older reader would misread gets a new version; anything else keeps it.

## Formats

| Format | Version | Reader |
|---|---|---|
| Policy JSON | 2 | strict: unknown fields and versions refused |
| Receipt JSON | 1 | strict |
| `procage check`, `explain`, `diff` `--json` | 1 | tolerant: new fields may appear |
| `procage run --report` | 1 | tolerant |

- **Strict** formats are security decisions. `Policy` and `Receipt::from_json` refuse a field or version they do not know, so a policy written for a newer procage never runs with part of it ignored. The [JSON Schema](https://hupe1980.github.io/procage/schema/policy.json) has one file per policy version and validates exactly what the reader accepts.
- **Tolerant** formats are reports. A new field can appear in the same version; read the fields you need and ignore the rest. A removed or renamed field, or a changed meaning, is a new version.
- A new field, in a strict format or in a policy, limit or option type of the API, defaults to what earlier releases did and never grants more than they did. `Policy::default()` denies everything.

Not stable: the human-readable output of the command, the lowered profile text (`procage lower`), and, before 1.0, the wording of error messages and hints (pinned in tests, so it changes only on purpose). Match on error variants, not on text.

## Rust API and command line

The Rust API, the command's arguments and its exit codes follow semantic versioning. The public API of `procage`, `procage-policy` and `procage-proxy` is pinned per target in the repository and reviewed on every change. Enums that will grow (errors, findings, steps) and structs that will gain fields are `#[non_exhaustive]`: match with a wildcard arm, and build structs through their constructors or `Default` with field assignment. Closed sets (access modes, grants, the parts of a path rule) stay exhaustive.

Before 1.0 a minor release may break the API or the command line; the [changelog](https://github.com/hupe1980/procage/blob/main/CHANGELOG.md) names each break and its migration.

## MSRV

The minimum supported Rust version is the stable release two before the newest (N-2), currently **Rust 1.98**. It rises only in a minor release, with a changelog line, and is not a breaking change. CI builds the workspace with it on macOS and Linux.

## Security fixes

Which versions get fixes, and how fast a report is answered: [SECURITY.md](https://github.com/hupe1980/procage/blob/main/SECURITY.md).
