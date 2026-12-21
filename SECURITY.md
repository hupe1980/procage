# Security policy

## Reporting a vulnerability

Please report a suspected sandbox escape or other vulnerability **privately**
through GitHub's private vulnerability reporting:
<https://github.com/hupe1980/procage/security/advisories/new>.

Do not open a public issue, pull request or discussion for an escape. Include
the OS and version (macOS build or Linux kernel release), the procage version,
and the smallest policy and program that show the problem.

## Scope

What procage is meant to defend against, and what it does not, is described
in the [threat model](crates/procage/THREAT_MODEL.md). It also lists the known escape
classes and their status. Reports about out-of-scope classes (for example
kernel or OS service bugs) are still welcome, but may be answered with a
pointer to the upstream vendor.

## Supported versions

| Version | Supported |
|---|---|
| 0.11.x | Yes |
| Earlier | No |

Before 1.0 only the latest minor version gets fixes; there are no backports.
From 1.0 the latest minor version of the current major is supported, and
the previous major gets security fixes for six months after the next one
ships. The supported OS releases are exactly those with a green CI lane,
listed with their build or kernel and tier in the README's
[tested releases](README.md#%EF%B8%8F-platforms).

## What to expect

| Step | Within |
|---|---|
| Acknowledgement | 3 working days |
| Assessment (confirmed or not, and the affected versions) | 10 working days |
| Fixed release and advisory for a confirmed escape | 90 days |

A confirmed escape gets an entry in the threat model (a new class or an
open variant), a canary in the escape suite and a GitHub security
advisory. If a fix needs more than 90 days (an OS or kernel change), the
advisory is published with the workaround and the class stays open in the
threat model.
