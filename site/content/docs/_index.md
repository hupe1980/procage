+++
title = "procage documentation"
description = "Sandbox a child process on macOS (Seatbelt) or Linux (Landlock, seccomp, namespaces) from Rust, Python, Node.js or the shell: policies, presets, backends, guides."
sort_by = "weight"
template = "docs.html"
page_template = "doc.html"

[extra]
seo_title = "procage documentation: process sandboxing for macOS and Linux"
+++

procage is a library that runs a child process in an OS sandbox. You describe what the child may do in a portable **policy**; procage enforces it on the host, or refuses and names each part the host cannot enforce.

## How it works

1. **Write a policy** (`procage::policy`), or start from a [preset](@/docs/presets.md). Everything not granted is denied.
2. **Make a cage.** `Cage::new` lowers the policy for this host: a Seatbelt profile on macOS; a Landlock ruleset, seccomp filter and mount plan on Linux. A construct the host cannot enforce is a capability gap, never a weaker rule.
3. **Run.** `Cage::output` or `Cage::spawn` forks a child that confines itself with system calls, then executes the command. If any step fails, the command never runs.
4. **End the run.** Dropping the handle kills every process the run started.

## Core concepts

| Concept | In one line |
|---|---|
| [Policy](@/docs/policies.md) | Deny-by-default rules for files, network, processes, IPC, environment, limits and terminal |
| [Hard-deny classes](@/docs/hard-deny.md) | Thirteen classes (secrets, trust handoff, persistence, …) denied in every policy, waivable only by name |
| Tiers | [Linux](@/docs/linux.md) T1: namespaces, Landlock, seccomp; T2: Landlock and seccomp. [macOS](@/docs/macos.md): Seatbelt |
| [Fitting](@/docs/fitting.md) | `Cage::fit` relaxes only what you name when a host cannot enforce a policy |
| [Violations](@/docs/violations.md) | What the sandbox denied, and which rule denied it |
| [Explain and diff](@/docs/explain.md) | Which rule decides a path, and what a policy change allows |
| [Receipts](@/docs/receipts.md) | How each run was caged: policy digest, backend, tier, everything accepted |
| [Proxy](@/docs/proxy.md) | Network only to the hosts an allowlist names or your code allows per flow |
| [Python](@/docs/python.md), [Node.js](@/docs/nodejs.md), [CLI](@/docs/cli.md) | The same cages from other languages and the shell |
| [Threat model](@/docs/threat-model.md) | Escape classes, their status, and the [tests](@/docs/testing.md) behind them |
