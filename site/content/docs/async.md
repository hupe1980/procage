+++
title = "Async: spawning on a tokio runtime"
description = "The tokio feature: Cage::spawn_async returns an awaitable caged child that still ends the whole run, and violations arrive as a stream."
weight = 79

[extra]
group = "Guides"
nav = "Async (tokio)"
+++

With the `tokio` feature, a cage spawns on a tokio runtime. Enable it in `Cargo.toml`:

```toml
procage = { version = "0.8", features = ["tokio"] }
```

`Cage::spawn_async` takes a `tokio::process::Command` and returns an `AsyncChild`, the async `Child`: `wait`, `wait_timeout`, `kill` and `output` are awaited, and `take_stdin`, `take_stdout` and `take_stderr` hand out the tokio pipes. `Cage::spawn_async_with` takes `SpawnArgs` (grants, descriptors), as `Cage::spawn_with` does.

```rust
use std::process::Stdio;
use procage::{Cage, CageOptions};

let cage = Cage::with_options(&policy, &CageOptions::default().with_violations())?;
let mut cmd = tokio::process::Command::new("make");
cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
let mut child = cage.spawn_async(&mut cmd)?;

let mut stream = child.violation_stream().expect("reporting is on");
tokio::spawn(async move {
    while let Some(v) = stream.next().await {
        eprintln!("sandbox: {v}"); // as it happens
    }
});
let out = child.output().await?; // ends the run; the stream ends with it
println!("{}", String::from_utf8_lossy(&out.stdout));
let receipt = out.receipt; // always present in an Output
```

The `tokio_stream` example (`cargo run --example tokio_stream --features tokio`) runs this shape end to end.

## What stays the same

- **The cage.** The policy checks, the child sequence and the spawn errors are those of `Cage::spawn`: procage installs the sequence on the command's std half and tokio forks it.
- **The run's lifetime.** The run ends when the `AsyncChild` is dropped or `kill` (or `output`) is awaited, not when the child exits by itself; ending it kills every process of the run, double-forked daemons included. Dropping it works inside and outside the runtime. `as_std` lends the `tokio::process::Child` for reading; `detach` gives it up and leaves the run alone.
- **The record.** `audit`, `receipt`, `violations`, `take_pty`, `dropped_env` and `tmpdir` work as on `Child`, and `output` returns the same `Output`.

## The violation stream

`violation_stream` returns the run's violations as they happen, once. It is `None` when reporting is off or unavailable, or when `violation_receiver` was taken. `stream.next().await` gives the next violation, and the stream also implements `futures_core::Stream`. It ends when the record is complete or the run ended. It buffers 1,024 violations; when it lags, later ones are only in `violations()`. On macOS the reports are best effort, as described in [Violations](@/docs/violations.md).

## Errors

- `SpawnError::NoRuntime`: no tokio runtime runs on the calling thread. Nothing was forked.
- The runtime needs its I/O driver (`enable_io`, or `#[tokio::main]`), as every tokio child process does.

Without the feature, none of this exists and procage has no async dependency: `just features` checks that the default build pulls in no tokio, mio or futures crate.
