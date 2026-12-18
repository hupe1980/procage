# API changes

## `procage::linux::Probe`

```rust
/// `None` when process file descriptors work, and run ending signals
/// through them (identity confirmed); else the errno of `pidfd_open` or
/// `pidfd_send_signal`, and run ending signals by pid as before.
pub pidfd_errno: Option<i32>,
```

`Probe` is `#[non_exhaustive]`: adding the field is not breaking.

## `procage_proxy::Run`

```rust
/// Stops serving: closes every connection, wakes the accept loops and
/// waits for them (at most a second). `true` when every loop ended; a
/// loop that did not end never serves again (it checks the stop flag
/// after each accept). Dropping a `Run` does the same and ignores the
/// result.
pub fn close(self) -> bool
```

`Proxy::serve` now blocks in `accept` (no 10 ms sleep); it sets the
listeners to blocking mode.

## Behaviour (no signature change)

- macOS, `CageOptions::with_proxy`: the listeners belong to the cage (a
  pool of slots), not to one spawn; a run's ports are those of its slot.
  A detached run's listeners stay bound, unserved, until the process
  exits. `Cage::compiled` keeps its meaning.
- Linux: `Child::kill_all` and `Drop` signal through process file
  descriptors where the probe allows it.
