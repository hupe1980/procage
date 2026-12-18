# Contract: the bindings' new surface

Names are binding. Python first, Node.js second; the same words in both.

## Policies

```python
Policy.with_proxy(hosts: Sequence[str]) -> Policy      # network off only, else PolicyError
Policy.with_new_pty() -> Policy                        # terminal "none" only, else PolicyError
Policy.diff(other: Policy, targets: Sequence[Target] | None = None, *,
            accept_spawn_snapshot=False, allow=()) -> Diff
Target = Literal["macos", "linux-t1", "linux-t2"]       # default: this host's
```

```ts
policy.withProxy(hosts: string[]): Policy
policy.withNewPty(): Policy
policy.diff(other: Policy, options?: { targets?: Target[]; acceptSpawnSnapshot?: boolean; allow?: string[] }): Diff
```

Both return a new policy; the one called on is unchanged. A
`with_proxy` entry list follows the Rust allowlist: `crates.io`,
`*.npmjs.org`, either with `:port`, addresses and ranges; an empty list,
`*` or a wildcard over one label is a `PolicyError` naming it.

## Cages

```python
Cage(policy, *, violations=False, relax=(), accept_spawn_snapshot=False,
     allow=(), policy_in_receipt=False)
Cage.explain(op: Literal["read", "write", "exec"], path, *, grants=None) -> Answer
Cage.spawn(args, *, ..., stdin=None, stdout=None, stderr=None) -> Run
```

`stdin`/`stdout`/`stderr`: `"pipe"`, `"null"` or `"inherit"`; `None` is
the default (`null`, `pipe`, `pipe`; with a new-terminal policy the
terminal, and any explicit value is a `ValueError`).

```ts
new Cage(policy, { violations, relax, acceptSpawnSnapshot, allow, policyInReceipt })
cage.explain(op: "read" | "write" | "exec", path: string | URL, options?: { grants }): Answer
cage.spawn(command, { shell, cwd, env, grants, stdin }): Promise<Run>
```

An unknown key of any options object is a `TypeError` naming it.

## Runs

```python
Run.stdin: BinaryIO | None        # taken on first access; None unless piped
Run.stdout: BinaryIO | None
Run.stderr: BinaryIO | None
Run.stdout_async() -> AsyncIterator[bytes]
Run.stderr_async() -> AsyncIterator[bytes]
Run.violation_stream() -> ViolationStream   # Iterator and AsyncIterator of Violation
Run.pty: Pty | None               # io.RawIOBase; .resize(rows, cols); .device
Run.communicate(...)              # Error naming a stream already taken
```

```ts
run.stdin: Writable | null
run.stdout: Readable | null
run.stderr: Readable | null
run.violationStream(options?: { signal?: AbortSignal }): AsyncIterable<Violation>
run.pty: (Duplex & { resize(size: { rows: number; cols: number }): void; device: string }) | null
run.output(...)                   // rejects naming a stream already taken
```

Errors: a second violation stream, or a stream taken twice, is `Error` /
`ProcageError`; a stream asked of a cage without violation recording is
`UnsupportedError`; `run()` with a new-terminal policy is
`UnsupportedError`.

## Suggestions

```python
procage.suggest(policy: Policy, violation: Violation) -> Suggestion | None
Suggestion.weakens: bool; str(Suggestion); Suggestion.apply(policy) -> Policy
```

```ts
suggest(policy: Policy, violation: Violation): Suggestion | null
suggestion.weakens: boolean; suggestion.toString(); suggestion.apply(policy): Policy
```

## Plain data (identical keys in both languages)

```text
Violation  { pid, process, operation, kind, target, denied_by | deniedBy, repeats, message }
  kind       "read" | "write" | "exec" | "connect" | "signal" | "other" | …
  denied_by  "not-granted" | "hard-deny:<class>" | "protect" | "hide" | "layer"
             | "lifetime" | "older-kernel" | "exec" | "allowlist" | "unknown:<code>"
Answer     { decision: "allowed" | "denied" | "not-modelled",
             by: Decider | null, caveat: string | null, remedy: Remedy | null }
Decider    { kind: "rule", rule: FsRule } | { kind: "grant", name } | { kind: "hard-deny", class }
           | { kind: "base", base } | { kind: "setting", name }
           | { kind: "layer" | "unhandled" | "default" }
FsRule     the policy format's rule ({ access, path | subpath | glob })
Remedy     { changes: Change[], accept: string[], diff: Diff }
Change     { add: FsRule } | { remove: FsRule } | { waive: class }
Diff       { entries: Entry[], settings: { target, name }[] }
Entry      { target, direction: "loosens" | "tightens", ops: string[], paths: PathSet, by: Decider | null }
PathSet    { kind: "every" } | { kind: "literal" | "subpath" | "ancestors", path }
           | { kind: "regex", regex } | { kind: "grant", name } | { kind: "class", class }
           | { kind: "glob", glob } | { kind: "other", text }
```

Paths are text (bytes that are not UTF-8 are replaced). The Python stub
types these as `TypedDict`s, the Node.js declarations as interfaces;
open sets are `str`/`string` with the known values documented.

## Rust (`procage`)

```rust
impl Violation {
    /// A violation stated by the caller (a stored record, a binding, a test):
    /// pid 0, process and operation empty, received now, repeats 1.
    pub fn new(kind: ViolationKind, target: Option<String>, denied_by: DeniedBy) -> Violation;
}
```
