import type { Duplex, Readable, Writable } from "node:stream";

/** Every procage error. */
export class ProcageError extends Error {
  /** What to do about it, when procage knows a remedy; a remedy that lifts a protection says so. */
  readonly hint: string | null;
}
/** An invalid policy document, preset or relaxation. */
export class PolicyError extends ProcageError {}
/** One construct the host cannot enforce, and the options that would accept it. */
export interface Gap {
  construct: string;
  target: string;
  kind: string;
  subject: string | null;
  /** E.g. `acceptSpawnSnapshot: true`, `relax: ["waive:trust-handoff"]` or `allow: ["exec-program"]`; empty when none does. */
  accept: string[];
}
/** The host cannot enforce the policy. */
export class CapabilityGapError extends ProcageError {
  readonly gaps: Gap[];
}
/** The host lacks something procage needs, or a setting cannot apply. */
export class UnsupportedError extends ProcageError {}
/** The calling process is itself sandboxed (macOS). */
export class AlreadySandboxedError extends ProcageError {}
/** A grant binding is undeclared, reserved or missing. */
export class GrantError extends ProcageError {}
/** The spawn failed (a path, a descriptor, the child sequence, I/O). */
export class SpawnError extends ProcageError {}
/** The run did not end within `timeout`; it was ended. */
export class TimeoutError extends ProcageError {
  readonly result: Result<string | Buffer>;
}
/** `check: true` and the command exited non-zero. */
export class ExitError extends ProcageError {
  readonly result: Result<string | Buffer>;
}

export type PresetName = "minimal" | "agent_readonly" | "agent_workspace" | "build";

/** A policy: a preset or a document in procage's policy format (version 2). */
export class Policy {
  private constructor();
  /** Every preset but `minimal` needs an absolute workspace, which becomes the policy's `workdir`. */
  static preset(name: PresetName, options?: { workspace?: string | URL }): Policy;
  /** A policy from the policy format, version 2; another version or an unknown field throws `PolicyError`. */
  static fromJSON(doc: string | object): Policy;
  toJSON(): object;
  /** The policy's `workdir` (a preset's workspace): where its runs start; else `null`. */
  readonly workspace: string | null;
  /** The approximations the policy accepts, by construct name (presets accept `"grant-tmpdir"`); a cage also accepts what its options name. */
  readonly accept: readonly string[];
  /** Whether the policy's runs get a terminal of their own (`withNewPty`). */
  readonly newPty: boolean;
  /**
   * This policy with its network through the run's proxy to `hosts` only
   * (`crates.io`, `*.npmjs.org`, `host:port`, addresses and ranges). Only a
   * policy whose network is off takes it; any other throws `PolicyError`
   * naming it. The policy called on is unchanged.
   */
  withProxy(hosts: Iterable<string>): Policy;
  /** This policy with a terminal of the run's own (`run.pty`); only a policy without one takes it. */
  withNewPty(): Policy;
  /** What `other`'s plans allow or deny that this policy's do not, on `targets` (this host's by default). */
  diff(other: Policy, options?: DiffOptions): Diff;
}

/** The plans `explain` and `diff` reason over. */
export type Target = "macos" | "linux-t1" | "linux-t2";

export interface DiffOptions {
  targets?: Target[];
  /** Lower the plans as a cage with `acceptSpawnSnapshot` would. */
  acceptSpawnSnapshot?: boolean;
  /** Lower the plans as a cage with `allow` would. */
  allow?: string[];
}

/**
 * The rule that decides: `kind` is `rule` (with `rule`), `grant` (with
 * `name`), `hard-deny` (with `class`), `base` (with `base`), `setting`
 * (with `name`), `layer`, `unhandled` or `default`.
 */
export interface Decider {
  kind: string;
  rule?: Record<string, unknown>;
  name?: string;
  class?: string;
  base?: string;
}

export interface DiffEntry {
  target: Target;
  direction: "loosens" | "tightens";
  ops: string[];
  paths: Record<string, unknown>;
  by: Decider | null;
}

/** What one policy's plans allow or deny that another's do not. */
export interface Diff {
  entries: DiffEntry[];
  settings: { target: Target; name: string }[];
}

/** Why an operation is allowed or denied. Show it to the user; do not relay it into the cage. */
export interface Answer {
  decision: "allowed" | "denied" | "not-modelled";
  by: Decider | null;
  caveat: string | null;
  /** For a denial: the narrowest change that allows it. */
  remedy: {
    /** `{ add: rule }`, `{ remove: rule }` or `{ waive: class }`. */
    changes: Record<string, unknown>[];
    accept: string[];
    diff: Diff;
  } | null;
}

/** `leave-out-protect`, `leave-out-hide`, `no-unix-sockets`, `signals-same-user`, `no-loopback`, `no-data-limit`, `no-run-memory-limit` or `waive:<class>`. */
export type Relaxation =
  | "leave-out-protect"
  | "leave-out-hide"
  | "no-unix-sockets"
  | "signals-same-user"
  | "no-loopback"
  | "no-data-limit"
  | "no-run-memory-limit"
  | `waive:${string}`;

/**
 * A flow the allowlist does not allow, offered to `decide`. `host` is the
 * same on every route: lowercase, no trailing dot, A-labels, IPv6
 * without brackets, never with the port.
 */
export interface Flow {
  readonly host: string;
  readonly port: number;
  /** `http` (CONNECT or plain HTTP), `socks5` or `transparent` (Linux T1). */
  readonly protocol: "http" | "socks5" | "transparent";
  /** The run's id (its process id). */
  readonly run: number;
}

export interface CageOptions {
  /** Record what the sandbox denied. */
  violations?: boolean;
  /** Relaxations applied only where the host needs them. */
  relax?: Relaxation[];
  /** Accept the Linux approximations taken from the file system at spawn. */
  acceptSpawnSnapshot?: boolean;
  /** Constructs accepted as approximated, by name, e.g. `["exec-program"]`. */
  allow?: string[];
  /** Put the policy into each run's receipt (off: the digest only). */
  policyInReceipt?: boolean;
  /**
   * Linux: a cgroup v2 directory of yours for the runs' own, which
   * `limits.run_memory_bytes` needs; a relative path starts at this
   * process's cgroup.
   */
  cgroup?: string | URL;
  /**
   * macOS: a directory (an absolute path) for compiled policies, so that the
   * next process of a program that runs one command and exits starts faster.
   * Who can write it decides what your runs may do: name one that is yours
   * alone. One that others could write throws, and so does a policy that
   * waives trust-handoff.
   */
  profileCache?: string | URL;
  /**
   * Asked once per host, port and run about each flow of a proxied policy its
   * allowlist does not allow. Only `true` in time allows; `false`, another
   * value, a throw, a rejection or the timeout denies.
   */
  decide?: (flow: Flow) => boolean | Promise<boolean>;
  /** How long `decide` may take, in milliseconds (30 000). */
  decideTimeoutMs?: number;
  /**
   * Offer `decide` loopback, private and unique local addresses and
   * `localhost` too (off: refused unasked). They are this host's. Another
   * name that resolves to one stays refused.
   */
  decideLocal?: boolean;
}

export interface SpawnOptions {
  /** Run one command line with `/bin/sh -c`. */
  shell?: boolean;
  /** The working directory; the policy's `workdir` by default. */
  cwd?: string | URL;
  /** The only variables set explicitly (`process.env` is never copied). */
  env?: Record<string, string | number>;
  /** Paths bound to the policy's declared grants. */
  grants?: Record<string, string | URL>;
}

/** A prepared policy; spawn any number of runs from it. */
export class Cage {
  constructor(policy: Policy, options?: CageOptions);
  /** The relaxations applied, as sentences. */
  readonly relaxed: string[];
  /** Whether runs get a terminal of their own (`Policy.withNewPty`); then `stdin` is refused and `run()` throws `UnsupportedError`. */
  readonly newPty: boolean;
  /** Why a child may or may not `op` `path` as the file is now, with `grants` bound. */
  explain(op: "read" | "write" | "exec", path: string | URL, options?: { grants?: Record<string, string | URL> }): Answer;
  spawn(command: string[], options?: SpawnOptions & { shell?: false; stdin?: boolean }): Promise<Run>;
  spawn(command: string, options: SpawnOptions & { shell: true; stdin?: boolean }): Promise<Run>;
}

export interface Exit {
  exitCode: number | null;
  signal: string | null;
}

/** The kind of a denied operation. */
export type ViolationKind = "read" | "write" | "exec" | "connect" | "signal" | "other" | (string & {});

/** What denied an operation. */
export type DeniedBy =
  | "not-granted"
  | `hard-deny:${string}`
  | "protect"
  | "hide"
  | "layer"
  | "lifetime"
  | "older-kernel"
  | "exec"
  | "allowlist"
  | `unknown:${string}`
  | (string & {});

/** One denial the sandbox reported. */
export interface Violation {
  pid: number;
  process: string;
  /** The operation as the OS names it (`file-read-data`, a system call, …). */
  operation: string;
  /** What kind of operation, the same on every OS; an open set: more may come. */
  kind: ViolationKind;
  target: string | null;
  /**
   * The rule kind: `not-granted`, `hard-deny:<class>`, `protect`, `hide`,
   * `layer`, `lifetime`, `older-kernel`, `exec`, `allowlist` or
   * `unknown:<code>`; an open set.
   */
  deniedBy: DeniedBy;
  repeats: number;
  /** The whole report as a sentence. */
  message: string;
}

/** A caged command. Kill, close, dispose (`using`) or collect it to end the run. */
export class Run implements Disposable, AsyncDisposable {
  private constructor();
  /** The child's process id; on Linux tier T1 procage's helper, which passes signals on to the program. */
  readonly pid: number;
  /** Standard input as a `Writable` (`spawn(..., { stdin: true })`), else `null`; ending it closes the pipe. */
  readonly stdin: Writable | null;
  /** Standard output, read only as fast as it is consumed; `null` with a terminal. */
  readonly stdout: Readable | null;
  readonly stderr: Readable | null;
  /** The controller of the run's terminal (`Policy.withNewPty`), else `null`. */
  readonly pty: Pty | null;
  /**
   * The run's violations as they happen, once per run (again throws
   * `ProcageError`; without recording `UnsupportedError`). It ends once the
   * child has exited and the record is complete. Aborting `signal` stops
   * the iteration, not the run.
   */
  violationStream(options?: { signal?: AbortSignal }): AsyncGenerator<Violation, void, undefined>;
  wait(): Promise<Exit>;
  /** Collects the output; a stream already taken rejects with `ProcageError`. */
  output(options?: { input?: string | Uint8Array; timeout?: number }): Promise<
    Exit & { stdout: Buffer; stderr: Buffer; timedOut: boolean }
  >;
  kill(): void;
  violations(): Promise<Violation[]>;
  /** How the run was caged, once the child has exited (this ends it). */
  receipt(): Receipt | null;
  close(): void;
  [Symbol.dispose](): void;
  [Symbol.asyncDispose](): Promise<void>;
}

/** The controller of a run's terminal. */
export interface Pty extends Duplex {
  /** The terminal's device path. */
  readonly device: string;
  /** Sets the terminal's size; the program gets `SIGWINCH`. */
  resize(size: { rows: number; cols: number }): void;
}

/** How a run was caged (procage's receipt, version 1). */
export interface Receipt {
  version: number;
  procage: string;
  policy_digest: string;
  /** Only with `policyInReceipt: true`. */
  policy?: Record<string, unknown>;
  preset?: Record<string, unknown>;
  base?: string;
  grants?: string[];
  /** Linux: `pid_namespace` says whether the run had a PID namespace of its own. */
  backend?: Record<string, unknown>;
  /** The run's limits: each holds per process, `run_memory_bytes` for the run as a whole. */
  limits?: { nproc?: number | null; cpu_seconds?: number | null; fsize_bytes?: number | null; nofile?: number | null; data_bytes?: number | null; run_memory_bytes?: number | null; core_bytes?: number };
  /** With `limits.run_memory_bytes`: the most the run used, and whether it was ended at its limit. */
  run_memory?: { peak_bytes?: number; limit_reached: boolean };
  approximations?: Record<string, unknown>[];
  relaxations?: Record<string, unknown>[];
  waivers?: string[];
  enforced_as_written?: boolean;
  /** Whether the run's egress proxy asked a decider. */
  egress_decider?: boolean;
  /** Whether that decider was offered local addresses (`decideLocal`). */
  egress_decider_local?: boolean;
  violations?: { coverage?: string; reason?: string; complete?: boolean; count?: number; dropped?: number };
  exit?: { code?: number; signal?: number; ended_by_caller?: boolean };
  audit?: Record<string, unknown>;
  [key: string]: unknown;
}

/**
 * The narrowest policy change that would allow one denied operation on the
 * next spawn. `toString()` is the sentence to show the user.
 */
export class Suggestion {
  private constructor();
  /** Whether the change lifts a protection rather than granting a path. */
  readonly weakens: boolean;
  /** A new policy with exactly this change; `policy` and running children are unchanged. Apply only after approval. */
  apply(policy: Policy): Policy;
  toString(): string;
}

/**
 * The narrowest change to `policy` that would allow what `violation`
 * reports (a recorded one, or one with `kind`, `target` and `deniedBy`),
 * or `null` (always for the `secrets` class).
 */
export function suggest(
  policy: Policy,
  violation: Pick<Violation, "kind" | "deniedBy"> & Partial<Pick<Violation, "target" | "pid" | "process" | "operation">>,
): Suggestion | null;

export interface Result<Out> extends Exit {
  command: string[];
  stdout: Out;
  stderr: Out;
  violations: Violation[];
  receipt: Receipt | null;
}

export interface RunOptions extends SpawnOptions {
  /** Written to standard input. */
  input?: string | Uint8Array;
  /** Milliseconds; then the run is ended and `TimeoutError` thrown. */
  timeout?: number;
  /** Aborting ends the run and rejects with the signal's reason. */
  signal?: AbortSignal;
  /** Reject with `ExitError` on a non-zero exit. */
  check?: boolean;
  /** With a policy: the cage's `decide` (see `CageOptions`). */
  decide?: CageOptions["decide"];
  /** With a policy: the cage's `decideTimeoutMs`. */
  decideTimeoutMs?: number;
  /** With a policy: the cage's `decideLocal`. */
  decideLocal?: boolean;
}

/** Runs `command` caged to the end. */
export function run(
  policy: Policy | Cage,
  command: string[] | string,
  options?: RunOptions & { encoding?: BufferEncoding },
): Promise<Result<string>>;
export function run(
  policy: Policy | Cage,
  command: string[] | string,
  options: RunOptions & { encoding: "buffer" },
): Promise<Result<Buffer>>;
