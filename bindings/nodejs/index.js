// procage: run commands caged by the operating system's sandbox.
//
// macOS uses Seatbelt; Linux uses Landlock, seccomp and, where the host
// allows, user namespaces. A policy comes from a preset or from procage's
// policy format (version 2); JavaScript never writes sandbox rules itself.
//
//   import { Policy, run } from "procage";
//   const policy = Policy.preset("agent_workspace", { workspace: "/abs/project" });
//   const done = await run(policy, "npm test", { shell: true, timeout: 600_000 });
//
// See https://hupe1980.github.io/procage/docs/nodejs/.

import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Duplex, Readable, Writable } from "node:stream";

/** A path from a string or a `file:` URL, without a trailing slash. */
const pathOf = (p) => {
  const path = p instanceof URL ? fileURLToPath(p) : String(p);
  return path.length > 1 ? path.replace(/\/+$/, "") : path;
};

// ---- Errors ----

/** Every procage error. `hint` says what to do about it, else `null`. */
export class ProcageError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = new.target.name;
    /** What to do about it, when procage knows a remedy; else `null`. */
    this.hint = options?.hint ?? null;
  }
}
/** An invalid policy document, preset or relaxation. */
export class PolicyError extends ProcageError {}
/** The host cannot enforce the policy; `gaps` lists what and how to accept it. */
export class CapabilityGapError extends ProcageError {
  constructor(message, gaps, options) {
    super(message, options);
    this.gaps = gaps;
  }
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
  constructor(message, result) {
    super(message);
    this.result = result;
  }
}
/** `check: true` and the command exited non-zero; `result` is what it did. */
export class ExitError extends ProcageError {
  constructor(message, result) {
    super(message);
    this.result = result;
  }
}

const KINDS = {
  PolicyError,
  CapabilityGapError,
  UnsupportedError,
  AlreadySandboxedError,
  GrantError,
  SpawnError,
};

/** The addon's errors carry `procage:{json}`; anything else passes through. */
function typed(error) {
  const text = error?.message ?? "";
  if (!text.startsWith("procage:")) return error;
  const { kind, message, gaps, hint } = JSON.parse(text.slice("procage:".length));
  if (kind === "TypeError") return new TypeError(message);
  const options = { hint: hint ?? null };
  if (kind === "CapabilityGapError") {
    const hints = [];
    const seen = new Set();
    for (const g of gaps) {
      if (g.accept.length && !seen.has(g.construct)) {
        seen.add(g.construct);
        hints.push(`\n  ${g.construct}: new Cage(policy, { ${g.accept.join(" } or { ")} }) accepts it`);
      }
    }
    return new CapabilityGapError(message + hints.join(""), gaps, options);
  }
  return new (KINDS[kind] ?? ProcageError)(message, options);
}

function call(fn) {
  try {
    return fn();
  } catch (e) {
    throw typed(e);
  }
}

async function wait(promise) {
  try {
    return await promise;
  } catch (e) {
    throw typed(e);
  }
}

/** Throws `TypeError` for a key of `options` that is not in `known`. */
function known(options, names, what) {
  for (const key of Object.keys(options ?? {})) {
    if (!names.includes(key)) throw new TypeError(`unknown ${what} option ${JSON.stringify(key)}`);
  }
}

/** `promise`, or the signal's reason once `signal` aborts. */
function abortable(promise, signal) {
  if (!signal) return promise;
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (v) => {
        signal.removeEventListener("abort", onAbort);
        resolve(v);
      },
      (e) => {
        signal.removeEventListener("abort", onAbort);
        reject(e);
      },
    );
  });
}

// ---- The addon: only this package's file for this platform ----

function platformTag() {
  const { platform, arch } = process;
  if (platform === "darwin" && arch === "arm64") return "darwin-arm64";
  if (platform === "linux" && (arch === "x64" || arch === "arm64")) {
    const glibc = process.report?.getReport?.().header?.glibcVersionRuntime;
    if (glibc) return `linux-${arch}-gnu`;
  }
  return null;
}

const tag = platformTag();
const file = tag && new URL(`./procage.${tag}.node`, import.meta.url);
if (!file || !existsSync(file)) {
  throw new UnsupportedError(
    `procage has no binary for ${process.platform}-${process.arch}` +
      " (supported: macOS arm64, Linux x64 and arm64 with glibc)",
  );
}
const native = createRequire(import.meta.url)(file.pathname);

// ---- Policies and cages ----

/** A policy: a preset or a document in procage's policy format (version 2). */
export class Policy {
  #native;
  constructor(handle) {
    this.#native = handle;
  }
  /**
   * A preset by name; every preset but `minimal` needs an
   * absolute `workspace`, which becomes the policy's `workdir`: where its
   * runs start.
   */
  static preset(name, { workspace } = {}) {
    return new Policy(call(() => native.Policy.preset(name, workspace == null ? undefined : pathOf(workspace))));
  }
  /**
   * A policy from the policy format, version 2 (a string or an object);
   * any other version throws `PolicyError`.
   */
  static fromJSON(doc) {
    const text = typeof doc === "string" ? doc : JSON.stringify(doc);
    return new Policy(call(() => native.Policy.fromJson(text)));
  }
  /** The policy format document (also used by `JSON.stringify`). */
  toJSON() {
    return JSON.parse(call(() => this.#native.toJson()));
  }
  /** The policy's `workdir` (a preset's workspace), else `null`. */
  get workspace() {
    return this.#native.workspace ?? null;
  }
  /** The approximations the policy accepts, by construct name (presets accept `grant-tmpdir`). */
  get accept() {
    return this.#native.accept;
  }
  /** Whether the policy's runs get a terminal of their own (`withNewPty`). */
  get newPty() {
    return this.#native.newPty;
  }
  /**
   * This policy with its network through the run's proxy to `hosts` only
   * (`crates.io`, `*.npmjs.org`, `host:port`, addresses and ranges). Only a
   * policy whose network is off takes it; any other network throws
   * `PolicyError` naming it. The policy called on is unchanged.
   */
  withProxy(hosts) {
    return new Policy(call(() => this.#native.withProxy(Array.from(hosts, String))));
  }
  /** This policy with a terminal of the run's own (`run.pty`); only a policy without a terminal takes it. */
  withNewPty() {
    return new Policy(call(() => this.#native.withNewPty()));
  }
  /**
   * What `other`'s plans allow or deny that this policy's do not, on
   * `targets` (`"macos"`, `"linux-t1"`, `"linux-t2"`; this host's by
   * default): `{ entries, settings }`. The plans are lowered as a cage
   * with `acceptSpawnSnapshot` and `allow` would lower them.
   */
  diff(other, options = {}) {
    known(options, ["targets", "acceptSpawnSnapshot", "allow"], "diff");
    const { targets, acceptSpawnSnapshot = false, allow = [] } = options;
    return JSON.parse(call(() => this.#native.diffJson(other.handle, targets, acceptSpawnSnapshot, allow)));
  }
  /** @internal */
  get handle() {
    return this.#native;
  }
}

const CAGE_OPTIONS = ["violations", "relax", "acceptSpawnSnapshot", "allow", "policyInReceipt", "cgroup", "profileCache", "decide", "decideTimeoutMs", "decideLocal"];
const SPAWN_OPTIONS = ["shell", "cwd", "env", "grants", "stdin"];
const RUN_OPTIONS = [
  ...SPAWN_OPTIONS.filter((k) => k !== "stdin"),
  ...["input", "timeout", "signal", "encoding", "check", "decide", "decideTimeoutMs", "decideLocal"],
];

/**
 * The native side's view of `decide`: asked with a token and the flow, it
 * answers through `native.decided`, never throws, and allows only `true`.
 */
function asking(decide) {
  return (token, flow) => {
    Promise.resolve()
      .then(() => decide(Object.freeze({ ...flow })))
      .then(
        (v) => native.decided(token, v === true, null),
        (e) => native.decided(token, false, String(e?.message ?? e)),
      )
      .catch(() => {}); // unanswered: denied at the timeout
  };
}

const strings = (record, f) => record && Object.fromEntries(Object.entries(record).map(([k, v]) => [k, f(v)]));

/** A prepared policy; spawn any number of runs from it. */
export class Cage {
  #native;
  /**
   * `violations` records what the sandbox denied. `relax` names
   * relaxations to fit a host that cannot enforce everything;
   * `acceptSpawnSnapshot` accepts the Linux approximations taken at spawn;
   * `allow` accepts approximations by construct name (`exec-program`);
   * `policyInReceipt` puts the policy into each run's receipt; `cgroup` is,
   * on Linux, a cgroup v2 directory of yours for the runs' own, which
   * `limits.run_memory_bytes` needs. A gap throws
   * `CapabilityGapError`, naming the option that would accept it; nothing
   * is accepted unless passed. An unknown option throws `TypeError`.
   *
   * `profileCache` is, on macOS, a directory (an absolute path) for compiled
   * policies, so that the next process of a program that runs one command
   * and exits starts faster. Who can write it decides what your runs may do:
   * name one that is yours alone.
   *
   * `decide(flow)` is asked, once per host, port and run, about each flow of
   * a proxied policy its allowlist does not allow; `flow` is `{ host, port,
   * protocol, run }`. Only `true`, or a promise of it, within
   * `decideTimeoutMs` (30 000) allows; anything else denies. `decideLocal`
   * offers it loopback and private addresses and `localhost` too, which are
   * otherwise refused unasked.
   */
  constructor(policy, options = {}) {
    known(options, CAGE_OPTIONS, "cage");
    const {
      violations = false,
      relax = [],
      acceptSpawnSnapshot = false,
      allow = [],
      policyInReceipt = false,
      cgroup,
      profileCache,
      decide,
      decideTimeoutMs = 30_000,
      decideLocal = false,
    } = options;
    if (decide != null && typeof decide !== "function") throw new TypeError("decide is a function");
    if (!(Number.isFinite(decideTimeoutMs) && decideTimeoutMs > 0)) {
      throw new RangeError("decideTimeoutMs is a positive number of milliseconds");
    }
    this.#native = call(
      () =>
        new native.Cage(
          policy.handle,
          { violations, relax, acceptSpawnSnapshot, allow, policyInReceipt, cgroup: cgroup == null ? undefined : pathOf(cgroup), profileCache: profileCache == null ? undefined : pathOf(profileCache), decideTimeoutMs, decideLocal },
          decide == null ? undefined : asking(decide),
        ),
    );
  }
  /** The relaxations applied, as sentences. */
  get relaxed() {
    return this.#native.relaxed;
  }
  /** Whether runs get a terminal of their own (`Policy.withNewPty`). */
  get newPty() {
    return this.#native.newPty;
  }
  /**
   * Why a child of this cage may or may not `op` (`"read"`, `"write"`,
   * `"exec"`) `path` as the file is now, with `grants` bound: the deciding
   * rule and, for a denial, the narrowest change that allows it. Show it
   * to the user; do not relay it into the cage.
   */
  explain(op, path, options = {}) {
    known(options, ["grants"], "explain");
    return JSON.parse(call(() => this.#native.explainJson(op, pathOf(path), strings(options.grants, pathOf))));
  }
  /**
   * Starts `command` caged: an array of arguments, or with `shell: true` one
   * command line for `/bin/sh -c`. Only `env` is set explicitly; the policy
   * decides which of this process's variables reach the child.
   */
  async spawn(command, options = {}) {
    known(options, SPAWN_OPTIONS, "spawn");
    const { shell = false, cwd, env, grants, stdin = false } = options;
    const handle = await wait(
      this.#native.spawn(argv(command, shell), {
        cwd: cwd == null ? undefined : pathOf(cwd),
        env: strings(env, String),
        grants: strings(grants, pathOf),
        stdin,
      }),
    );
    return new Run(handle);
  }
}

function argv(command, shell) {
  if (shell) {
    if (typeof command !== "string") throw new TypeError("with shell: true, the command is one string");
    return ["/bin/sh", "-c", command];
  }
  if (typeof command === "string") throw new TypeError("the command is an array; pass shell: true to run a command line");
  return command.map(String);
}

// ---- Runs ----

const live = new Set();
process.on("exit", () => {
  for (const r of live) r.close();
});

/** A run's piped output as a `Readable`: read only as fast as it is consumed. */
function readable(handle, which) {
  return new Readable({
    highWaterMark: 64 * 1024,
    read(size) {
      wait(handle.read(which, size)).then(
        (chunk) => this.push(chunk),
        (e) => this.destroy(e),
      );
    },
  });
}

/** A run's piped standard input as a `Writable`; ending it closes the pipe. */
function writable(handle) {
  return new Writable({
    write(chunk, _encoding, done) {
      wait(handle.write(chunk)).then(() => done(), done);
    },
    final(done) {
      handle.endStdin();
      done();
    },
    destroy(error, done) {
      handle.endStdin();
      done(error);
    },
  });
}

/** The controller of a run's terminal as a `Duplex`, with `resize` and `device`. */
function terminal(handle) {
  const pty = new Duplex({
    highWaterMark: 64 * 1024,
    read(size) {
      wait(handle.read(size)).then(
        (chunk) => this.push(chunk),
        (e) => this.destroy(e),
      );
    },
    write(chunk, _encoding, done) {
      wait(handle.write(chunk)).then(() => done(), done);
    },
    destroy(error, done) {
      handle.close();
      done(error);
    },
  });
  pty.device = handle.device;
  /** Sets the terminal's size; the program gets `SIGWINCH`. */
  pty.resize = ({ rows, cols }) => call(() => handle.resize(rows, cols));
  return pty;
}

/** A caged command. Kill, close, dispose or collect it to end the run. */
export class Run {
  #native;
  #streams = new Map();
  #pty;
  constructor(handle) {
    this.#native = handle;
    live.add(this);
  }
  /** The child's process id. */
  get pid() {
    return this.#native.pid;
  }
  #take(which, make) {
    if (!this.#streams.has(which)) {
      const piped = call(() => this.#native.take(which));
      this.#streams.set(which, piped ? make() : null);
    }
    return this.#streams.get(which);
  }
  /** Standard input as a `Writable` (`stdin: true` at spawn), else `null`; the first access takes it. */
  get stdin() {
    return this.#take("stdin", () => writable(this.#native));
  }
  /** Standard output as a `Readable`, else `null`; the first access takes it from `output()`. */
  get stdout() {
    return this.#take("stdout", () => readable(this.#native, "stdout"));
  }
  /** Standard error as a `Readable`, else `null`; the first access takes it from `output()`. */
  get stderr() {
    return this.#take("stderr", () => readable(this.#native, "stderr"));
  }
  /** The controller of the run's terminal (`Policy.withNewPty`), else `null`. */
  get pty() {
    if (this.#pty === undefined) {
      const handle = call(() => this.#native.takePty());
      this.#pty = handle ? terminal(handle) : null;
    }
    return this.#pty;
  }
  /**
   * The run's violations as they happen, once per run: each violation once,
   * in the order recorded; it ends once the child has exited and the record
   * is complete. Aborting `signal` stops the iteration (rejecting with its
   * reason), not the run. A reader more than 1,024 violations behind finds
   * the rest only in `violations()`.
   */
  violationStream(options = {}) {
    known(options, ["signal"], "violationStream");
    const { signal } = options;
    const handle = this.#native;
    call(() => handle.takeViolations());
    return (async function* stream() {
      try {
        for (;;) {
          const step = await abortable(wait(handle.nextViolation(250)), signal);
          if (step.violation) yield step.violation;
          else if (step.ended) return;
        }
      } finally {
        handle.closeViolations();
      }
    })();
  }
  /** Resolves when the child exits: `{ exitCode, signal }` (each `null` when absent). */
  async wait() {
    const exit = await wait(this.#native.wait());
    return { exitCode: exit.exitCode ?? null, signal: exit.signal ?? null };
  }
  /**
   * Writes `input`, reads standard output and error to the end and waits:
   * `{ exitCode, signal, stdout, stderr, timedOut }` with Buffers. A stream
   * already taken as a stream rejects with `ProcageError`.
   */
  output(options = {}) {
    known(options, ["input", "timeout"], "output");
    const { input, timeout } = options;
    for (const which of ["stdout", "stderr"]) {
      if (this.#streams.get(which)) {
        return Promise.reject(
          new ProcageError(`${which} was taken as a stream; read the rest from it, output() would return only part of it`),
        );
      }
    }
    if (input != null && this.#streams.get("stdin")) {
      return Promise.reject(new ProcageError("stdin was taken as a stream; write the input to it"));
    }
    const data = input == null ? undefined : Buffer.from(input);
    return wait(this.#native.output(data, timeout)).then((out) => ({
      ...out,
      exitCode: out.exitCode ?? null,
      signal: out.signal ?? null,
    }));
  }
  /** Ends the run now: the child and every process it started. */
  kill() {
    call(() => this.#native.kill());
  }
  /**
   * What the sandbox denied (when the cage records violations): objects
   * with `pid`, `process`, `operation`, `kind` (`"read"`, `"write"`,
   * `"exec"`, `"connect"`, `"signal"` or `"other"`; an open set), `target`,
   * `deniedBy` (the rule kind's code), `repeats` and `message`.
   */
  violations() {
    return wait(this.#native.violations());
  }
  /** How the run was caged, once the child has exited (this ends it). */
  receipt() {
    const text = call(() => this.#native.receiptJson());
    return text == null ? null : JSON.parse(text);
  }
  /** Ends the run and releases the handle. */
  close() {
    live.delete(this);
    this.#native.close();
  }
  [Symbol.dispose]() {
    this.close();
  }
  async [Symbol.asyncDispose]() {
    this.close();
  }
}

/**
 * The narrowest policy change that would allow one denied operation on
 * the next spawn. `toString()` is the sentence to show the user; `weakens`
 * marks a change that lifts a protection. Apply it only after approval.
 */
export class Suggestion {
  #native;
  constructor(handle) {
    this.#native = handle;
  }
  /** Whether the change lifts a protection rather than granting a path. */
  get weakens() {
    return this.#native.weakens;
  }
  /** A new policy with exactly this change; `policy` and running children are unchanged. */
  apply(policy) {
    return new Policy(this.#native.apply(policy.handle));
  }
  toString() {
    return this.#native.sentence();
  }
}

/**
 * procage's narrowest change to `policy` that would allow the operation
 * `violation` reports (a recorded one, or one built with `kind`, `target`
 * and `deniedBy`), or `null` (always for the `secrets` class). The child
 * chooses what it attempts: show the suggestion as it is.
 */
export function suggest(policy, violation) {
  const { kind, target = null, deniedBy, pid, process: name, operation } = violation;
  if (typeof kind !== "string" || typeof deniedBy !== "string") {
    throw new TypeError("a violation needs kind and deniedBy");
  }
  const handle = call(() =>
    native.suggest(policy.handle, { kind, target: target ?? undefined, deniedBy, pid, process: name, operation }),
  );
  return handle ? new Suggestion(handle) : null;
}

/**
 * Runs `command` caged to the end. `shell: true` runs one command line;
 * `encoding: "buffer"` keeps the output as Buffers; `input` is written to
 * standard input; `timeout` (milliseconds) ends the run and rejects with
 * `TimeoutError`; an aborted `signal` ends it and rejects with the
 * signal's reason; `check: true` rejects with `ExitError` on a non-zero
 * exit. With a policy, `decide`, `decideTimeoutMs` and `decideLocal` go to
 * its cage.
 * Resolves to `{ command, exitCode, signal, stdout, stderr, violations,
 * receipt }`.
 */
export async function run(policyOrCage, command, options = {}) {
  known(options, RUN_OPTIONS, "run");
  const { input, timeout, signal, encoding = "utf8", check = false, decide, decideTimeoutMs, decideLocal, ...spawn } = options;
  signal?.throwIfAborted();
  const deciding = [decide, decideTimeoutMs, decideLocal].some((v) => v !== undefined);
  if (deciding && policyOrCage instanceof Cage) throw new TypeError("decide is given to the Cage, not to run() with one");
  const cage =
    policyOrCage instanceof Cage ? policyOrCage : new Cage(policyOrCage, deciding ? { decide, decideTimeoutMs, decideLocal } : {});
  if (cage.newPty) {
    throw new UnsupportedError(
      "run() collects the output of pipes; a policy with a terminal of the run's own runs with cage.spawn and run.pty",
    );
  }
  const r = await cage.spawn(command, { ...spawn, stdin: input != null });
  const onAbort = () => r.kill();
  try {
    // It may have aborted during the spawn, before there was a run to end.
    signal?.throwIfAborted();
    signal?.addEventListener("abort", onAbort, { once: true });
    const out = await r.output({ input, timeout });
    signal?.throwIfAborted();
    const decode = (b) => (encoding === "buffer" ? b : b.toString(encoding));
    const result = {
      command: argv(command, spawn.shell ?? false),
      exitCode: out.exitCode,
      signal: out.signal,
      stdout: decode(out.stdout),
      stderr: decode(out.stderr),
      violations: await r.violations(),
      receipt: out.timedOut ? null : r.receipt(),
    };
    if (out.timedOut) throw new TimeoutError(`the run did not end within ${timeout} ms`, result);
    if (check && result.exitCode !== 0) {
      throw new ExitError(
        `the command exited with ${result.exitCode ?? result.signal}`,
        result,
      );
    }
    return result;
  } finally {
    signal?.removeEventListener("abort", onAbort);
    r.close();
  }
}
