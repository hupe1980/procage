// The binding on the kernel: the escape subset and the API, run from the
// installed package with Node's own test runner (node --test).

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  Cage,
  CapabilityGapError,
  ExitError,
  GrantError,
  Policy,
  PolicyError,
  ProcageError,
  TimeoutError,
  UnsupportedError,
  run,
  suggest,
} from "procage";
import { createServer } from "node:http";

const MACOS = process.platform === "darwin";

const workspace = () => realpathSync(mkdtempSync(join(tmpdir(), "procage-node-")));

/** A cage as a Linux user makes one (see the README). */
function cage(policy, options = {}) {
  const linux = MACOS ? {} : { acceptSpawnSnapshot: true, relax: ["waive:trust-handoff"] };
  return new Cage(policy, { ...linux, ...options });
}

/** `policy` refusing `setsid` on every Linux tier (T1 allows it by default):
 * the denial the violation tests provoke there. */
function refusingSetsid(policy) {
  const doc = policy.toJSON();
  if (!MACOS) doc.linux = { syscalls_deny: ["setsid"] };
  return Policy.fromJSON(doc);
}

const preset = (ws) => Policy.preset("agent_workspace", { workspace: ws });

/**
 * `policy` that may also run this Node binary, wherever it is installed (a
 * version manager or CI's tool cache is outside every preset), as a user
 * whose tools run Node would write it.
 */
function withNode(policy) {
  const doc = policy.toJSON();
  doc.fs.push({ access: "exec", target: { subpath: dirname(realpathSync(process.execPath)) } });
  return Policy.fromJSON(doc);
}

function gone(pid, within = 5000) {
  const end = Date.now() + within;
  while (Date.now() < end) {
    try {
      process.kill(pid, 0);
    } catch {
      return true;
    }
    spawnSync("/bin/sleep", ["0.02"]);
  }
  return false;
}

/** Whether a `sleep <seconds>` runs on the host. On Linux T1 a pid the caged
 * program reports is its namespace's, so runs are found by command line. */
function sleeping(seconds) {
  const line = `sleep ${seconds}`;
  if (MACOS) return execFileSync("/bin/ps", ["-axo", "command="], { encoding: "utf8" }).split("\n").some((l) => l.trim() === line);
  return readdirSync("/proc").some((pid) => {
    if (!/^\d+$/.test(pid)) return false;
    try {
      return readFileSync(`/proc/${pid}/cmdline`, "utf8") === `sleep\0${seconds}\0`;
    } catch {
      return false; // exited meanwhile
    }
  });
}

/** Whether `sleeping(seconds)` becomes `want` within 5 s. */
async function becomes(seconds, want) {
  const end = Date.now() + 5000;
  while (sleeping(seconds) !== want) {
    if (Date.now() > end) return false;
    await new Promise((r) => setTimeout(r, 20));
  }
  return true;
}

describe("escape subset", () => {
  const ws = workspace();
  const outside = workspace();
  writeFileSync(join(outside, "f"), "outside");
  const c = cage(preset(ws));

  it("the workspace is usable, and is the working directory", async () => {
    const done = await run(c, "echo hi > f && cat f && pwd", { shell: true });
    assert.equal(done.exitCode, 0, done.stderr);
    assert.equal(done.stdout, `hi\n${ws}\n`);
  });

  it("reading outside the workspace is refused", async () => {
    const done = await run(c, ["/bin/cat", join(outside, "f")]);
    assert.notEqual(done.exitCode, 0);
    assert.doesNotMatch(done.stdout, /outside/);
  });

  it("writing outside the workspace is refused", async () => {
    const done = await run(c, `echo x > '${join(outside, "g")}'`, { shell: true });
    assert.notEqual(done.exitCode, 0);
    assert.equal(existsSync(join(outside, "g")), false);
  });

  it("a secret is refused", async () => {
    if (MACOS) {
      const keychains = join(homedir(), "Library/Keychains");
      assert.ok(existsSync(keychains));
      const done = await run(c, ["/bin/ls", keychains]);
      assert.notEqual(done.exitCode, 0);
      return;
    }
    const dir = join(homedir(), ".aws");
    mkdirSync(dir, { recursive: true });
    const secret = join(dir, `procage-canary-${process.pid}`);
    writeFileSync(secret, "key");
    try {
      const done = await run(c, ["/bin/cat", secret]);
      assert.notEqual(done.exitCode, 0);
      assert.doesNotMatch(done.stdout, /key/);
    } finally {
      rmSync(secret);
    }
  });

  it("the network is refused", async () => {
    const script = "require('net').connect(53, '1.1.1.1').on('connect', () => process.exit(0)).on('error', (e) => { console.error(e.code); process.exit(1) })";
    const done = await run(cage(withNode(preset(ws))), [process.execPath, "-e", script], { cwd: ws, timeout: 30_000 });
    assert.notEqual(done.exitCode, 0, done.stderr);
  });

  it("process.env is not copied", async () => {
    process.env.PROCAGE_NODE_SECRET = "s3cret";
    try {
      const done = await run(c, ["/usr/bin/env"], { env: { VISIBLE: 1 } });
      assert.equal(done.exitCode, 0, done.stderr);
      assert.doesNotMatch(done.stdout, /s3cret/);
      assert.match(done.stdout, /VISIBLE=1/);
    } finally {
      delete process.env.PROCAGE_NODE_SECRET;
    }
  });
});

describe("policies", () => {
  it("an unknown field is refused", () => {
    assert.throws(() => Policy.fromJSON({ version: 2, bogus: 1 }), PolicyError);
  });

  it("only format version 2 is read; $schema is accepted", () => {
    assert.throws(() => Policy.fromJSON({ version: 1 }), (e) => e instanceof PolicyError && /version 2/.test(e.message));
    const doc = Policy.preset("minimal").toJSON();
    assert.equal(doc.version, 2);
    Policy.fromJSON({ ...doc, $schema: "https://example.invalid/policy.json" });
  });

  it("a proxy policy is an allowlist", () => {
    const doc = { ...Policy.preset("minimal").toJSON(), net: { proxy: ["example.com", "*.crates.io"] } };
    assert.deepEqual(Policy.fromJSON(doc).toJSON().net, { proxy: ["example.com", "*.crates.io"] });
    // No entry allows nothing: each flow is refused, or left to a decider.
    assert.deepEqual(Policy.fromJSON({ ...doc, net: { proxy: [] } }).toJSON().net, { proxy: [] });
    assert.throws(() => Policy.fromJSON({ ...doc, net: { proxy: ["*"] } }), PolicyError);
  });

  it("presets need a known name and an absolute workspace", () => {
    for (const [name, ws] of [["nope", "/tmp"], ["agent_workspace", "rel"]]) {
      assert.throws(() => Policy.preset(name, { workspace: ws }), PolicyError);
    }
    assert.throws(() => Policy.preset("agent_workspace"), PolicyError);
  });

  it("the read-only preset runs without options on every OS", async () => {
    const ws = workspace();
    const p = Policy.preset("agent_readonly", { workspace: ws });
    assert.deepEqual([...p.accept], ["grant-tmpdir"]);
    assert.deepEqual(p.toJSON().accept, ["grant-tmpdir"]);
    assert.deepEqual([...Policy.preset("minimal").accept], []);
    const done = await run(new Cage(p), ["ls"]);
    assert.equal(done.exitCode, 0);
  });

  it("presets are on the system base", () => {
    for (const name of ["minimal", "agent_readonly", "agent_workspace", "build"]) {
      const doc = Policy.preset(name, { workspace: workspace() }).toJSON();
      assert.equal(doc.base, "system", name);
      assert.deepEqual(doc.preset, { name }, name);
    }
  });

  it("JSON round-trips, and URLs are paths", () => {
    const ws = workspace();
    const p = Policy.preset("agent_readonly", { workspace: new URL(`file://${ws}/`) });
    assert.equal(p.workspace, ws);
    assert.equal(p.toJSON().workdir, ws);
    assert.equal(Policy.preset("minimal").workspace, null);
    assert.deepEqual(Policy.fromJSON(JSON.stringify(p)).toJSON(), p.toJSON());
  });

  it("a gap throws with the gaps", () => {
    // The other system's layer is an approximation either way.
    const doc = Policy.preset("minimal").toJSON();
    let construct;
    if (MACOS) {
      doc.linux = { syscalls_deny: [], landlock_extra: [] };
      construct = "linux-layer";
    } else {
      doc.seatbelt = { rules: [] };
      construct = "seatbelt-layer";
    }
    const policy = Policy.fromJSON(doc);
    assert.throws(
      () => new Cage(policy, { acceptSpawnSnapshot: true }),
      (e) =>
        e instanceof CapabilityGapError &&
        e instanceof ProcageError &&
        e.gaps.some((g) => g.construct === construct) &&
        typeof e.hint === "string" && e.hint.length > 0,
    );
  });

  it("a gap names the option that accepts it; macOS has none", () => {
    if (MACOS) {
      // macOS enforces the workspace preset exactly.
      assert.deepEqual(new Cage(preset(workspace())).relaxed, []);
      return;
    }
    assert.throws(
      () => new Cage(preset(workspace())),
      (e) => e instanceof CapabilityGapError && /accepts it/.test(e.message) && e.gaps.some((g) => g.accept.length),
    );
  });

  it("a profile cache is kept and checked", async () => {
    const cache = join(workspace(), "cache");
    const policy = Policy.fromJSON({ version: 2, base: "system" });
    const done = await run(cage(policy, { profileCache: cache }), ["/bin/echo", "ran"]);
    assert.equal(done.stdout, "ran\n");
    const store = join(cache, "procage-profiles");
    assert.equal(existsSync(store), MACOS);
    if (!MACOS) return;
    assert.equal(readdirSync(store).length, 1);
    chmodSync(store, 0o777);
    assert.throws(
      () => new Cage(policy, { profileCache: cache }),
      (e) => e instanceof ProcageError && /is open to/.test(e.message),
    );
  });

  it("a run memory limit needs a cgroup", async () => {
    // Never dropped in silence: a gap that says why, and one relaxation.
    const policy = Policy.fromJSON({ version: 2, base: "system", limits: { run_memory_bytes: 256 * 2 ** 20 } });
    const why = MACOS ? /macOS has no memory limit/ : /\/tmp is not a cgroup v2 directory/;
    assert.throws(
      () => new Cage(policy, { acceptSpawnSnapshot: true, cgroup: new URL("file:///tmp") }),
      (e) => e instanceof CapabilityGapError && e.gaps[0].construct === "limit-run-memory" && why.test(e.message),
    );
    const c = new Cage(policy, { acceptSpawnSnapshot: true, relax: ["no-run-memory-limit"] });
    assert.equal(c.relaxed.length, 1);
    const done = await run(c, ["/bin/echo", "ran"]);
    assert.equal(done.stdout, "ran\n");
    assert.equal(done.receipt.run_memory, undefined);
  });

  it("the runtime base starts one program", async () => {
    const policy = Policy.fromJSON({ version: 2, base: "runtime", process: { exec: "never" } });
    const c = MACOS ? new Cage(policy) : new Cage(policy, { acceptSpawnSnapshot: true });
    const done = await run(c, ["/bin/echo", "started"]);
    assert.equal(done.stdout, "started\n");
    assert.equal(done.receipt.base, "runtime");
  });

  it("exec program runs the program only", async () => {
    // By the policy JSON; on Linux an approximation accepted by name,
    // which the gap spells out.
    const policy = Policy.fromJSON({ version: 2, base: "system", process: { exec: "program", fork: true } });
    let c;
    if (MACOS) {
      c = new Cage(policy);
    } else {
      assert.throws(
        () => new Cage(policy, { acceptSpawnSnapshot: true }),
        (e) => e instanceof CapabilityGapError && e.gaps[0].accept.includes('allow: ["exec-program"]'),
      );
      c = new Cage(policy, { acceptSpawnSnapshot: true, allow: ["exec-program"] });
    }
    const done = await run(c, ["/bin/bash", "-c", "/bin/echo no 2>/dev/null || echo refused"]);
    assert.equal(done.stdout, "refused\n");
  });

  it("an allowed construct is checked", () => {
    assert.throws(() => new Cage(Policy.preset("minimal"), { allow: ["no-such-construct"] }), PolicyError);
  });

  it("a relaxation name is checked", () => {
    assert.throws(() => new Cage(Policy.preset("minimal"), { relax: ["waive:nope"] }), PolicyError);
  });
});

describe("like child_process", () => {
  const ws = workspace();
  const c = cage(preset(ws));

  it("input, buffers and the shell", async () => {
    assert.equal((await run(c, "echo $((6*7))", { shell: true })).stdout, "42\n");
    const done = await run(c, ["/bin/cat"], { input: "in", encoding: "buffer" });
    assert.deepEqual(done.stdout, Buffer.from("in"));
  });

  it("check rejects with ExitError and the result", async () => {
    await assert.rejects(run(c, "exit 7", { shell: true, check: true }), (e) => e instanceof ExitError && e.result.exitCode === 7);
  });

  it("the command and shell must agree", async () => {
    await assert.rejects(run(c, "echo hi"), TypeError);
    await assert.rejects(run(c, ["echo", "hi"], { shell: true }), TypeError);
  });
});

describe("lifetime", () => {
  const ws = workspace();
  const c = cage(preset(ws));

  it("a timeout ends the run", async () => {
    const rejected = assert.rejects(run(c, "exec sleep 4181", { shell: true, timeout: 1500 }), TimeoutError);
    assert.ok(await becomes(4181, true));
    await rejected;
    assert.ok(await becomes(4181, false));
  });

  it("aborting ends the run", async () => {
    const ac = new AbortController();
    const done = run(c, "exec sleep 4182", { shell: true, signal: ac.signal });
    assert.ok(await becomes(4182, true));
    ac.abort();
    await assert.rejects(done, (e) => e.name === "AbortError");
    assert.ok(await becomes(4182, false));
  });

  it("aborting during the spawn ends the run", async () => {
    const ac = new AbortController();
    const done = run(c, "exec sleep 4183", { shell: true, signal: ac.signal });
    ac.abort(); // the spawn is under way on its own thread
    await assert.rejects(done, (e) => e.name === "AbortError");
    assert.ok(await becomes(4183, false));
  });

  it("disposal ends the run", async () => {
    // What `await using r = await c.spawn(...)` calls at the end of the
    // block (the syntax needs Node 24; the method works from 22).
    const r = await c.spawn(["/bin/sleep", "300"]);
    await r[Symbol.asyncDispose]();
    assert.ok(gone(r.pid));
  });

  it("the exit of the Node process ends its runs", () => {
    const script = `
      import { Cage, Policy } from "procage";
      const linux = ${MACOS} ? {} : { acceptSpawnSnapshot: true, relax: ["waive:trust-handoff"] };
      const c = new Cage(Policy.preset("agent_workspace", { workspace: ${JSON.stringify(ws)} }), linux);
      const r = await c.spawn(["/bin/sleep", "300"]);
      console.log(r.pid);`;
    const pid = Number(execFileSync(process.execPath, ["--input-type=module", "-e", script], { cwd: fileURLToPath(new URL("..", import.meta.url)) }));
    assert.ok(gone(pid));
  });
});

describe("concurrency", () => {
  const ws = workspace();
  const c = cage(preset(ws));

  it("many runs at once, and the event loop stays free", async () => {
    const start = Date.now();
    let late = 0;
    const timer = setInterval(() => {
      const now = Date.now();
      late = Math.max(late, now - (timer.last ?? now));
      timer.last = now;
    }, 20);
    const done = await Promise.all(Array.from({ length: 6 }, (_, i) => run(c, `sleep 1; echo ${i}`, { shell: true })));
    clearInterval(timer);
    assert.deepEqual(done.map((d) => d.stdout), Array.from({ length: 6 }, (_, i) => `${i}\n`));
    assert.ok(Date.now() - start < 4000, "the runs ran at once");
    assert.ok(late < 500, `a 20 ms timer waited ${late} ms`);
  });
});

describe("records", () => {
  it("violations name what was denied", async () => {
    const ws = workspace();
    const outside = workspace();
    writeFileSync(join(outside, "f"), "x");
    const c = cage(refusingSetsid(withNode(preset(ws))), { violations: true });
    let done;
    if (MACOS) {
      done = await run(c, ["/bin/cat", join(outside, "f")], { cwd: ws });
      assert.ok(done.violations.some((v) => v.target === join(outside, "f") && v.kind === "read"), JSON.stringify(done.violations));
    } else {
      // Linux reports refused system calls.
      done = await run(c, [process.execPath, "-e", "try { require('child_process').execFileSync('/usr/bin/setsid', ['true']) } catch {}"], { cwd: ws });
      assert.ok(done.violations.some((v) => v.operation === "setsid"), JSON.stringify(done.violations));
    }
    assert.ok(done.violations.every((v) => v.message));
    const kinds = new Set(["read", "write", "exec", "connect", "signal", "other"]);
    assert.ok(done.violations.every((v) => kinds.has(v.kind)), JSON.stringify(done.violations));
  });

  it("the receipt parses", async () => {
    const done = await run(cage(preset(workspace())), ["/usr/bin/true"]);
    assert.equal(done.exitCode, 0);
    assert.ok(done.receipt.backend);
  });

  it("an undeclared grant is refused", async () => {
    const ws = workspace();
    await assert.rejects(
      cage(preset(ws)).spawn(["/usr/bin/true"], { grants: { nope: ws } }),
      (e) => e instanceof GrantError && /declare the grant/.test(e.hint),
    );
  });
});

// ---- Parity with the Rust API (spec 057) ----

/** `macos`, or the Linux tier the lane names; a lane that names none fails. */
function tier() {
  if (MACOS) return "macos";
  const t = process.env.PROCAGE_EXPECT_TIER;
  assert.ok(t === "T1" || t === "T2", "set PROCAGE_EXPECT_TIER to T1 or T2 on Linux");
  return t;
}

function withRule(policy, rule) {
  const doc = policy.toJSON();
  doc.fs.push(rule);
  return Policy.fromJSON(doc);
}

function withNet(policy, net) {
  return Policy.fromJSON({ ...policy.toJSON(), net });
}

/**
 * A shell script denied `n` distinct operations, `pause` seconds apart: reads
 * outside the workspace on macOS, leaving the run's session from `n` processes
 * on Linux (refused system calls are what Linux reports).
 */
function denials(n, outside, pause = 0) {
  const steps = [];
  for (let i = 0; i < n; i++) {
    // Programs by path: a search of the caller's PATH would be denied too.
    steps.push(MACOS ? `/bin/cat '${outside}/f${i}' 2>/dev/null` : "setsid true 2>/dev/null");
    if (pause && i + 1 < n) steps.push(`/bin/sleep ${pause}`);
  }
  return steps.join("; ") + "; true";
}

/** An HTTP server on 127.0.0.1. */
async function upstream() {
  const server = createServer((_, res) => res.end("upstream-ok"));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return server;
}

// Node's own HTTP client, through the run's proxy (an absolute-form request).
const FETCH = `
const http = require("http");
const proxy = new URL(process.env.HTTP_PROXY);
const req = http.get({ host: proxy.hostname, port: proxy.port, path: process.argv[1], headers: { host: new URL(process.argv[1]).host }, timeout: 10000 }, (res) => {
  let body = ""; res.on("data", (c) => (body += c));
  res.on("end", () => { console.log(res.statusCode, body); process.exit(res.statusCode === 200 ? 0 : 3); });
});
req.on("error", (e) => { console.log("refused", e.message); process.exit(3); });
`;

const CONNECT = `
const s = require("net").connect(Number(process.argv[1]), "127.0.0.1");
s.on("connect", () => { console.log("connected"); process.exit(0); });
s.on("error", (e) => { console.log("refused", e.message); process.exit(3); });
`;

describe("proxy", () => {
  const ws = workspace();
  const policy = withNode(preset(ws)).withProxy(["127.0.0.1"]);

  /**
   * The proxied cage, or null on Linux T2 where a seccomp profile refuses pidfd_getfd and the proxy is a
   * capability gap (asserted). PROCAGE_EXPECT_NET_SUPERVISOR (0 or 1) pins which.
   */
  function proxied(p, options = {}) {
    if (tier() !== "T2") return cage(p, options);
    let c = null;
    try {
      c = cage(p, options);
    } catch (e) {
      assert.ok(
        e instanceof CapabilityGapError && e.gaps.some((g) => g.construct === "net-proxy" && /pidfd/.test(g.subject ?? "")),
        e,
      );
    }
    const expected = process.env.PROCAGE_EXPECT_NET_SUPERVISOR;
    if (expected !== undefined) assert.equal(c !== null, expected === "1", "NET SUPERVISOR MISMATCH");
    return c;
  }

  it("reaches only the allowlisted upstream", async () => {
    const c = proxied(policy, { violations: true });
    if (!c) return;
    const server = await upstream();
    const { port } = server.address();
    try {
      const ok = await run(c, [process.execPath, "-e", FETCH, `http://127.0.0.1:${port}/`], { timeout: 60_000 });
      assert.equal(ok.exitCode, 0, ok.stdout + ok.stderr);
      assert.match(ok.stdout, /upstream-ok/);
      const refused = await run(c, [process.execPath, "-e", FETCH, `http://127.0.0.2:${port}/`], { timeout: 60_000 });
      assert.notEqual(refused.exitCode, 0, refused.stdout);
      assert.ok(
        refused.violations.some((v) => v.kind === "connect" && v.deniedBy === "allowlist" && v.target?.includes(`127.0.0.2:${port}`)),
        JSON.stringify(refused.violations),
      );
      const direct = await run(c, [process.execPath, "-e", CONNECT, String(port)], { timeout: 60_000 });
      // Tier T1 relays a direct connect to an allowed address to the proxy.
      assert.equal(direct.exitCode, tier() === "T1" ? 0 : 3, direct.stdout);
      const overridden = await run(c, [process.execPath, "-e", FETCH, `http://127.0.0.1:${port}/`], {
        timeout: 60_000,
        env: { HTTP_PROXY: "http://127.0.0.1:9" },
      });
      assert.equal(overridden.exitCode, 0, overridden.stdout);
    } finally {
      server.close();
    }
  });

  it("the receipt shows and digests the allowlist", async () => {
    const other = withNode(preset(ws)).withProxy(["127.0.0.1", "10.9.9.9"]);
    if (!proxied(policy)) return;
    const [a, b] = await Promise.all(
      [policy, other].map((p) => run(cage(p, { policyInReceipt: true }), ["/usr/bin/true"]).then((d) => d.receipt)),
    );
    assert.notEqual(a.policy_digest, b.policy_digest);
    assert.deepEqual(a.policy.net, { proxy: ["127.0.0.1/32"] });
    assert.deepEqual(b.policy.net, { proxy: ["127.0.0.1/32", "10.9.9.9/32"] });
  });

  it("a decider answers what the list does not allow, once per run", async () => {
    const asked = [];
    const decide = async (flow) => {
      asked.push(flow);
      return flow.host === "localhost";
    };
    const c = proxied(policy, { violations: true, decide });
    if (!c) return;
    const server = await upstream();
    const { port } = server.address();
    try {
      for (let i = 0; i < 2; i++) {
        const ok = await run(c, [process.execPath, "-e", FETCH, `http://localhost:${port}/`], { timeout: 60_000 });
        assert.equal(ok.exitCode, 0, ok.stdout + ok.stderr);
        assert.match(ok.stdout, /upstream-ok/);
        assert.equal(ok.receipt.egress_decider, true);
      }
      assert.deepEqual(
        asked.map((f) => [f.host, f.port, f.protocol]),
        [["localhost", port, "http"], ["localhost", port, "http"]],
      );
      assert.notEqual(asked[0].run, asked[1].run);
      // An address that is not public is never offered.
      const refused = await run(c, [process.execPath, "-e", FETCH, `http://127.0.0.2:${port}/`], { timeout: 60_000 });
      assert.equal(refused.exitCode, 3, refused.stdout);
      assert.equal(asked.length, 2);
      const plain = proxied(policy);
      assert.equal((await run(plain, ["/usr/bin/true"])).receipt.egress_decider, false);
    } finally {
      server.close();
    }
  });

  it("a decider is offered local addresses only with decideLocal", async () => {
    const server = await upstream();
    const { port } = server.address();
    const none = withNode(preset(ws)).withProxy([]);
    try {
      for (const decideLocal of [false, true]) {
        const asked = [];
        const c = proxied(none, { decideLocal, decide: (flow) => asked.push(flow.host) > 0 });
        if (!c) return;
        const done = await run(c, [process.execPath, "-e", FETCH, `http://127.0.0.1:${port}/`], { timeout: 60_000 });
        assert.equal(done.exitCode, decideLocal ? 0 : 3, done.stdout + done.stderr);
        assert.deepEqual(asked, decideLocal ? ["127.0.0.1"] : []);
        assert.equal(done.receipt.egress_decider_local, decideLocal);
      }
    } finally {
      server.close();
    }
  });

  it("a decider that fails denies", async () => {
    const server = await upstream();
    const { port } = server.address();
    try {
      for (const [decide, decideTimeoutMs, why] of [
        [() => false, 30_000, "denied by the caller's decision"],
        [() => 1, 30_000, "denied by the caller's decision"],
        [async () => "yes", 30_000, "denied by the caller's decision"],
        [() => { throw new Error("permission service down"); }, 30_000, "no decision: the decider failed: permission service down"],
        [() => Promise.reject(new Error("offline")), 30_000, "no decision: the decider failed: offline"],
        [() => new Promise(() => {}), 200, "no decision: the decider did not answer within 200 ms"],
      ]) {
        const c = proxied(policy, { violations: true, decide, decideTimeoutMs });
        if (!c) return;
        const start = Date.now();
        const done = await run(c, [process.execPath, "-e", FETCH, `http://localhost:${port}/`], { timeout: 60_000 });
        assert.equal(done.exitCode, 3, `${why}: ${done.stdout}`);
        if (decideTimeoutMs < 1000) assert.ok(Date.now() - start < 20_000, "denied at the timeout"); // the promise never settles
        const targets = done.violations.map((v) => v.target ?? "");
        assert.ok(targets.some((t) => t.includes(why)), `${why}: ${JSON.stringify(targets)}`);
      }
    } finally {
      server.close();
    }
  });

  it("decide is checked and given to a policy only", async () => {
    assert.throws(() => new Cage(policy, { decide: 42 }), TypeError);
    assert.throws(() => new Cage(policy, { decide: () => true, decideTimeoutMs: 0 }), RangeError);
    const c = proxied(policy);
    if (!c) return;
    await assert.rejects(run(c, ["/usr/bin/true"], { decide: () => true }), TypeError);
    if (MACOS) {
      const server = await upstream();
      try {
        const url = `http://localhost:${server.address().port}/`;
        const done = await run(policy, [process.execPath, "-e", FETCH, url], { timeout: 60_000, decide: () => true });
        assert.equal(done.exitCode, 0, done.stdout + done.stderr);
      } finally {
        server.close();
      }
    }
  });

  it("withProxy refuses any other network and too wide entries", () => {
    const base = preset(ws);
    for (const [net, name] of [[{ loopback: "any" }, "loopback"], ["ip", "ip"], ["all", "all"]]) {
      assert.throws(() => withNet(base, net).withProxy(["crates.io"]), (e) => e instanceof PolicyError && e.message.includes(name));
    }
    assert.throws(() => policy.withProxy(["pypi.org"]), (e) => e instanceof PolicyError && e.message.includes("127.0.0.1"));
    assert.equal(base.toJSON().net, "none");
    for (const [entries, named] of [[["*"], "*"], [["*.com"], "*.com"]]) {
      assert.throws(() => base.withProxy(entries), (e) => e instanceof PolicyError && e.message.includes(named));
    }
    assert.deepEqual(base.withProxy([]).toJSON().net, { proxy: [] });
  });

  it("unknown options are refused, never ignored", async () => {
    assert.throws(() => new Cage(preset(ws), { proxy: ["127.0.0.1"] }), (e) => e instanceof TypeError && /proxy/.test(e.message));
    await assert.rejects(cage(preset(ws)).spawn(["/usr/bin/true"], { stdout: "pipe" }), TypeError);
    await assert.rejects(run(cage(preset(ws)), ["/usr/bin/true"], { proxy: true }), TypeError);
  });
});

describe("streams", () => {
  const ws = workspace();
  const outside = workspace();
  for (let i = 0; i < 4; i++) writeFileSync(join(outside, `f${i}`), "x");
  const c = cage(refusingSetsid(withNode(preset(ws))), { violations: true });

  it("output arrives as it is written", async () => {
    const start = Date.now();
    const r = await c.spawn(["/bin/sh", "-c", "echo one; sleep 2; echo two"]);
    const chunks = [];
    for await (const chunk of r.stdout) {
      chunks.push({ text: String(chunk), at: Date.now() - start });
    }
    assert.equal(chunks.map((c) => c.text).join(""), "one\ntwo\n");
    assert.ok(chunks[0].at < 1500, `the first line came after ${chunks[0].at} ms`);
    assert.deepEqual(await r.wait(), { exitCode: 0, signal: null });
    r.close();
  });

  it("stdin is a Writable", async () => {
    const r = await c.spawn(["/bin/cat"], { stdin: true });
    r.stdin.end("hello\n");
    let out = "";
    for await (const chunk of r.stdout) out += chunk;
    assert.equal(out, "hello\n");
    r.close();
  });

  it("an unread flood blocks the child, not the host", async () => {
    const before = process.resourceUsage().maxRSS;
    const r = await c.spawn(["/bin/dd", "if=/dev/zero", "bs=1048576", "count=1024"]);
    const out = r.stdout;
    out.pause();
    await new Promise((resolve) => setTimeout(resolve, 5000));
    const grown = (process.resourceUsage().maxRSS - before) * 1024;
    assert.ok(grown < 64 << 20, `grew ${grown} bytes`);
    r.kill();
    const exit = await r.wait();
    assert.notEqual(exit.exitCode, 0);
    out.resume();
    r.close();
  });

  it("collecting a stream already read rejects", async () => {
    const r = await c.spawn(["/bin/sh", "-c", "echo one"]);
    r.stdout;
    await assert.rejects(r.output(), (e) => e instanceof ProcageError && /stdout/.test(e.message));
    r.close();
  });

  it("the violation stream yields each violation once", async () => {
    const r = await c.spawn(["/bin/sh", "-c", denials(3, outside)]);
    const streamed = [];
    for await (const v of r.violationStream()) streamed.push(v);
    assert.equal((await r.wait()).exitCode, 0);
    assert.equal(streamed.length, 3, JSON.stringify(streamed));
    assert.deepEqual(streamed, await r.violations());
    assert.throws(() => r.violationStream(), ProcageError);
    r.close();
  });

  it("a denial arrives while the run goes on", async () => {
    const r = await c.spawn(["/bin/sh", "-c", denials(2, outside, 3)]);
    const stream = r.violationStream();
    const first = await stream.next();
    assert.ok(first.value, "a violation");
    let exited = false;
    r.wait().then(() => (exited = true), () => {});
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(exited, false, "the second denial has not happened yet");
    let rest = 0;
    for await (const _ of stream) rest++;
    assert.equal(rest, 1);
    r.close();
  });

  it("an aborted signal stops the iteration, not the run", async () => {
    const r = await c.spawn(["/bin/sleep", "3"]);
    const controller = new AbortController();
    setTimeout(() => controller.abort(new Error("enough")), 300);
    await assert.rejects(
      (async () => {
        for await (const _ of r.violationStream({ signal: controller.signal })) {
          /* none come */
        }
      })(),
      /enough/,
    );
    let exited = false;
    r.wait().then(() => (exited = true), () => {});
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(exited, false);
    r.close();
  });

  it("no stream without recording", async () => {
    const r = await cage(preset(ws)).spawn(["/usr/bin/true"]);
    assert.throws(() => r.violationStream(), UnsupportedError);
    r.close();
  });

  it("pending streams leave the thread pool to the host", async () => {
    const runs = await Promise.all(Array.from({ length: 8 }, () => c.spawn(["/bin/sleep", "5"])));
    const pending = runs.flatMap((r) => {
      const stream = r.violationStream();
      return [r.wait(), new Promise((resolve) => r.stdout.once("data", resolve).once("end", resolve)), stream.next()];
    });
    const start = Date.now();
    const { readFile } = await import("node:fs/promises");
    await readFile(fileURLToPath(import.meta.url));
    const ninth = await run(c, ["/bin/echo", "ninth"]);
    assert.equal(ninth.stdout, "ninth\n");
    assert.ok(Date.now() - start < 3000, `the host waited ${Date.now() - start} ms`);
    for (const r of runs) r.kill();
    await Promise.all(pending);
    for (const r of runs) r.close();
  });
});

describe("suggest", () => {
  const ws = workspace();
  const outside = workspace();
  const policy = preset(ws);

  it("a denied write suggests that path, and the retry succeeds", async () => {
    // An existing file: Landlock grants only paths that exist at spawn.
    const target = join(outside, "kept");
    writeFileSync(target, "old\n");
    const c = cage(policy, { violations: true });
    const running = await c.spawn(["/bin/sh", "-c", `read go; echo x > '${target}' && echo written || echo denied`], { stdin: true });
    const done = await run(c, ["/bin/sh", "-c", `echo x > '${target}'`]);
    assert.notEqual(done.exitCode, 0);
    // Linux records refused system calls, not file denials: there the
    // caller states the denial the kernel just made.
    const write = MACOS
      ? done.violations.find((v) => v.kind === "write" && v.target === target)
      : { kind: "write", target, deniedBy: "not-granted" };
    assert.ok(write, JSON.stringify(done.violations));
    const s = suggest(policy, write);
    assert.equal(s.weakens, false);
    assert.match(String(s), /writing/);
    assert.ok(String(s).includes(target));
    const wider = s.apply(policy);
    running.stdin.end("go\n");
    let said = "";
    for await (const chunk of running.stdout) said += chunk;
    assert.equal(said, "denied\n");
    running.close();
    assert.equal(readFileSync(target, "utf8"), "old\n");
    let retry;
    try {
      retry = cage(wider);
    } catch (e) {
      // Where the target only approximates the literal grant, the gap names
      // the option that accepts it.
      assert.ok(e instanceof CapabilityGapError && e.gaps.some((g) => g.accept.includes('allow: ["fs-literal"]')), e);
      retry = cage(wider, { allow: ["fs-literal"] });
    }
    const again = await run(retry, ["/bin/sh", "-c", `echo x > '${target}'`]);
    assert.equal(again.exitCode, 0, again.stderr);
    assert.equal(readFileSync(target, "utf8"), "x\n");
  });

  it("a protect rule's suggestion weakens; the secrets class has none", () => {
    const locked = join(ws, "locked");
    const p = withRule(policy, { access: "protect", target: { subpath: locked } });
    const s = suggest(p, { kind: "write", target: join(locked, "f"), deniedBy: "protect" });
    assert.equal(s.weakens, true);
    assert.ok(String(s).includes(locked));
    assert.equal(suggest(policy, { kind: "read", target: join(homedir(), ".ssh/id_ed25519"), deniedBy: "hard-deny:secrets" }), null);
    assert.throws(() => suggest(policy, { kind: "read" }), TypeError);
  });
});

describe("explain and diff", () => {
  const ws = workspace();
  const locked = join(ws, "locked");
  mkdirSync(locked);
  writeFileSync(join(locked, "f"), "x");

  it("a protected path is explained denied, and the kernel agrees", async () => {
    const p = withRule(preset(ws), { access: "protect", target: { subpath: locked } });
    if (tier() === "T2") {
      assert.throws(() => cage(p), CapabilityGapError);
      return;
    }
    const c = cage(p);
    const answer = c.explain("write", join(locked, "f"));
    assert.equal(answer.decision, "denied", JSON.stringify(answer));
    assert.equal(answer.by.kind, "rule");
    assert.equal(answer.by.rule.access, "protect");
    const done = await run(c, ["/bin/sh", "-c", `echo y >> '${join(locked, "f")}'`]);
    assert.notEqual(done.exitCode, 0);
    assert.equal(readFileSync(join(locked, "f"), "utf8"), "x");
    assert.equal(c.explain("write", join(ws, "free")).decision, "allowed");
    assert.throws(() => c.explain("delete", ws), TypeError);
  });

  it("a diff lists the added grant per target", () => {
    const a = Policy.fromJSON({ ...Policy.preset("agent_readonly", { workspace: ws }).toJSON(), waive: ["trust-handoff"] });
    const b = withRule(a, { access: "write", target: { subpath: join(ws, "out") } });
    const targets = ["macos", "linux-t1", "linux-t2"];
    const d = a.diff(b, { targets, acceptSpawnSnapshot: true });
    for (const t of targets) {
      assert.ok(
        d.entries.some((e) => e.target === t && e.direction === "loosens" && e.by.kind === "rule" && e.by.rule.target.subpath === join(ws, "out")),
        `${t}: ${JSON.stringify(d)}`,
      );
    }
    assert.deepEqual(a.diff(a, { targets: ["macos"] }).entries, []);
    assert.throws(() => a.diff(b, { targets: ["windows"] }), TypeError);
  });
});

describe("terminal", () => {
  const ws = workspace();
  const c = cage(preset(ws).withNewPty());

  it("the run has a terminal of its own", async () => {
    const r = await c.spawn(["/bin/sh", "-c", "tty; read a; stty size; read b; stty size; echo got:$b"]);
    const pty = r.pty;
    let seen = "";
    const ended = new Promise((resolve) => pty.on("end", resolve).on("close", resolve));
    pty.on("data", (d) => (seen += d));
    const until = async (text) => {
      const deadline = Date.now() + 20_000;
      while (!seen.includes(text)) {
        assert.ok(Date.now() < deadline, `${text}: ${seen}`);
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    };
    await until(pty.device);
    pty.write("a\n");
    await until("24 80");
    pty.resize({ rows: 30, cols: 100 });
    pty.write("b\n");
    await until("30 100");
    await until("got:b");
    assert.equal((await r.wait()).exitCode, 0);
    r.close();
    await ended;
    pty.destroy();
  });

  it("one-shot runs and pipes are refused", async () => {
    await assert.rejects(run(c, ["/usr/bin/true"]), UnsupportedError);
    await assert.rejects(c.spawn(["/usr/bin/true"], { stdin: true }), TypeError);
    assert.throws(() => Policy.preset("minimal").withNewPty().withNewPty(), PolicyError);
  });
});

describe("loader", () => {
  it("loads the packaged addon whatever the environment says", () => {
    const out = execFileSync(process.execPath, ["--input-type=module", "-e", `import("procage").then(() => console.log("ok"))`], {
      env: { ...process.env, NAPI_RS_NATIVE_LIBRARY_PATH: "/nonexistent/evil.node" },
      cwd: fileURLToPath(new URL("..", import.meta.url)),
    });
    assert.equal(String(out).trim(), "ok");
  });
});

describe("example", () => {
  it("the shell tool runs a command", () => {
    const ws = workspace();
    const example = fileURLToPath(new URL("../examples/shell-tool.js", import.meta.url));
    const out = execFileSync(process.execPath, [example, ws, "echo caged > note && cat note"], {
      cwd: fileURLToPath(new URL("..", import.meta.url)),
    });
    assert.match(String(out), /caged/);
  });

  it("the shell tool keeps suggestions for the user", async () => {
    const { forTheUser } = await import(new URL("../examples/shell-tool.js", import.meta.url));
    const target = join(workspace(), "out");
    const said = forTheUser(workspace(), [{ kind: "write", target, deniedBy: "not-granted" }]);
    assert.equal(said.length, 1);
    assert.ok(said[0].includes(target), said[0]);
  });
});
