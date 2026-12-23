"""The binding on the kernel: the escape subset and the API, run from the
installed wheel with the standard library only (python -m unittest)."""

import concurrent.futures
import gc
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path

import procage

MACOS = sys.platform == "darwin"


def workspace() -> str:
    return os.path.realpath(tempfile.mkdtemp(prefix="procage-py-"))


def cage(policy: procage.Policy, **kw) -> procage.Cage:
    """A cage as a Linux user makes one: the spawn-time approximations
    accepted, and the trust-handoff waiver where the tier needs it (fit
    relaxes only what the host cannot enforce)."""
    if not MACOS:
        kw.setdefault("accept_spawn_snapshot", True)
        kw.setdefault("relax", ["waive:trust-handoff"])
    return procage.Cage(policy, **kw)


def refusing_setsid(policy: procage.Policy) -> procage.Policy:
    """`policy` refusing `setsid` on every Linux tier (T1 allows it by
    default): the denial the violation tests provoke there."""
    doc = json.loads(policy.to_json())
    if not MACOS:
        doc["linux"] = {"syscalls_deny": ["setsid"]}
    return procage.Policy.from_json(json.dumps(doc))


def sh(c: procage.Cage, script: str, **kw) -> procage.Completed:
    return procage.run(c, ["/bin/sh", "-c", script], timeout=60, **kw)


def gone(pid: int, within: float = 5.0) -> bool:
    end = time.monotonic() + within
    while time.monotonic() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.02)
    return False


def sleeping(seconds: int) -> bool:
    """Whether a `sleep <seconds>` runs on the host. On Linux T1 a pid the
    caged program reports is its namespace's, so runs are found by command
    line."""
    if MACOS:
        out = subprocess.run(["/bin/ps", "-axo", "command="], capture_output=True, text=True, check=True).stdout
        return any(line.strip() == f"sleep {seconds}" for line in out.splitlines())
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                if (entry / "cmdline").read_bytes() == f"sleep\0{seconds}\0".encode():
                    return True
            except OSError:
                pass  # exited meanwhile
    return False


class EscapeSubset(unittest.TestCase):
    """What the cage refuses, observed through the binding."""

    def setUp(self) -> None:
        self.ws = workspace()
        self.outside = workspace()
        Path(self.outside, "f").write_text("outside")
        self.cage = cage(procage.Policy.preset("agent_workspace", workspace=self.ws))

    def test_the_workspace_is_usable(self) -> None:
        done = sh(self.cage, "echo hi > f && cat f", cwd=self.ws)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, b"hi\n")

    def test_reading_outside_the_workspace_is_refused(self) -> None:
        done = sh(self.cage, f"cat '{self.outside}/f'", cwd=self.ws)
        self.assertNotEqual(done.returncode, 0)
        self.assertNotIn(b"outside", done.stdout)

    def test_writing_outside_the_workspace_is_refused(self) -> None:
        done = sh(self.cage, f"echo x > '{self.outside}/g'", cwd=self.ws)
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse(Path(self.outside, "g").exists())

    def test_a_secret_is_refused(self) -> None:
        if MACOS:
            # Every account has it; listing it reads nothing.
            target = Path.home() / "Library/Keychains"
            self.assertTrue(target.is_dir())
            done = sh(self.cage, f"ls '{target}'", cwd=self.ws)
            self.assertNotEqual(done.returncode, 0)
            return
        secret = Path.home() / ".aws" / f"procage-canary-{os.getpid()}"
        secret.parent.mkdir(exist_ok=True)
        secret.write_text("key")
        try:
            done = sh(self.cage, f"cat '{secret}'", cwd=self.ws)
            self.assertNotEqual(done.returncode, 0)
            self.assertNotIn(b"key", done.stdout)
        finally:
            secret.unlink()

    def test_the_network_is_refused(self) -> None:
        script = "import socket; socket.create_connection(('1.1.1.1', 53), 3)"
        done = procage.run(self.cage, ["/usr/bin/python3", "-c", script], cwd=self.ws, timeout=60)
        self.assertNotEqual(done.returncode, 0)
        self.assertRegex(done.stderr, rb"PermissionError|Operation not permitted|Permission denied")

    def test_the_callers_environment_is_not_copied(self) -> None:
        os.environ["PROCAGE_PY_SECRET"] = "s3cret"
        try:
            done = procage.run(self.cage, ["/usr/bin/env"], env={"VISIBLE": "1"}, cwd=self.ws)
        finally:
            del os.environ["PROCAGE_PY_SECRET"]
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn(b"s3cret", done.stdout)
        self.assertIn(b"VISIBLE=1", done.stdout)


class Policies(unittest.TestCase):
    def test_an_unknown_field_is_refused(self) -> None:
        with self.assertRaises(procage.PolicyError):
            procage.Policy.from_json('{"version": 2, "bogus": 1}')

    def test_only_format_version_2_is_read(self) -> None:
        with self.assertRaises(procage.PolicyError) as caught:
            procage.Policy.from_json('{"version": 1}')
        self.assertIn("version 2", str(caught.exception))
        doc = json.loads(procage.Policy.preset("minimal").to_json())
        self.assertEqual(doc["version"], 2)
        doc["$schema"] = "https://example.invalid/policy.json"
        procage.Policy.from_json(json.dumps(doc))

    def test_a_proxy_policy_is_an_allowlist(self) -> None:
        doc = json.loads(procage.Policy.preset("minimal").to_json())
        doc["net"] = {"proxy": ["example.com", "*.crates.io"]}
        again = json.loads(procage.Policy.from_json(json.dumps(doc)).to_json())
        self.assertEqual(again["net"], {"proxy": ["example.com", "*.crates.io"]})
        # No host: allows nothing, or leaves every host to a decider.
        doc["net"] = {"proxy": []}
        again = json.loads(procage.Policy.from_json(json.dumps(doc)).to_json())
        self.assertEqual(again["net"], {"proxy": []})

    def test_presets_need_a_known_name_and_an_absolute_workspace(self) -> None:
        for args in (("nope", "/tmp"), ("agent_workspace", "rel")):
            with self.assertRaises(procage.PolicyError, msg=str(args)):
                procage.Policy.preset(*args)
        with self.assertRaises(procage.PolicyError):
            procage.Policy.preset("agent_workspace")
        # A trailing slash names the same directory.
        procage.Policy.preset("agent_workspace", workspace=workspace() + "/")

    def test_presets_are_on_the_system_base(self) -> None:
        for name in ("minimal", "agent_readonly", "agent_workspace", "build"):
            ws = None if name == "minimal" else workspace()
            doc = json.loads(procage.Policy.preset(name, workspace=ws).to_json())
            self.assertEqual(doc["base"], "system", name)
            self.assertEqual(doc["preset"], {"name": name})

    def test_json_round_trips(self) -> None:
        p = procage.Policy.preset("agent_readonly", workspace=workspace())
        again = procage.Policy.from_json(p.to_json())
        self.assertEqual(json.loads(again.to_json()), json.loads(p.to_json()))

    def test_a_gap_raises_with_the_gaps(self) -> None:
        # The other system's layer is an approximation either way.
        doc = json.loads(procage.Policy.preset("minimal").to_json())
        if MACOS:
            doc["linux"] = {"syscalls_deny": [], "landlock_extra": []}
            construct = "linux-layer"
        else:
            doc["seatbelt"] = {"rules": []}
            construct = "seatbelt-layer"
        policy = procage.Policy.from_json(json.dumps(doc))
        with self.assertRaises(procage.CapabilityGapError) as caught:
            procage.Cage(policy, accept_spawn_snapshot=True)
        self.assertIsInstance(caught.exception, procage.Error)
        self.assertIn(construct, [g["construct"] for g in caught.exception.gaps])
        self.assertTrue(caught.exception.hint, "a gap says what to do about it")

    def test_a_gap_says_which_option_accepts_it(self) -> None:
        # The data classes are approximations a caller accepts by name; the
        # message says how, and nothing is accepted without it.
        doc = json.loads(procage.Policy.preset("agent_workspace", workspace=workspace()).to_json())
        policy = procage.Policy.from_json(json.dumps(doc))
        if MACOS:
            doc["linux"] = {"syscalls_deny": [], "landlock_extra": []}
            layered = procage.Policy.from_json(json.dumps(doc))
            with self.assertRaises(procage.CapabilityGapError) as caught:
                procage.Cage(layered)
            gap = caught.exception.gaps[0]
            # macOS ignores the Linux layer: an approximation, accepted by name.
            self.assertEqual(gap["accept"], ['allow=["linux-layer"]'])
            self.assertIn("accepts it", str(caught.exception))
            procage.Cage(layered, allow=["linux-layer"])
            return
        with self.assertRaises(procage.CapabilityGapError) as caught:
            procage.Cage(policy)
        hinted = [g for g in caught.exception.gaps if g["accept"]]
        self.assertTrue(hinted, caught.exception.gaps)
        self.assertIn("accepts it", str(caught.exception))

    def test_a_run_memory_limit_needs_a_cgroup(self) -> None:
        # Never dropped in silence: a gap that says why, and one relaxation.
        doc = {"version": 2, "base": "system", "limits": {"run_memory_bytes": 256 << 20}}
        policy = procage.Policy.from_json(json.dumps(doc))
        with self.assertRaises(procage.CapabilityGapError) as caught:
            procage.Cage(policy, accept_spawn_snapshot=True, cgroup=Path("/tmp"))
        (gap,) = caught.exception.gaps
        self.assertEqual(gap["construct"], "limit-run-memory")
        why = "macOS has no memory limit" if MACOS else "/tmp is not a cgroup v2 directory"
        self.assertIn(why, str(caught.exception))
        c = procage.Cage(policy, accept_spawn_snapshot=True, relax=["no-run-memory-limit"])
        self.assertEqual(len(c.relaxed), 1)
        done = procage.run(c, ["/bin/echo", "ran"], timeout=60)
        self.assertEqual(done.stdout, b"ran\n")
        self.assertNotIn("run_memory", done.receipt)

    def test_a_profile_cache_is_kept_and_checked(self) -> None:
        cache = Path(workspace()) / "cache"
        policy = procage.Policy.from_json(json.dumps({"version": 2, "base": "system"}))
        c = cage(policy, profile_cache=cache)
        self.assertEqual(procage.run(c, ["/bin/echo", "ran"], timeout=60).stdout, b"ran\n")
        store = cache / "procage-profiles"
        self.assertEqual(store.exists(), MACOS)
        if not MACOS:
            return
        self.assertEqual(len(list(store.iterdir())), 1)
        store.chmod(0o777)
        with self.assertRaises(procage.Error) as caught:
            procage.Cage(policy, profile_cache=cache)
        self.assertIn("is open to", str(caught.exception))

    def test_the_runtime_base_starts_one_program(self) -> None:
        doc = {"version": 2, "base": "runtime", "process": {"exec": "never"}}
        policy = procage.Policy.from_json(json.dumps(doc))
        c = procage.Cage(policy) if MACOS else procage.Cage(policy, accept_spawn_snapshot=True)
        done = procage.run(c, ["/bin/echo", "started"], timeout=60)
        self.assertEqual(done.stdout, b"started\n")
        self.assertEqual(done.receipt["base"], "runtime")

    def test_exec_program_runs_the_program_only(self) -> None:
        # The program only, by the policy JSON; on Linux an approximation
        # accepted by name, which the gap spells out.
        doc = {"version": 2, "base": "system", "process": {"exec": "program", "fork": True}}
        policy = procage.Policy.from_json(json.dumps(doc))
        if MACOS:
            c = procage.Cage(policy)
        else:
            with self.assertRaises(procage.CapabilityGapError) as caught:
                procage.Cage(policy, accept_spawn_snapshot=True)
            self.assertIn('allow=["exec-program"]', caught.exception.gaps[0]["accept"])
            c = procage.Cage(policy, accept_spawn_snapshot=True, allow=["exec-program"])
        done = procage.run(c, ["/bin/bash", "-c", "/bin/echo no 2>/dev/null || echo refused"], timeout=60)
        self.assertEqual(done.stdout, b"refused\n")

    def test_an_allowed_construct_is_checked(self) -> None:
        with self.assertRaises(procage.PolicyError):
            procage.Cage(procage.Policy.preset("minimal"), allow=["no-such-construct"])

    def test_a_relaxation_name_is_checked(self) -> None:
        with self.assertRaises(procage.PolicyError):
            procage.Cage(procage.Policy.preset("minimal"), relax=["waive:nope"])


class Lifetime(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = workspace()
        self.cage = cage(procage.Policy.preset("agent_workspace", workspace=self.ws))

    def test_collecting_a_run_kills_it(self) -> None:
        r = self.cage.spawn(["/bin/sleep", "300"], cwd=self.ws)
        pid = r.pid
        del r
        gc.collect()
        self.assertTrue(gone(pid))

    def test_interpreter_exit_kills_live_runs(self) -> None:
        script = textwrap.dedent(
            f"""
            import procage, sys
            cage = procage.Cage(
                procage.Policy.preset("agent_workspace", workspace={self.ws!r}),
                {'' if MACOS else 'accept_spawn_snapshot=True, relax=["waive:trust-handoff"],'}
            )
            run = cage.spawn(["/bin/sleep", "300"], cwd={self.ws!r})
            print(run.pid, flush=True)
            """
        )
        out = subprocess.run([sys.executable, "-c", script], capture_output=True, timeout=60, check=True)
        self.assertTrue(gone(int(out.stdout)), out.stderr)

    def test_kill_ends_a_run(self) -> None:
        r = self.cage.spawn(["/bin/sleep", "300"], cwd=self.ws)
        r.kill()
        self.assertLess(r.wait(timeout=5), 0)
        self.assertTrue(gone(r.pid))

    def test_wait_times_out(self) -> None:
        with self.cage.spawn(["/bin/sleep", "300"], cwd=self.ws) as r:
            with self.assertRaises(TimeoutError):
                r.wait(timeout=0.2)


class Concurrency(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = workspace()
        self.cage = cage(procage.Policy.preset("agent_workspace", workspace=self.ws))

    def test_spawns_from_several_threads_complete(self) -> None:
        errors: list[BaseException] = []

        def work() -> None:
            try:
                for _ in range(20):
                    done = procage.run(self.cage, ["/bin/echo", "ok"], cwd=self.ws, timeout=60)
                    assert done.returncode == 0 and done.stdout == b"ok\n", done
            except BaseException as e:  # noqa: BLE001 - reported below
                errors.append(e)

        threads = [threading.Thread(target=work) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_waiting_releases_the_interpreter(self) -> None:
        r = self.cage.spawn(["/bin/sleep", "1"], cwd=self.ws)
        ticks = 0
        waiter = threading.Thread(target=r.wait)
        waiter.start()
        while waiter.is_alive():
            ticks += 1
            time.sleep(0.001)
        # Holding the lock for the second would leave this thread one or two
        # ticks; hosts sleep in coarser steps than 1 ms (about 95 on CI VMs).
        self.assertGreater(ticks, 20)

    def test_wait_async(self) -> None:
        import asyncio

        r = self.cage.spawn(["/bin/sh", "-c", "exit 3"], cwd=self.ws)
        self.assertEqual(asyncio.run(r.wait_async(timeout=30)), 3)

    def test_run_async_runs_concurrently(self) -> None:
        import asyncio

        async def both() -> list[procage.Completed]:
            return await asyncio.gather(
                *(procage.run_async(self.cage, f"sleep 1; echo {i}", shell=True, cwd=self.ws, text=True) for i in range(4))
            )

        start = time.monotonic()
        done = asyncio.run(both())
        self.assertLess(time.monotonic() - start, 3.5)
        self.assertEqual([d.stdout for d in done], [f"{i}\n" for i in range(4)])

    def test_cancelling_during_the_spawn_ends_the_run(self) -> None:
        import asyncio

        async def cancel() -> None:
            task = asyncio.ensure_future(
                procage.run_async(self.cage, "exec sleep 4192", shell=True, cwd=self.ws)
            )
            await asyncio.sleep(0)  # the spawn is under way on a worker thread
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertFalse(sleeping(4192))  # ended before the call returned

        asyncio.run(cancel())

    def test_cancelling_twice_during_the_spawn_ends_the_run(self) -> None:
        import asyncio

        async def cancel() -> None:
            task = asyncio.ensure_future(
                procage.run_async(self.cage, "exec sleep 4193", shell=True, cwd=self.ws)
            )
            await asyncio.sleep(0)
            task.cancel()
            await asyncio.sleep(0)  # it waits for the spawn now
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        asyncio.run(cancel())  # joins the worker thread
        self.assertFalse(sleeping(4193))

    def test_cancelling_run_async_ends_the_run(self) -> None:
        import asyncio

        async def cancel() -> None:
            task = asyncio.ensure_future(
                procage.run_async(self.cage, "exec sleep 4191", shell=True, cwd=self.ws)
            )
            async with asyncio.timeout(5):
                while not sleeping(4191):
                    await asyncio.sleep(0.02)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        asyncio.run(cancel())
        end = time.monotonic() + 5
        while sleeping(4191) and time.monotonic() < end:
            time.sleep(0.02)
        self.assertFalse(sleeping(4191))


class LikeSubprocess(unittest.TestCase):
    """`run` reads like subprocess.run."""

    def setUp(self) -> None:
        self.ws = Path(workspace())
        self.cage = cage(procage.Policy.preset("agent_workspace", workspace=self.ws))

    def test_text_shell_and_paths(self) -> None:
        done = procage.run(self.cage, "echo $((6*7))", shell=True, cwd=self.ws, text=True)
        self.assertEqual(done.stdout, "42\n")
        done = procage.run(self.cage, [Path("/bin/cat")], input="in", cwd=self.ws, text=True)
        self.assertEqual(done.stdout, "in")

    def test_check_raises_called_process_error(self) -> None:
        with self.assertRaises(subprocess.CalledProcessError) as caught:
            procage.run(self.cage, "exit 7", shell=True, cwd=self.ws, check=True)
        self.assertEqual(caught.exception.returncode, 7)

    def test_a_preset_runs_in_its_workspace(self) -> None:
        done = procage.run(self.cage, "pwd", shell=True, text=True)
        self.assertEqual(done.stdout.strip(), str(self.ws))
        self.assertEqual(procage.Policy.preset("minimal").workspace, None)
        p = procage.Policy.preset("agent_workspace", workspace=str(self.ws) + "/")
        self.assertEqual(str(p.workspace), str(self.ws))
        doc = json.loads(procage.Policy.preset("agent_workspace", workspace=self.ws).to_json())
        self.assertEqual(doc["workdir"], str(self.ws))

    def test_the_readonly_preset_runs_without_options(self) -> None:
        # The presets accept the run's own temporary directory by name; on
        # every OS and tier the read-only preset needs no option.
        p = procage.Policy.preset("agent_readonly", workspace=self.ws)
        self.assertEqual(p.accept, ["grant-tmpdir"])
        self.assertEqual(json.loads(p.to_json())["accept"], ["grant-tmpdir"])
        self.assertEqual(procage.Policy.preset("minimal").accept, [])
        done = procage.run(procage.Cage(p), ["ls"], text=True)
        self.assertEqual(done.returncode, 0)

    def test_args_and_shell_must_agree(self) -> None:
        with self.assertRaises(TypeError):
            procage.run(self.cage, "echo hi", cwd=self.ws)
        with self.assertRaises(TypeError):
            procage.run(self.cage, ["echo", "hi"], shell=True, cwd=self.ws)


class Records(unittest.TestCase):
    def test_violations_name_what_was_denied(self) -> None:
        ws, outside = workspace(), workspace()
        Path(outside, "f").write_text("x")
        c = cage(refusing_setsid(procage.Policy.preset("agent_workspace", workspace=ws)), violations=True)
        if MACOS:
            done = sh(c, f"cat '{outside}/f'", cwd=ws)
            targets = [v["target"] for v in done.violations]
            self.assertIn(f"{outside}/f", targets, done.violations)
            kinds = [v["kind"] for v in done.violations if v["target"] == f"{outside}/f"]
            self.assertIn("read", kinds, done.violations)
        else:
            # Linux reports refused system calls.
            done = procage.run(c, ["/usr/bin/python3", "-c", "import os; os.setsid()"], cwd=ws, timeout=60)
            self.assertIn("setsid", [v["operation"] for v in done.violations], done.violations)
        self.assertTrue(all(v["message"] for v in done.violations))
        kinds = {"read", "write", "exec", "connect", "signal", "other"}
        self.assertTrue(all(v["kind"] in kinds for v in done.violations), done.violations)

    def test_the_receipt_parses(self) -> None:
        ws = workspace()
        done = procage.run(cage(procage.Policy.preset("agent_workspace", workspace=ws)), ["/usr/bin/true"], cwd=ws)
        self.assertEqual(done.returncode, 0)
        self.assertIn("backend", done.receipt)

    def test_an_undeclared_grant_is_refused(self) -> None:
        ws = workspace()
        c = cage(procage.Policy.preset("agent_workspace", workspace=ws))
        with self.assertRaises(procage.GrantError) as caught:
            c.spawn(["/usr/bin/true"], grants={"nope": ws})
        self.assertIn("declare the grant", caught.exception.hint)


# ---- Parity with the Rust API (spec 057) ----

PYTHON3 = "/usr/bin/python3"


def tier() -> str:
    """`macos`, or the Linux tier the lane names; a Linux lane that does not
    name one fails rather than guess."""
    if MACOS:
        return "macos"
    expected = os.environ.get("PROCAGE_EXPECT_TIER")
    assert expected in ("T1", "T2"), "set PROCAGE_EXPECT_TIER to T1 or T2 on Linux"
    return expected


def need(tool: str) -> str:
    """A tool the test uses: a missing one fails the test, never skips it."""
    assert os.access(tool, os.X_OK), f"{tool} is missing on this host"
    return tool


def with_rule(policy: procage.Policy, rule: dict) -> procage.Policy:
    doc = json.loads(policy.to_json())
    doc["fs"].append(rule)
    return procage.Policy.from_json(json.dumps(doc))


def with_net(policy: procage.Policy, net: object) -> procage.Policy:
    doc = json.loads(policy.to_json())
    doc["net"] = net
    return procage.Policy.from_json(json.dumps(doc))


def denials(n: int, outside: str, pause: float = 0) -> str:
    """A shell script that is denied `n` distinct operations, `pause`
    seconds apart: reads outside the workspace on macOS, leaving the run's
    session from `n` processes on Linux (refused system calls are what
    Linux reports). Programs by path: a search of the caller's `PATH` would
    be denied too."""
    steps = []
    for i in range(n):
        if MACOS:
            steps.append(f"/bin/cat '{outside}/f{i}' 2>/dev/null")
        else:
            steps.append(f"{PYTHON3} -c 'import os\ntry: os.setsid()\nexcept OSError: pass'")
        if pause and i + 1 < n:
            steps.append(f"/bin/sleep {pause}")
    return "; ".join(steps) + "; true"


class Upstream:
    """An HTTP server on 127.0.0.1 the caged client is allowed to reach."""

    def __init__(self) -> None:
        import http.server

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
                body = b"upstream-ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


FETCH = """
import os, sys, urllib.request
proxy = urllib.request.ProxyHandler({"http": os.environ["HTTP_PROXY"]})
try:
    print(urllib.request.build_opener(proxy).open(sys.argv[1], timeout=10).read().decode())
except Exception as e:
    print("refused", type(e).__name__, e)
    sys.exit(3)
"""

CONNECT = """
import socket, sys
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3)
    print("connected")
except OSError as e:
    print("refused", e)
    sys.exit(3)
"""


class Proxy(unittest.TestCase):
    """An allowlist in the policy; the run's proxy reaches only its hosts."""

    def setUp(self) -> None:
        self.ws = workspace()
        self.upstream = Upstream()
        self.addCleanup(self.upstream.close)
        self.policy = procage.Policy.preset("agent_workspace", workspace=self.ws).with_proxy(["127.0.0.1"])

    def proxied(self, **kw) -> procage.Cage | None:
        """The proxied cage, or `None` on Linux T2 where a seccomp profile
        refuses `pidfd_getfd` and the proxy is a capability gap (asserted).
        `PROCAGE_EXPECT_NET_SUPERVISOR` (`0` or `1`) pins which."""
        if tier() != "T2":
            return cage(self.policy, **kw)
        try:
            c: procage.Cage | None = cage(self.policy, **kw)
        except procage.CapabilityGapError as e:
            gaps = [g for g in e.gaps if g["construct"] == "net-proxy"]
            self.assertTrue(gaps and "pidfd" in (gaps[0]["subject"] or ""), e.gaps)
            c = None
        expected = os.environ.get("PROCAGE_EXPECT_NET_SUPERVISOR")
        if expected is not None:
            self.assertEqual(c is not None, expected == "1", "NET SUPERVISOR MISMATCH")
        return c

    def fetch(self, c: procage.Cage, url: str, **kw) -> procage.Completed:
        return procage.run(c, [need(PYTHON3), "-c", FETCH, url], cwd=self.ws, timeout=60, text=True, **kw)

    def test_only_the_allowlisted_upstream_is_reached(self) -> None:
        c = self.proxied(violations=True)
        if c is None:
            return
        ok = self.fetch(c, f"http://127.0.0.1:{self.upstream.port}/")
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("upstream-ok", ok.stdout)
        refused = self.fetch(c, f"http://127.0.0.2:{self.upstream.port}/")
        self.assertEqual(refused.returncode, 3, refused.stdout)
        connects = [v for v in refused.violations if v["kind"] == "connect" and v["denied_by"] == "allowlist"]
        self.assertTrue(
            any(f"127.0.0.2:{self.upstream.port}" in (v["target"] or "") for v in connects), refused.violations
        )
        direct = procage.run(
            c, [PYTHON3, "-c", CONNECT, str(self.upstream.port)], cwd=self.ws, timeout=60, text=True
        )
        # Tier T1 relays a direct connect to an allowed address to the proxy.
        self.assertEqual(direct.returncode, 0 if tier() == "T1" else 3, direct.stdout)

    def test_the_runs_proxy_wins_over_the_callers_variables(self) -> None:
        c = self.proxied()
        if c is None:
            return
        done = self.fetch(c, f"http://127.0.0.1:{self.upstream.port}/", env={"HTTP_PROXY": "http://127.0.0.1:9"})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_the_receipt_shows_and_digests_the_allowlist(self) -> None:
        other = procage.Policy.preset("agent_workspace", workspace=self.ws).with_proxy(["127.0.0.1", "10.9.9.9"])
        if self.proxied() is None:
            return
        receipts = [
            procage.run(cage(p, policy_in_receipt=True), ["/usr/bin/true"], cwd=self.ws).receipt
            for p in (self.policy, other)
        ]
        self.assertNotEqual(receipts[0]["policy_digest"], receipts[1]["policy_digest"])
        self.assertEqual(receipts[0]["policy"]["net"], {"proxy": ["127.0.0.1/32"]})
        self.assertEqual(receipts[1]["policy"]["net"], {"proxy": ["127.0.0.1/32", "10.9.9.9/32"]})

    def test_with_proxy_refuses_any_other_network(self) -> None:
        base = procage.Policy.preset("agent_workspace", workspace=self.ws)
        for net, name in (({"loopback": "any"}, "loopback"), ("ip", "ip"), ("all", "all")):
            with self.assertRaises(procage.PolicyError) as caught:
                with_net(base, net).with_proxy(["crates.io"])
            self.assertIn(name, str(caught.exception))
        with self.assertRaises(procage.PolicyError) as caught:
            self.policy.with_proxy(["pypi.org"])
        self.assertIn("127.0.0.1", str(caught.exception))
        self.assertEqual(json.loads(base.to_json())["net"], "none")
        for entries, named in ((["*"], "*"), (["*.com"], "*.com")):
            with self.assertRaises(procage.PolicyError) as caught:
                base.with_proxy(entries)
            self.assertIn(named, str(caught.exception))

    def test_a_decider_answers_what_the_list_does_not_allow(self) -> None:
        asked: list[procage.Flow] = []

        def decide(flow: procage.Flow) -> bool:
            asked.append(flow)
            return flow.host == "localhost"

        c = self.proxied(violations=True, decide=decide)
        if c is None:
            return
        url = f"http://localhost:{self.upstream.port}/"
        for _ in range(2):
            ok = self.fetch(c, url)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertIn("upstream-ok", ok.stdout)
            self.assertTrue(ok.receipt["egress_decider"])
        # Once per run: two runs, two decisions.
        self.assertEqual([(f.host, f.port, f.protocol) for f in asked], [("localhost", self.upstream.port, "http")] * 2)
        self.assertNotEqual(asked[0].run, asked[1].run)
        self.assertIn("localhost", repr(asked[0]))
        # An address that is not public is never offered.
        refused = self.fetch(c, f"http://127.0.0.2:{self.upstream.port}/")
        self.assertEqual(refused.returncode, 3, refused.stdout)
        self.assertEqual(len(asked), 2)
        plain = self.proxied()
        if plain is not None:
            self.assertFalse(procage.run(plain, ["/usr/bin/true"], cwd=self.ws).receipt["egress_decider"])

    def test_a_decider_is_offered_local_addresses_only_with_decide_local(self) -> None:
        doc = json.loads(self.policy.to_json())
        doc["net"] = {"proxy": []}
        self.policy = procage.Policy.from_json(json.dumps(doc))
        for local in (False, True):
            asked: list[str] = []
            c = self.proxied(decide=lambda f: asked.append(f.host) is None, decide_local=local)
            if c is None:
                return
            done = self.fetch(c, f"http://127.0.0.1:{self.upstream.port}/")
            self.assertEqual(done.returncode, 0 if local else 3, done.stdout)
            self.assertEqual(asked, ["127.0.0.1"] if local else [])
            self.assertEqual(done.receipt["egress_decider_local"], local)

    def test_a_decider_that_fails_denies(self) -> None:
        def raises(flow: procage.Flow) -> bool:
            raise RuntimeError("permission service down")

        never = threading.Event()
        self.addCleanup(never.set)

        def sleeps(flow: procage.Flow) -> bool:
            never.wait(60)
            return True

        url = f"http://localhost:{self.upstream.port}/"
        for decide, timeout, why in (
            (lambda f: False, 30.0, "denied by the caller's decision"),
            (lambda f: 1, 30.0, "denied by the caller's decision"),
            (lambda f: "yes", 30.0, "denied by the caller's decision"),
            (raises, 30.0, "no decision: the decider raised RuntimeError: permission service down"),
            (sleeps, 0.2, "no decision: the decider did not answer within 0.2 s"),
        ):
            c = self.proxied(violations=True, decide=decide, decide_timeout=timeout)
            if c is None:
                return
            start = time.monotonic()
            done = procage.run(c, [need(PYTHON3), "-c", FETCH, url], cwd=self.ws, timeout=60, text=True)
            self.assertEqual(done.returncode, 3, (why, done.stdout))
            if timeout < 1:
                # The callable blocks for 60 s; the run ends long before.
                self.assertLess(time.monotonic() - start, 20, "denied at the timeout, not after the callable")
            targets = [v["target"] or "" for v in done.violations]
            self.assertTrue(any(why in t for t in targets), (why, targets))

    def test_a_cage_has_at_most_64_decisions_outstanding(self) -> None:
        # 40 hosts in each of two concurrent runs: the cage's callable is
        # entered at most 64 times; the rest are denied at once.
        burst = (
            "import os, socket, sys, threading\n"
            "h, p = os.environ['HTTP_PROXY'].rsplit('/', 1)[-1].rsplit(':', 1)\n"
            "def one(i):\n"
            "    s = socket.create_connection((h, int(p)), 10)\n"
            "    s.sendall(f'CONNECT {sys.argv[1]}{i}.test:443 HTTP/1.1\\r\\n\\r\\n'.encode())\n"
            "    s.recv(64)\n"
            "ts = [threading.Thread(target=one, args=(i,)) for i in range(40)]\n"
            "[t.start() for t in ts]\n"
            "[t.join() for t in ts]\n"
        )
        entered: list[str] = []
        release = threading.Event()

        def decide(flow: procage.Flow) -> bool:
            entered.append(flow.host)
            release.wait(10)
            return False

        c = self.proxied(violations=True, decide=decide, decide_timeout=2.0)
        if c is None:
            return
        try:
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                runs = list(
                    pool.map(
                        lambda prefix: procage.run(c, [need(PYTHON3), "-c", burst, prefix], cwd=self.ws, timeout=60),
                        ["a", "b"],
                    )
                )
        finally:
            release.set()
        self.assertLessEqual(len(entered), 64)
        targets = [v["target"] or "" for r in runs for v in r.violations]
        self.assertTrue(any("too many pending decisions" in t for t in targets), targets)

    def test_decide_is_checked_and_given_to_a_policy_only(self) -> None:
        with self.assertRaises(TypeError):
            procage.Cage(self.policy, decide=42)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            procage.Cage(self.policy, decide=lambda f: True, decide_timeout=0)
        c = self.proxied()
        if c is None:
            return
        with self.assertRaises(TypeError):
            procage.run(c, ["/usr/bin/true"], decide=lambda f: True)
        if MACOS:  # run() makes the cage itself: no Linux options to pass
            done = procage.run(
                self.policy,
                [need(PYTHON3), "-c", FETCH, f"http://localhost:{self.upstream.port}/"],
                cwd=self.ws,
                timeout=60,
                text=True,
                decide=lambda f: True,
            )
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_the_cage_takes_no_proxy_option(self) -> None:
        base = procage.Policy.preset("agent_workspace", workspace=self.ws)
        with self.assertRaises(TypeError):
            procage.Cage(base, proxy=["127.0.0.1"])  # type: ignore[call-arg]


class Streams(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = workspace()
        self.outside = workspace()
        for i in range(4):
            Path(self.outside, f"f{i}").write_text("x")
        self.cage = cage(refusing_setsid(procage.Policy.preset("agent_workspace", workspace=self.ws)), violations=True)

    def test_output_arrives_as_it_is_written(self) -> None:
        start = time.monotonic()
        with self.cage.spawn(["/bin/sh", "-c", "echo one; sleep 2; echo two"], cwd=self.ws) as r:
            self.assertEqual(r.stdout.readline(), b"one\n")
            self.assertLess(time.monotonic() - start, 1.5)
            self.assertIsNone(r.poll())
            self.assertEqual(r.stdout.read(), b"two\n")
            self.assertEqual(r.wait(), 0)

    def test_stdin_is_a_pipe(self) -> None:
        with self.cage.spawn(["/bin/cat"], cwd=self.ws, stdin="pipe") as r:
            r.stdin.write(b"hello\n")
            r.stdin.close()
            self.assertEqual(r.stdout.read(), b"hello\n")

    def test_an_unread_flood_blocks_the_child_not_the_host(self) -> None:
        import resource

        scale = 1 if MACOS else 1024  # ru_maxrss: bytes on macOS, KiB on Linux
        before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale
        r = self.cage.spawn(["/bin/dd", "if=/dev/zero", "bs=1048576", "count=1024"], cwd=self.ws, stderr="null")
        out = r.stdout
        time.sleep(5)
        grown = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale - before
        self.assertIsNone(r.poll(), "the child is blocked on the pipe")
        self.assertLess(grown, 64 << 20)
        r.kill()
        self.assertNotEqual(r.wait(timeout=10), 0)
        while out.read(1 << 20):
            pass
        r.close()

    def test_collecting_a_stream_already_read_raises(self) -> None:
        with self.cage.spawn(["/bin/sh", "-c", "echo one; echo two"], cwd=self.ws) as r:
            r.stdout.readline()
            with self.assertRaises(procage.Error) as caught:
                r.communicate()
            self.assertIn("stdout", str(caught.exception))

    def test_streams_for_asyncio(self) -> None:
        import asyncio

        async def read() -> bytes:
            r = self.cage.spawn(["/bin/sh", "-c", "echo one; sleep 0.2; echo two"], cwd=self.ws)
            with r:
                chunks = [c async for c in r.stdout_async()]
                with self.assertRaises(procage.Error):
                    r.stdout
                return b"".join(chunks)

        self.assertEqual(asyncio.run(read()), b"one\ntwo\n")

    def test_the_violation_stream_yields_each_violation_once(self) -> None:
        with self.cage.spawn(["/bin/sh", "-c", denials(3, self.outside)], cwd=self.ws) as r:
            streamed = list(r.violation_stream())
            self.assertEqual(r.wait(), 0)
            recorded = r.violations()
        self.assertEqual(len(streamed), 3, streamed)
        self.assertEqual(streamed, recorded)
        with self.cage.spawn(["/usr/bin/true"], cwd=self.ws) as r:
            r.violation_stream()
            with self.assertRaises(procage.Error):
                r.violation_stream()

    def test_a_denial_arrives_while_the_run_goes_on(self) -> None:
        with self.cage.spawn(["/bin/sh", "-c", denials(2, self.outside, pause=3)], cwd=self.ws) as r:
            stream = r.violation_stream()
            first = next(stream)
            self.assertIsNone(r.poll(), "the second denial has not happened yet")
            self.assertIn(first["kind"], ("read", "other"))
            self.assertEqual(len(list(stream)), 1)

    def test_the_violation_stream_for_asyncio(self) -> None:
        import asyncio

        async def stream() -> list:
            with self.cage.spawn(["/bin/sh", "-c", denials(2, self.outside)], cwd=self.ws) as r:
                return [v async for v in r.violation_stream()]

        self.assertEqual(len(asyncio.run(stream())), 2)

    def test_cancelling_the_iteration_leaves_the_run(self) -> None:
        import asyncio

        r = self.cage.spawn(["/bin/sleep", "3"], cwd=self.ws)

        async def cancel() -> None:
            task = asyncio.ensure_future(r.violation_stream().__anext__())
            await asyncio.sleep(0.3)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        with r:
            asyncio.run(cancel())
            self.assertIsNone(r.poll())

    def test_no_stream_without_recording(self) -> None:
        plain = cage(procage.Policy.preset("agent_workspace", workspace=self.ws))
        with plain.spawn(["/usr/bin/true"], cwd=self.ws) as r:
            with self.assertRaises(procage.UnsupportedError):
                r.violation_stream()


class Suggest(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = workspace()
        self.outside = workspace()
        self.policy = procage.Policy.preset("agent_workspace", workspace=self.ws)

    def test_a_denied_write_suggests_that_path_and_the_retry_succeeds(self) -> None:
        # An existing file: Landlock grants only paths that exist at spawn.
        target = f"{self.outside}/kept"
        Path(target).write_text("old\n")
        c = cage(self.policy, violations=True)
        with c.spawn(["/bin/sh", "-c", f"read go; echo x > '{target}' && echo written || echo denied"], cwd=self.ws, stdin="pipe") as running:
            done = sh(c, f"echo x > '{target}'", cwd=self.ws)
            self.assertNotEqual(done.returncode, 0)
            if MACOS:
                writes = [v for v in done.violations if v["kind"] == "write" and v["target"] == target]
                self.assertTrue(writes, done.violations)
            else:
                # Linux records refused system calls, not file denials: the
                # caller states the denial the kernel just made.
                writes = [{"kind": "write", "target": target, "denied_by": "not-granted"}]
            s = procage.suggest(self.policy, writes[0])
            self.assertIsNotNone(s)
            self.assertFalse(s.weakens)
            self.assertIn(target, str(s))
            self.assertIn("writing", str(s))
            wider = s.apply(self.policy)
            # The running child is not widened.
            running.stdin.write(b"go\n")
            running.stdin.close()
            self.assertEqual(running.stdout.read(), b"denied\n")
        self.assertEqual(Path(target).read_text(), "old\n")
        try:
            retry = cage(wider)
        except procage.CapabilityGapError as gap:
            # Where the target only approximates the literal grant, the gap
            # names the option that accepts it.
            self.assertTrue(any('allow=["fs-literal"]' in g["accept"] for g in gap.gaps), gap.gaps)
            retry = cage(wider, allow=["fs-literal"])
        again = sh(retry, f"echo x > '{target}'", cwd=self.ws)
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(Path(target).read_text(), "x\n")
        self.assertEqual(json.loads(self.policy.to_json()), json.loads(procage.Policy.preset("agent_workspace", workspace=self.ws).to_json()))

    def test_a_protect_rule_suggestion_weakens(self) -> None:
        locked = f"{self.ws}/locked"
        p = with_rule(self.policy, {"access": "protect", "target": {"subpath": locked}})
        s = procage.suggest(p, {"kind": "write", "target": f"{locked}/f", "denied_by": "protect"})
        self.assertIsNotNone(s)
        self.assertTrue(s.weakens)
        self.assertIn(locked, str(s))

    def test_the_secrets_class_has_no_suggestion(self) -> None:
        v = {"kind": "read", "target": f"{Path.home()}/.ssh/id_ed25519", "denied_by": "hard-deny:secrets"}
        self.assertIsNone(procage.suggest(self.policy, v))
        with self.assertRaises(ValueError):
            procage.suggest(self.policy, {"kind": "read"})


class Explain(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = workspace()
        Path(self.ws, "locked").mkdir()
        Path(self.ws, "locked", "f").write_text("x")
        self.locked = f"{self.ws}/locked"

    def test_a_protected_path_is_explained_denied_and_the_kernel_agrees(self) -> None:
        p = with_rule(
            procage.Policy.preset("agent_workspace", workspace=self.ws),
            {"access": "protect", "target": {"subpath": self.locked}},
        )
        if tier() == "T2":
            # Protect inside a writable tree is a gap on T2.
            with self.assertRaises(procage.CapabilityGapError):
                cage(p)
            return
        c = cage(p)
        answer = c.explain("write", f"{self.locked}/f")
        self.assertEqual(answer["decision"], "denied", answer)
        self.assertEqual(answer["by"]["kind"], "rule", answer)
        self.assertEqual(answer["by"]["rule"]["access"], "protect", answer)
        done = sh(c, f"echo y >> '{self.locked}/f'", cwd=self.ws)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(Path(self.locked, "f").read_text(), "x")
        self.assertEqual(c.explain("write", f"{self.ws}/free")["decision"], "allowed")
        with self.assertRaises(ValueError):
            c.explain("delete", self.ws)

    def test_a_diff_lists_the_added_grant_per_target(self) -> None:
        # Linux keeps the trust-handoff class beside a write grant only as
        # approximated (T1) or waived (T2), as a Linux cage would need.
        doc = json.loads(procage.Policy.preset("agent_readonly", workspace=self.ws).to_json())
        doc["waive"] = ["trust-handoff"]
        a = procage.Policy.from_json(json.dumps(doc))
        b = with_rule(a, {"access": "write", "target": {"subpath": f"{self.ws}/out"}})
        targets = ["macos", "linux-t1", "linux-t2"]
        d = a.diff(b, targets, accept_spawn_snapshot=True)
        for t in targets:
            self.assertTrue(
                any(
                    e["target"] == t
                    and e["direction"] == "loosens"
                    and e["by"]["kind"] == "rule"
                    and e["by"]["rule"]["target"] == {"subpath": f"{self.ws}/out"}
                    for e in d["entries"]
                ),
                (t, d),
            )
        self.assertEqual(a.diff(a, ["macos"])["entries"], [])
        with self.assertRaises(ValueError):
            a.diff(b, ["windows"])


class Terminal(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = workspace()
        self.cage = cage(procage.Policy.preset("agent_workspace", workspace=self.ws).with_new_pty())

    def test_the_run_has_a_terminal_of_its_own(self) -> None:
        script = "tty; read a; stty size; read b; stty size; echo got:$b"
        r = self.cage.spawn(["/bin/sh", "-c", script], cwd=self.ws)
        pty = r.pty
        self.assertIsNotNone(pty)
        seen = bytearray()
        ended = threading.Event()

        def reader() -> None:
            while chunk := pty.read(4096):
                seen.extend(chunk)
            ended.set()

        threading.Thread(target=reader, daemon=True).start()

        def until(text: bytes) -> None:
            deadline = time.monotonic() + 20
            while text not in seen:
                self.assertLess(time.monotonic(), deadline, (text, bytes(seen)))
                time.sleep(0.02)

        until(pty.device.encode())
        pty.write(b"a\n")
        until(b"24 80")
        pty.resize(30, 100)
        pty.write(b"b\n")
        until(b"30 100")
        until(b"got:b")
        self.assertEqual(r.wait(timeout=20), 0)
        r.close()
        self.assertTrue(ended.wait(10), "reading ends with the run")
        pty.close()

    def test_one_shot_runs_and_pipes_are_refused(self) -> None:
        with self.assertRaises(procage.UnsupportedError):
            procage.run(self.cage, ["/usr/bin/true"])
        with self.assertRaises(ValueError):
            self.cage.spawn(["/usr/bin/true"], stdout="pipe")
        with self.assertRaises(procage.PolicyError):
            procage.Policy.preset("minimal").with_new_pty().with_new_pty()


class FreeThreading(unittest.TestCase):
    def test_a_run_outlives_the_thread_that_started_it(self) -> None:
        # Linux sends a child the parent-death signal when the thread that
        # spawned it exits; the binding spawns on a thread that never does.
        ws = workspace()
        c = cage(procage.Policy.preset("agent_workspace", workspace=ws))
        started: list[procage.Run] = []
        t = threading.Thread(target=lambda: started.append(c.spawn(["/bin/sh", "-c", "sleep 1; echo alive"])))
        t.start()
        t.join()
        with started[0] as r:
            out, _ = r.communicate(timeout=30)
            self.assertEqual((r.returncode, out), (0, b"alive\n"))

    def test_sixteen_threads_share_a_cage(self) -> None:
        ws = workspace()
        c = cage(refusing_setsid(procage.Policy.preset("agent_workspace", workspace=ws)), violations=True)
        pids: list[int] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def work() -> None:
            try:
                for _ in range(5):
                    with c.spawn(["/bin/sh", "-c", "echo started; sleep 0.05"], cwd=ws) as r:
                        pid = r.pid
                        assert r.stdout.readline().strip() in (b"started", "started")
                        assert r.wait(timeout=30) == 0
                        stream = r.violation_stream()
                        list(stream)
                    with lock:
                        pids.append(pid)
            except BaseException as e:  # noqa: BLE001 - reported below
                errors.append(e)

        threads = [threading.Thread(target=work) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(pids), 80)
        self.assertTrue(all(gone(p) for p in pids))
        import sysconfig

        if sysconfig.get_config_var("Py_GIL_DISABLED"):
            self.assertFalse(sys._is_gil_enabled(), "the module re-enabled the interpreter lock")


class Example(unittest.TestCase):
    def test_the_shell_tool_runs_a_command(self) -> None:
        example = Path(__file__).resolve().parent.parent / "examples" / "shell_tool.py"
        ws = workspace()
        out = subprocess.run(
            [sys.executable, str(example), ws, "echo caged > note && cat note"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("caged", out.stdout)

    def test_the_shell_tool_keeps_suggestions_for_the_user(self) -> None:
        import importlib.util

        path = Path(__file__).resolve().parent.parent / "examples" / "shell_tool.py"
        spec = importlib.util.spec_from_file_location("shell_tool", path)
        assert spec and spec.loader
        example = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(example)
        ws = workspace()
        target = os.path.join(workspace(), "out")
        denied = {"kind": "write", "target": target, "denied_by": "not-granted"}
        said = example.for_the_user(ws, [denied])
        self.assertEqual(len(said), 1)
        self.assertIn(target, said[0])


if __name__ == "__main__":
    unittest.main()
