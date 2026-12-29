"""bin/agent-gate holds every agent's heavy command: it must hold the heavy ones, pass the rest, and never wedge."""

from __future__ import annotations

import contextlib
import importlib.machinery
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "bin" / "agent-gate"
loader = importlib.machinery.SourceFileLoader("agent_gate", str(SCRIPT))
spec = importlib.util.spec_from_loader("agent_gate", loader)
gate = importlib.util.module_from_spec(spec)
loader.exec_module(gate)

# Commands agents ran in the hour before the 2026-12-09 reboot, and everyday light ones.
HEAVY = [
    "cd /w/client && pnpm exec vitest run src/a.test.tsx",
    "WT=/w; cd $WT/client; pnpm exec tsc --noEmit -p . > /tmp/x.log",
    "pnpm --dir /w/client install --frozen-lockfile --prefer-offline",
    "make -C /w test TESTS=tests/a/test_b.py ARGS=\"-k name\"",
    "make test-requires-db TESTS=tests/x.py",
    "make dev-hmr-bg",
    "cd /w && /w/.venv/bin/python -m pytest -q -p no:cacheprovider tests",
    "export UV_PYTHON=3.13 && uv run pytest tests/unit",
    "time uv run pytest tests/unit/services/test_x.py",
    "(npm run lint && npm run type-check && npx jest 2>&1 | tail -6)",
    "./scripts/poetry.sh install",
    "node --test test/layout.test.js",
    "SCREENS=1 npm test",
    "docker compose -f deploy/dev.yml up -d --build",
    "xcrun simctl boot 'GoSquash iPhone'",
    "scripts/e2e.sh --command pytest",
    "sh scripts/check-native.sh --quick",
    "sh scripts/simulator.sh xcodebuild test -project A.xcodeproj -scheme B",
    "bash -lc 'cd /w && pnpm test'",
    "for t in tests/a.py tests/b.py; do make test TESTS=$t 2>&1 | tail -3; done",
]
LIGHT = [
    "git status --short",
    "grep -rn pytest tests | head",
    "git commit -m 'Run vitest in CI only'",
    "make pr-push",
    "make dev-hmr-stop",
    "docker ps --format '{{.Names}}'",
    "cat <<'EOF' > notes.md\npnpm install\nEOF",
    "pnpm --dir client exec prettier --write src/a.ts",
    "ls node_modules/.bin/vitest",
    "bash -c 'git status'",
    "sh -n scripts/check-native.sh 2>&1 | head",
    "scripts/error-loop-precheck --state /tmp/state.json --ack",
    "scripts/testing/playwright-cli.sh --help",
    "playwright-cli -s=ru click \"getByRole('button')\"",
    "docker buildx ls 2>/dev/null",
    "docker " + "--opt " * 40 + "ps",  # hangs when an option can be read in more than one way
    "C=node_modules/.pnpm/playwright-core@1.65.1/node_modules/playwright; ls $C",
]


class Classifier(unittest.TestCase):
    def test_heavy_commands_wait_for_room(self):
        for command in HEAVY:
            with self.subTest(command=command):
                self.assertTrue(gate.is_heavy_command(command))

    def test_everything_else_passes(self):
        for command in LIGHT:
            with self.subTest(command=command):
                self.assertFalse(gate.is_heavy_command(command))


PS = """\
  100     1 02-01:00:00 /Applications/Docker.app/Contents/MacOS/com.docker.backend
  200   150       00:42 /bin/zsh -c cd /w && /w/.venv/bin/python -m pytest -n 4 tests
  201   200       00:42 /w/.venv/bin/python -m pytest -n 4 tests
  202   201       00:42 /w/.venv/bin/python -c from xdist.remote import main
  203   201       00:42 /w/.venv/bin/python -m pytest worker
  300   150       00:42 node /w/client/node_modules/.bin/../vitest/vitest.mjs run src
  301   300       00:42 node /w/client/node_modules/vitest/dist/workers/forks.js
  400   150       00:42 node /w/node_modules/.bin/../typescript/bin/tsc --noEmit -p .
  500   150       00:42 node /w/node_modules/vite/bin/vite.js --port 31043
  600   150       00:42 grep -rn pytest tests
  650     1       09:00 node /opt/homebrew/lib/node_modules/@playwright/cli/node_modules/playwright-core/lib/entry/cliDaemon.js audit
  700     1     1:02:03 /Library/Developer/PrivateFrameworks/CoreSimulator.framework/Resources/bin/launchd_sim /Users/u/Library/Developer/CoreSimulator/Devices/0A1B/data/var/run/launchd_bootstrap.plist
"""

VM_STAT = """\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                    10877.
Swapins:                                      611373.
Swapouts:                                     975033.
"""


class Machine(unittest.TestCase):
    def test_a_job_counts_once_whatever_its_workers_and_a_booted_simulator_is_a_job(self):
        jobs = gate.heavy_jobs(PS.splitlines())
        self.assertEqual([(pid, age) for pid, age, _ in jobs], [(201, 42), (300, 42), (400, 42), (700, 3723)])

    def test_the_program_a_process_runs_makes_it_a_job_not_what_its_arguments_name(self):
        playwright = "/opt/homebrew/lib/node_modules/@playwright/cli/node_modules/playwright/cli.js"
        agent = f'claude -p Run python -m pytest --mcp-config {{"command": "node", "args": ["{playwright}", "mcp"]}}'
        for command in (
            agent,
            f"/Applications/Claude.app/Contents/Helpers/disclaimer -- {agent}",
            f"node {playwright} mcp --headless",
            "node /w/server.js --config /w/jest/config.json",
            "git add tests/jest/setup.js",
        ):
            with self.subTest(command=command):
                self.assertEqual(gate.heavy_jobs([f"100 1 00:42 {command}"]), [])
        for command in (
            "node --max-old-space-size=4096 /w/node_modules/.bin/../@playwright/test/cli.js test",
            "node /w/node_modules/.bin/jest --runInBand",
            "node /w/node_modules/typescript/lib/tsc.js --noEmit",
            "node /Users/u/Library/Application Support/app/node_modules/vitest/vitest.mjs run",
            "/opt/python/Python.app/Contents/MacOS/Python /w/.venv/bin/pytest -m db",
            "/w/.venv/bin/python -X dev -m pytest",
            "node /opt/homebrew/bin/pnpm --dir /w/client install",
            "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild test",
        ):
            with self.subTest(command=command):
                self.assertEqual(len(gate.heavy_jobs([f"100 1 00:42 {command}"])), 1)

    def test_swap_is_read_in_bytes(self):
        self.assertEqual(gate.swapped_out_bytes(VM_STAT), 975033 * 16384)

    def test_slots_shrink_as_the_disk_fills_because_swap_lives_there(self):
        self.assertEqual([gate.slots(16, disk) for disk in (120, 20, 15, 12, 3)], [3, 3, 2, 1, 1])


def machine(jobs: int, swapped_out: int = 0, just_started: int = 0) -> dict:
    return {
        "jobs": [(1000 + i, 1 if i < just_started else 600, "node vitest") for i in range(jobs)],
        "ram_gib": 16,
        "pressure": 1,
        "swapped_out": swapped_out,
        "free_disk_gib": 100,
    }


class Hold(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name, value in {"STATE": Path(tmp.name) / "state", "LOG": Path(tmp.name) / "log", "POLL_S": 0.01}.items():
            patcher = mock.patch.object(gate, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_hook(self, *argv: str, tool_use_id: str = "x", background: bool = False) -> str:
        tool_input = {"command": "pnpm test", "run_in_background": background}
        payload = {"tool_name": "Bash", "tool_use_id": tool_use_id, "tool_input": tool_input}
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(payload))), contextlib.redirect_stdout(out):
            gate.main(list(argv))
        return out.getvalue()

    def test_a_command_runs_alone_at_once(self):
        with mock.patch.object(gate, "read_machine", lambda: machine(0)), mock.patch.object(gate, "WAIT_S", 0):
            self.assertIsNone(gate.hold({"tool_use_id": "t0"}))

    def test_a_second_job_starts_at_once_on_a_calm_machine_another_waiter_just_read(self):
        with mock.patch.object(gate, "read_machine", lambda: machine(0)):
            self.assertIsNone(gate.hold({"tool_use_id": "first"}))
        time.sleep(gate.POLL_S)
        with mock.patch.object(gate, "read_machine", lambda: machine(1)), mock.patch.object(gate, "WAIT_S", 0):
            self.assertIsNone(gate.hold({"tool_use_id": "second"}))

    def test_an_admitted_command_counts_once_its_process_shows(self):
        with mock.patch.object(gate, "read_machine", lambda: machine(1)):
            self.assertIsNone(gate.hold({"tool_use_id": "a"}))
        time.sleep(gate.POLL_S)
        with mock.patch.object(gate, "read_machine", lambda: machine(2, just_started=1)), \
                mock.patch.object(gate, "WAIT_S", 0):
            self.assertIsNone(gate.hold({"tool_use_id": "b"}))

    def test_a_command_runs_once_a_slot_frees(self):
        readings = iter([machine(3), machine(3), machine(2)])
        with mock.patch.object(gate, "read_machine", lambda: next(readings)):
            self.assertIsNone(gate.hold({"tool_use_id": "t1", "cwd": "/w"}))

    def test_a_freed_slot_goes_to_the_command_that_came_first(self):
        readings, late = [machine(3)], []

        def arrive_as_a_slot_frees(_):
            readings[0] = machine(0)
            with mock.patch.object(gate, "WAIT_S", 0):
                late.append(gate.hold({"tool_use_id": "late"}))

        with mock.patch.object(gate, "read_machine", lambda: readings[0]), mock.patch.object(gate, "POLL_S", 0), \
                mock.patch.object(gate.time, "sleep", arrive_as_a_slot_frees):
            self.assertIsNone(gate.hold({"tool_use_id": "first"}))
        self.assertIn("Not run", late[0] or "admitted")

    def test_a_command_killed_while_it_waited_holds_nobody_back(self):
        child = os.fork()
        if child == 0:
            with mock.patch.object(gate, "read_machine", lambda: machine(3)), \
                    mock.patch.object(gate.time, "sleep", lambda _: os._exit(0)):
                gate.hold({"tool_use_id": "killed"})
            os._exit(1)
        self.assertEqual(os.waitpid(child, 0)[1], 0)
        time.sleep(gate.POLL_S)
        with mock.patch.object(gate, "read_machine", lambda: machine(0)), mock.patch.object(gate, "WAIT_S", 0):
            self.assertIsNone(gate.hold({"tool_use_id": "next"}))

    def test_just_admitted_commands_hold_their_slot_before_their_processes_show(self):
        with mock.patch.object(gate, "read_machine", lambda: machine(1)):
            self.assertIsNone(gate.hold({"tool_use_id": "a"}))
            self.assertIsNone(gate.hold({"tool_use_id": "b"}))
            with mock.patch.object(gate, "WAIT_S", 0):
                self.assertIn("no room", gate.hold({"tool_use_id": "c"}))

    def test_a_command_that_ended_frees_its_slot_and_one_sent_to_the_background_keeps_it(self):
        with mock.patch.object(gate, "read_machine", lambda: machine(1)):
            self.assertEqual(self.run_hook("pre", tool_use_id="a"), "")
            self.assertEqual(self.run_hook("pre", tool_use_id="b", background=True), "")
            self.run_hook("post", tool_use_id="b", background=True)
            with mock.patch.object(gate, "WAIT_S", 0):
                self.assertIn('"deny"', self.run_hook("pre", tool_use_id="c"))
                self.run_hook("post", tool_use_id="a")
                self.assertEqual(self.run_hook("pre", tool_use_id="c"), "")

    def test_while_the_host_swaps_no_second_job_starts(self):
        swapping = (machine(1, swapped_out=n * 2**30) for n in itertools.count())
        with mock.patch.object(gate, "read_machine", lambda: next(swapping)), mock.patch.object(gate, "WAIT_S", 0.1):
            self.assertIn("swapping out", gate.hold({"tool_use_id": "s"}))

    def test_a_full_machine_refuses_after_the_wait_and_says_why(self):
        with mock.patch.object(gate, "read_machine", lambda: machine(3)), mock.patch.object(gate, "WAIT_S", 0):
            reason = gate.hold({"tool_use_id": "t2", "cwd": "/w"})
        self.assertIn("3 heavy jobs running", reason)
        self.assertIn("refused", gate.LOG.read_text())

    def test_switched_off_every_command_runs_at_once(self):
        with mock.patch.object(gate, "read_machine", lambda: machine(3)), mock.patch.object(gate, "WAIT_S", 0):
            self.run_hook("off")
            self.assertEqual(self.run_hook("pre"), "")
            self.run_hook("on")
            self.assertIn('"deny"', self.run_hook("pre"))


class Hook(unittest.TestCase):
    def run_script(self, stdin: str) -> subprocess.CompletedProcess:
        # A HOME of its own keeps the run out of the live state and log.
        with tempfile.TemporaryDirectory() as home:
            env = {**os.environ, "HOME": home}
            return subprocess.run(
                [sys.executable, str(SCRIPT), "pre"], input=stdin, capture_output=True, text=True, timeout=60, env=env
            )

    def test_a_light_command_passes_silently(self):
        payload = {"tool_name": "Bash", "tool_use_id": "x", "tool_input": {"command": "git status"}}
        result = self.run_script(json.dumps(payload))
        self.assertEqual((result.returncode, result.stdout), (0, ""))

    def test_a_broken_payload_never_blocks_the_agent(self):
        result = self.run_script("not json")
        self.assertEqual((result.returncode, result.stdout), (0, ""))


if __name__ == "__main__":
    unittest.main()
