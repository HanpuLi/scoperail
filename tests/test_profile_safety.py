"""The managed browser's own profile is never deleted or opened by the wrong engine.

Runs in subprocesses with a temporary CLB_STATE_DIR: bridge.config resolves its paths at import time, and nothing here may
touch the real profile or restart the real service (cmd_browser's kickstart is deliberately not exercised)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_CLI = r"""
import json, os, sys, importlib.machinery, importlib.util
from pathlib import Path
# scoperailctl re-execs itself into <repo>/.venv when that exists and is not the running interpreter; stay in this process.
sys.prefix = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(sys.argv[1]))), ".venv")
loader = importlib.machinery.SourceFileLoader("scoperailctl", sys.argv[1])
spec = importlib.util.spec_from_loader("scoperailctl", loader)
ctl = importlib.util.module_from_spec(spec); loader.exec_module(ctl)
from bridge.config import BROWSER_PROFILE_DIR, BACKUP_DIR
exe, src = Path(sys.argv[2]), Path(sys.argv[3])
own = BROWSER_PROFILE_DIR / "Default"
own.mkdir(parents=True, exist_ok=True); (own / "Cookies").write_text("signed-in-directly")
(BROWSER_PROFILE_DIR / "Local State").write_text("own-local-state")
out = {}
try:
    ctl._clone_browser_profile(exe, src)
    out["refused"] = False
except SystemExit as e:
    out["refused"] = True; out["refusal"] = str(e)
out["kept_after_refusal"] = (own / "Cookies").read_text()
ctl._clone_browser_profile(exe, src, overwrite=True)
out["now"] = (own / "Cookies").read_text()
backups = sorted(p.name for p in BACKUP_DIR.iterdir())
out["backups"] = backups
b = BACKUP_DIR / backups[0]
out["backup_cookies"] = (b / "Cookies").read_text()
out["backup_local_state"] = (b / "Local State").read_text()
import subprocess as sp, time as t
holder = sp.Popen(["/bin/sh", "-c", "sleep 30; :", "holder", str(BROWSER_PROFILE_DIR)], stdout=sp.DEVNULL, stderr=sp.DEVNULL, start_new_session=True)  # "; :" stops sh exec-ing sleep (argv must keep the path)
(BROWSER_PROFILE_DIR / "SingletonLock").symlink_to(f"testhost-{holder.pid}")
t.sleep(0.2)
try:
    ctl._set_aside_profile("all"); out["refused_in_use"] = False
except SystemExit as e:
    out["refused_in_use"] = True; out["in_use_msg"] = str(e)
finally:
    os.killpg(holder.pid, 9); holder.wait()
out["still_there_while_in_use"] = (own / "Cookies").exists()
moved = ctl._set_aside_profile("all")
out["reset_moved_has_default"] = (moved / "Default" / "Cookies").exists()
out["profile_gone_after_reset"] = not BROWSER_PROFILE_DIR.exists()
print(json.dumps(out))
"""

_LAUNCH = r"""
import asyncio, json, sys
from bridge import browser
from bridge.policy import BridgeError
calls = []
class Chromium:
    async def launch_persistent_context(self, profile, **kw):
        calls.append({"channel": kw.get("channel"), "executable_path": kw.get("executable_path"),
                      "mock_keychain_removed": "--use-mock-keychain" in kw.get("ignore_default_args", [])})
        raise RuntimeError("engine failed to start")
class PW:
    chromium = Chromium()
browser._pw = PW()
try:
    asyncio.run(browser._ensure()); err = None
except BridgeError as e:
    err = {"code": e.code, "message": str(e)}
print(json.dumps({"calls": calls, "error": err}))
"""


_CLIENT = r"""
import asyncio, json, os, tempfile
from bridge import browser, browser_broker, policy
from bridge.policy import BridgeError
async def unavailable(fn, args, kwargs):
    raise browser_broker.BrokerUnavailable("no socket")
browser_broker.call = unavailable
browser.CLIENT_MODE = True
calls = []
class Chromium:
    async def launch_persistent_context(self, profile, **kw):
        calls.append(kw.get("executable_path") or kw.get("channel"))
        raise RuntimeError("engine failed to start")
class PW:
    chromium = Chromium()
browser._pw = PW()
ws = policy.workspace_add(tempfile.mkdtemp(), "t", ["sandboxed"], network="public", days=1)
try:
    asyncio.run(browser.open_page(ws["id"], "https://example.com/")); err = None
except BridgeError as e:
    err = {"code": e.code, "message": str(e)}
print(json.dumps({"calls": calls, "error": err}))
"""


def _state(cfg: dict) -> dict:
    state = Path(tempfile.mkdtemp(prefix="clb-profile-"))
    (state / "config.json").write_text(json.dumps(cfg))
    env = os.environ.copy()
    env["CLB_STATE_DIR"] = env["SCOPERAIL_STATE_DIR"] = str(state)   # SCOPERAIL_ wins if another test set it
    env.pop("SSH_CONNECTION", None)                                    # the suite itself may run over ssh
    return env


def _run(code: str, env: dict, *args) -> dict:
    cp = subprocess.run([sys.executable, "-c", code, *args], cwd=ROOT, env=env, text=True, capture_output=True, timeout=120)
    if cp.returncode != 0:
        raise AssertionError(cp.stderr[-3000:])
    return json.loads(cp.stdout.strip().splitlines()[-1])


class CloneProfileTest(unittest.TestCase):
    def test_clone_refuses_then_sets_aside_instead_of_deleting(self):
        work = Path(tempfile.mkdtemp(prefix="clb-src-"))
        exe = work / "Browser"; exe.write_text("#!/bin/sh\n")
        src = work / "Profile" / "Default"; src.mkdir(parents=True)
        (src / "Cookies").write_text("from-source-browser")
        (src.parent / "Local State").write_text("source-local-state")
        r = _run(_CLI, _state({}), str(ROOT / "bin" / "scoperailctl"), str(exe), str(src))
        self.assertTrue(r["refused"])
        self.assertIn("--overwrite", r["refusal"])
        self.assertIn("browser_takeover", r["refusal"])
        self.assertEqual(r["kept_after_refusal"], "signed-in-directly")
        self.assertEqual(r["now"], "from-source-browser")
        self.assertEqual(len(r["backups"]), 1)
        self.assertEqual(r["backup_cookies"], "signed-in-directly")
        self.assertEqual(r["backup_local_state"], "own-local-state")
        self.assertTrue(r["refused_in_use"])
        # Which advice depends on whether a ScopeRail service runs on this machine (none does on a CI runner).
        self.assertRegex(r["in_use_msg"], r"scoperailctl stop|Quit that browser")
        self.assertTrue(r["still_there_while_in_use"])
        self.assertTrue(r["reset_moved_has_default"])
        self.assertTrue(r["profile_gone_after_reset"])


class EngineFallbackTest(unittest.TestCase):
    def test_configured_browser_failure_does_not_fall_back(self):
        r = _run(_LAUNCH, _state({"browser_executable": "/Applications/Comet.app/Contents/MacOS/Comet", "browser_headless": True}))
        self.assertEqual(len(r["calls"]), 1)
        self.assertEqual(r["calls"][0]["executable_path"], "/Applications/Comet.app/Contents/MacOS/Comet")
        self.assertTrue(r["calls"][0]["mock_keychain_removed"])
        self.assertEqual(r["error"]["code"], "missing_dependency")
        self.assertIn("Not falling back", r["error"]["message"])

    def test_empty_profile_still_tries_chrome_then_chromium(self):
        r = _run(_LAUNCH, _state({"browser_executable": None, "browser_headless": True}))
        self.assertEqual([c["channel"] for c in r["calls"]], ["chrome", None])
        self.assertEqual(r["error"]["code"], "missing_dependency")


class ClientFallbackTest(unittest.TestCase):
    """A stdio client or script whose broker is gone must not open the signed-in profile itself."""

    def test_cloned_profile_is_never_opened_locally(self):
        r = _run(_CLIENT, _state({"browser_executable": "/Applications/Comet.app/Contents/MacOS/Comet"}))
        self.assertEqual(r["calls"], [])
        self.assertEqual(r["error"]["code"], "offline")
        self.assertIn("scoperailctl start", r["error"]["message"])
        self.assertIn("yourself", r["error"]["message"])             # the agent starts it; the user does not use the command line

    def test_session_over_ssh_never_opens_the_profile(self):
        env = _state({"browser_executable": None})
        env["SSH_CONNECTION"] = "100.64.0.1 50000 100.64.0.2 22"
        r = _run(_CLIENT, env)
        self.assertEqual(r["calls"], [])
        self.assertEqual(r["error"]["code"], "offline")
        self.assertIn("over ssh", r["error"]["message"])
        env = _state({"browser_executable": None, "browser_service_only": False})   # explicit opt-out
        env["SSH_CONNECTION"] = "100.64.0.1 50000 100.64.0.2 22"
        self.assertEqual(_run(_CLIENT, env)["calls"], ["chrome", None])

    def test_service_only_flag(self):
        r = _run(_CLIENT, _state({"browser_executable": None, "browser_service_only": True}))
        self.assertEqual((r["calls"], r["error"]["code"]), ([], "offline"))
        r = _run(_CLIENT, _state({"browser_executable": "/Applications/Comet.app/Contents/MacOS/Comet", "browser_service_only": False}))
        self.assertEqual(r["calls"], [])                                     # a cloned profile stays service-only regardless

    def test_empty_profile_still_falls_back_locally(self):
        r = _run(_CLIENT, _state({"browser_executable": None}))
        self.assertEqual(r["calls"], ["chrome", None])
        self.assertEqual(r["error"]["code"], "missing_dependency")


if __name__ == "__main__":
    unittest.main()
