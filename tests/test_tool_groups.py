"""Tool groups and the stdio (local coding agent) tool surface."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bridge import server

ROOT = Path(__file__).resolve().parents[1]

_PROBE = r"""
import asyncio, json, os, sys
from bridge import server
server.LOCAL_STDIO = True
info = server.configure_for_stdio()
listed = sorted(t.name for t in asyncio.run(server.server.list_tools()))
bi = json.loads(asyncio.run(server.bridge_info()).content[0].text)["data"]
print(json.dumps({"info": info, "listed": listed, "instructions": server.server.instructions,
                  "bi_mode": bi["mode"], "bi_groups": bi["tool_groups"], "bi_count": bi["tool_manifest"]["count"],
                  "bi_read_first": bi["read_first"], "bi_ext": bi["external_model_workers"]}))
"""


def _probe(groups_env=None, config=None):
    env = os.environ.copy()
    state = tempfile.mkdtemp(prefix="clb-groups-")
    env["CLB_STATE_DIR"] = env["SCOPERAIL_STATE_DIR"] = state
    if config is not None:
        Path(state, "config.json").write_text(json.dumps(config))
    env.pop("SCOPERAIL_TOOL_GROUPS", None)
    if groups_env is not None:
        env["SCOPERAIL_TOOL_GROUPS"] = groups_env
    cp = subprocess.run([sys.executable, "-c", _PROBE], cwd=ROOT, env=env, text=True, capture_output=True, timeout=120)
    if cp.returncode != 0:
        raise AssertionError(cp.stderr[-3000:])
    return json.loads(cp.stdout.strip().splitlines()[-1])


class ToolGroupTest(unittest.TestCase):
    def test_every_tool_has_a_known_group(self):
        missing = {n: server.tool_group(n) for n in server._TOOL_MANIFEST if server.tool_group(n) not in server.TOOL_GROUPS}
        self.assertEqual(missing, {})

    def test_stdio_default_is_unchanged_full_surface(self):
        # Clients such as Claude Desktop have no shell or file tools of their own: without configuration they keep everything.
        r = _probe()
        self.assertFalse(r["info"]["restricted"])
        self.assertEqual(r["info"]["removed"], [])
        for name in ("file_read", "exec_run", "shell_open", "agent_start", "browser_open", "browser_takeover"):
            self.assertIn(name, r["listed"])
        self.assertEqual(r["bi_groups"], list(server.TOOL_GROUPS))
        self.assertNotEqual(r["bi_mode"], "local_stdio_for_coding_agent")
        self.assertNotEqual(r["bi_read_first"], [])

    def test_subset_is_browser_service_for_coding_agents(self):
        r = _probe("browser,homelab")
        self.assertTrue(r["info"]["restricted"])
        kept, removed = set(r["info"]["kept"]), set(r["info"]["removed"])
        for name in ("bridge_info", "workspace_list", "browser_open", "browser_evaluate", "browser_takeover", "browser_takeover_status",
                     "browser_open_cdp", "dev_server_register", "homelab_paperless"):
            self.assertIn(name, kept)
        for name in ("agent_start", "agent_pipeline", "coding_task", "coding_task_poll", "file_read", "file_edit", "repo_outline",
                     "artifact_export", "git_push", "shell_open", "skill_read", "state_read", "inbox_list", "exec_run",
                     "execution_output", "desktop_act", "job_schedule"):
            self.assertIn(name, removed)
        self.assertEqual(sorted(kept), r["listed"])          # what the client sees == what bridge_info reports
        self.assertEqual(r["bi_count"], len(kept))
        self.assertEqual(r["bi_mode"], "local_stdio_for_coding_agent")
        self.assertEqual(r["bi_groups"], ["core", "browser", "homelab"])
        self.assertIsNone(r["bi_ext"])
        self.assertEqual(r["bi_read_first"], [])
        ins = r["instructions"]
        self.assertNotIn("ChatGPT", ins)
        self.assertIn("browser_takeover", ins)
        self.assertIn("homelab_", ins)
        self.assertIn("Run read-only or start-only admin commands yourself", ins)
        self.assertIn("killswitch", ins)                       # interrupting other sessions is ask-first too
        for absent in ("exec_", "desktop_", "job_schedule", "inbox_list"):   # never name a tool the client cannot call
            self.assertNotIn(absent, ins)

    def test_config_subset_and_env_all_override(self):
        r = _probe(config={"host_id": "test-host", "stdio_tool_groups": ["browser"]})
        self.assertTrue(r["info"]["restricted"])
        self.assertEqual(r["bi_groups"], ["core", "browser"])
        self.assertNotIn("homelab_status", r["listed"])
        self.assertIn("bridge_info", r["listed"])           # core is always kept
        r = _probe("all", config={"host_id": "test-host", "stdio_tool_groups": ["browser"]})
        self.assertFalse(r["info"]["restricted"])
        self.assertEqual(r["info"]["removed"], [])
        self.assertIn("agent_start", r["listed"])

    def test_schedule_group_brings_its_inbox(self):
        r = _probe("browser,schedule")
        for name in ("job_schedule", "job_schedule_list", "job_schedule_cancel", "inbox_list", "inbox_ack"):
            self.assertIn(name, r["listed"])
        self.assertIn("inbox_list", r["instructions"])
        self.assertNotIn("state_read", r["listed"])

    def test_unknown_group_is_ignored_not_fatal(self):
        r = _probe("browser,nonsense")
        self.assertEqual(r["info"]["ignored"], ["nonsense"])
        self.assertEqual(r["bi_groups"], ["core", "browser"])
        self.assertIn("browser_open", r["listed"])


if __name__ == "__main__":
    unittest.main()
