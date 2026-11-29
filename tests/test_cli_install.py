from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class CliAndInstallRegressionTests(unittest.TestCase):
    def test_public_url_hyphenated_command_dispatches(self):
        with tempfile.TemporaryDirectory(prefix="scoperail-cli-") as td:
            state = Path(td)
            (state / "config.json").write_text("{}\n")
            env = os.environ.copy()
            env["SCOPERAIL_STATE_DIR"] = str(state)
            env["CLB_STATE_DIR"] = str(state)
            p = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "bin" / "scoperailctl"),
                    "public-url",
                    "http://127.0.0.1:9876",
                    "--no-restart",
                ],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
                timeout=20,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertNotIn("KeyError", p.stderr)
            self.assertEqual(
                json.loads((state / "config.json").read_text())["public_url"],
                "http://127.0.0.1:9876",
            )

    def test_launchd_installer_uses_interactive_process_type(self):
        script = (ROOT / "scripts" / "install.sh").read_text()
        self.assertIn("<key>ProcessType</key><string>Interactive</string>", script)
        self.assertNotIn("<key>ProcessType</key><string>Background</string>", script)


if __name__ == "__main__":
    unittest.main()
