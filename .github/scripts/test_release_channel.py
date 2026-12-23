"""Regression checks for rolling channel publication. Run with python3 and PyYAML."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


class ReleaseChannelTest(unittest.TestCase):
    def setUp(self):
        workflow = Path(__file__).resolve().parents[1] / "workflows" / "seismic-release.yml"
        self.jobs = yaml.safe_load(workflow.read_text())["jobs"]

    def test_channel_validation(self):
        prepare = self.jobs["prepare"]["steps"]
        validate = next(step for step in prepare if step.get("name") == "Validate channel")
        self.assertNotIn("if", validate)
        with tempfile.TemporaryDirectory() as directory:
            def git(*args):
                subprocess.run(["git", *args], cwd=directory, check=True, capture_output=True)

            git("init", "-b", "pqc")
            git("-c", "user.name=test", "-c", "user.email=test@example.org",
                "commit", "--allow-empty", "-m", "fixture")
            git("update-ref", "refs/remotes/origin/seismic", "HEAD")
            for tag in ("internal-testnet-v1", "stable", "preview", "pqc-2"):
                git("tag", tag)

            # Only the existing rolling release is eligible for a tag update.
            gh = Path(directory) / "gh"
            gh.write_text(
                '#!/bin/sh\ncase "$3" in\n'
                '  pqc-2) echo "pqc-2 (2026-12-23)" ;;\n'
                '  stable) exit 0 ;;\n  preview) echo "Other preview" ;;\n'
                '  *) exit 1 ;;\nesac\n'
            )
            gh.chmod(0o755)
            valid = ("nightly", "pqc-build", "pqc-2")
            invalid = (
                "Nightly", "NIGHTLY", "pqc-nightly", "v1", "pqc", "seismic",
                "internal-testnet-v1", "stable", "preview",
            )
            for channel in valid + invalid:
                with self.subTest(channel=channel):
                    result = subprocess.run(
                        ["bash", "-eo", "pipefail", "-c", validate["run"]], cwd=directory, capture_output=True,
                        env={
                            **os.environ,
                            "CHANNEL": channel,
                            "PATH": directory + os.pathsep + os.environ["PATH"],
                        },
                    )
                    self.assertEqual(result.returncode == 0, channel in valid, result.stderr)

    def test_rolling_tag_follows_a_successful_asset_upload(self):
        prepare = self.jobs["prepare"]["steps"]
        for step in prepare:
            if step.get("uses", "").startswith("actions/github-script@"):
                self.assertIn("env.CHANNEL == 'nightly'", step["if"])

        steps = self.jobs["release"]["steps"]
        publish = next(i for i, s in enumerate(steps) if s.get("name") == "Create release")
        self.assertEqual(steps[publish]["with"]["target_commitish"], "${{ github.sha }}")
        advance = next(i for i, s in enumerate(steps) if "updateRef" in s.get("with", {}).get("script", ""))
        self.assertGreater(advance, publish)
        self.assertEqual(steps[advance]["if"], "${{ env.CHANNEL != 'nightly' }}")


if __name__ == "__main__":
    unittest.main()
