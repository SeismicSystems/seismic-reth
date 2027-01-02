"""Regression checks for rolling channel publication. Run with python3 and PyYAML."""
from pathlib import Path
import unittest

import yaml


class ReleaseChannelTest(unittest.TestCase):
    def test_rolling_tag_follows_a_successful_asset_upload(self):
        workflow = Path(__file__).resolve().parents[1] / "workflows" / "seismic-release.yml"
        jobs = yaml.safe_load(workflow.read_text())["jobs"]
        prepare = jobs["prepare"]["steps"]
        for step in prepare:
            if step.get("uses", "").startswith("actions/github-script@"):
                self.assertIn("env.CHANNEL == 'nightly'", step["if"])

        steps = jobs["release"]["steps"]
        publish = next(i for i, s in enumerate(steps) if s.get("name") == "Create release")
        self.assertEqual(steps[publish]["with"]["target_commitish"], "${{ github.sha }}")
        advance = next(i for i, s in enumerate(steps) if "updateRef" in s.get("with", {}).get("script", ""))
        self.assertGreater(advance, publish)
        self.assertEqual(steps[advance]["if"], "${{ env.CHANNEL != 'nightly' }}")


if __name__ == "__main__":
    unittest.main()
