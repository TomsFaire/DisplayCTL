import subprocess
import sys
import unittest
from pathlib import Path

import dps


class VersionTests(unittest.TestCase):
    def test_env_overrides_built_version(self):
        self.assertEqual(
            dps.resolve_version({"DPS_VERSION": "release-1.2.3"}), "release-1.2.3"
        )

    def test_falls_back_to_built_version(self):
        from dps._version import VERSION

        self.assertEqual(dps.resolve_version({}), VERSION)
        self.assertEqual(dps.resolve_version({"DPS_VERSION": ""}), VERSION)


@unittest.skipIf(sys.platform == "win32", "bash script")
class TagTests(unittest.TestCase):
    SCRIPT = Path(__file__).resolve().parent.parent / "deploy/macos/version-from-tag.sh"

    def run_tag(self, tag):
        return subprocess.run(
            ["bash", str(self.SCRIPT), tag], capture_output=True, text=True
        )

    def test_version_from_tag(self):
        for tag in ("v0.3.0", "dispctl_v0.3.0"):
            r = self.run_tag(tag)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, "0.3.0"), tag)
        for bad in ("dispctl_vfoo", "v0.3", "", "displayctl_v0.3.0"):
            self.assertEqual(self.run_tag(bad).returncode, 1, bad)

    def test_require_prefix_rejects_other_projects_tags(self):
        # in it-eng-python, bare vX.Y.Z tags belong to other projects (libs)
        r = subprocess.run(
            [
                "bash",
                str(self.SCRIPT),
                "--require-prefix",
                "dispctl_",
                "dispctl_v0.3.0",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "0.3.0"))
        for bad in ("v0.12.0", "watchdog_v1.2.3", "dispctl_vfoo"):
            r = subprocess.run(
                ["bash", str(self.SCRIPT), "--require-prefix", "dispctl_", bad],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 1, bad)


if __name__ == "__main__":
    unittest.main()
