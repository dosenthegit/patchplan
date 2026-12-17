"""Exercise the CI orchestration without Docker; real container checks run in CI."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MOCK_DOCKER = r"""#!/usr/bin/env bash
set -eu
case "$1" in
  run)
    if [[ "$2" == '-d' ]]; then
      [[ "$PATCHPLAN_GATEWAY_SECRET" =~ ^[a-f0-9]{64}$ ]]
      [[ " $* " == *' --read-only '* && " $* " == *' --cap-drop ALL '* && " $* " == *' --security-opt no-new-privileges '* ]]
      echo container-id
    else
      case "$SCENARIO" in
        accepted) exit 0 ;;
        infrastructure) echo 'Container root and executable trees must be read-only.' >&2; exit 125 ;;
        wrong-error) echo 'different error' >&2; exit 1 ;;
        *) echo 'Container root and executable trees must be read-only.' >&2; exit 1 ;;
      esac
    fi ;;
  inspect) if [[ "$SCENARIO" == stopped ]]; then echo false; else echo true; fi ;;
  exec)
    if [[ "$2" == '-i' ]]; then
      cat >/dev/null
      if [[ "$SCENARIO" == downstream ]]; then exit 7; fi
    fi ;;
  logs|rm) : ;;
  *) exit 99 ;;
esac
"""

class ImageVerificationTest(unittest.TestCase):
    def run_scenario(self, scenario):
        with tempfile.TemporaryDirectory() as tmp:
            docker = Path(tmp) / 'docker'
            docker.write_text(MOCK_DOCKER)
            docker.chmod(0o700)
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ['PATH'],
                       SCENARIO=scenario, GITHUB_ACTIONS='false')
            return subprocess.run(['bash','scripts/ci-verify-image.sh','patchplan:ci'],
                                  cwd=ROOT, env=env, text=True, capture_output=True, timeout=15)

    def test_expected_rejection_and_full_success(self):
        result = self.run_scenario('pass')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PASS: writable container was rejected', result.stdout)
        self.assertIn('PASS: all image verification stages completed', result.stdout)

    def test_invalid_negative_test_results(self):
        for scenario in ('accepted','infrastructure','wrong-error'):
            with self.subTest(scenario=scenario):
                result = self.run_scenario(scenario)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('negative test: reject writable container',result.stderr)
                self.assertNotIn('PASS: all image', result.stdout)

    def test_health_and_downstream_failures(self):
        for scenario, phase in [('stopped','health endpoint'),('downstream','agent binaries')]:
            with self.subTest(scenario=scenario):
                result = self.run_scenario(scenario)
                self.assertNotEqual(result.returncode,0)
                self.assertIn(phase,result.stderr)

if __name__ == '__main__':
    unittest.main()
