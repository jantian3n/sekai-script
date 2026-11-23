"""Exercise candidate result storage with offline probe responses."""
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "sekai.sh"
PRELUDE = r'''
source "$1" help >/dev/null
result_dir="$2"
mktemp() { printf '%s\n' "$result_dir"; }
probe_reality_target() { printf '7\n'; }
select_number() { PROMPT_RESULT=1; }
'''


class ResultStorageTests(unittest.TestCase):
    def run_selection(self, setup):
        with tempfile.TemporaryDirectory() as folder:
            return subprocess.run(
                ["bash", "-c", PRELUDE + setup + "\nselect_curated_target", "_",
                 str(SCRIPT), folder],
                capture_output=True, text=True, timeout=10,
            )

    def test_one_failed_result_prevents_selecting_a_partial_list(self):
        setup = ('ln -s /dev/full "$result_dir/result.1"'
                 if Path("/dev/full").exists() else 'mkdir "$result_dir/result.1"')
        result = self.run_selection(setup)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("写入", result.stdout)
        self.assertNotIn("没有候选站", result.stdout)

    def test_failed_merge_reports_storage_error(self):
        result = self.run_selection('mkdir "$result_dir/combined.txt"')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("汇总", result.stdout)
        self.assertNotIn("没有候选站", result.stdout)

    def test_no_successful_probe_keeps_no_candidates_message(self):
        result = self.run_selection('probe_reality_target() { return 1; }')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("没有候选站", result.stdout)

    def test_good_results_remain_selectable(self):
        result = self.run_selection("")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("按握手延迟排序", result.stdout)
