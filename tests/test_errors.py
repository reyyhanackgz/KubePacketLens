import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analyzer import CaptureError, load_packets


ROOT = Path(__file__).resolve().parent.parent


class TestErrorHandling(unittest.TestCase):

    def run_analyzer(self, filename):
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "analyzer.py"),
                str(filename),
            ],
            capture_output=True,
            text=True,
        )

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.pcapng"
            result = self.run_analyzer(path)

            self.assertEqual(result.returncode, 1)
            self.assertIn("File not found", result.stderr)

    def test_invalid_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.pcapng"
            path.write_bytes(b"Invalid packet capture")

            result = self.run_analyzer(path)

            self.assertEqual(result.returncode, 1)
            self.assertIn(
                "Invalid or unsupported capture file",
                result.stderr,
            )

    def test_empty_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.pcapng"
            path.touch()

            result = self.run_analyzer(path)

            self.assertEqual(result.returncode, 1)
            self.assertIn("Empty file", result.stderr)

    def test_directory_input(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_analyzer(directory)

            self.assertEqual(result.returncode, 1)
            self.assertIn("Expected a file", result.stderr)

    def test_permission_denied(self):
        path = ROOT / "captures" / "baseline-http.pcapng"

        with patch(
            "analyzer.rdpcap",
            side_effect=PermissionError,
        ):
            with self.assertRaisesRegex(
                CaptureError, "Permission denied"
            ):
                load_packets(path)

    def test_no_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.pcapng"
            result = self.run_analyzer(path)

            self.assertEqual(result.returncode, 1)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
