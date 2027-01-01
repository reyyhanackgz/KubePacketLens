import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestAnalyzer(unittest.TestCase):

    def analyze(self, filename):
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "analyzer.py"),
                str(ROOT / "captures" / filename),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout

    def test_healthy_connection(self):
        output = self.analyze("baseline-http.pcapng")
        self.assertIn("normal TCP connection", output)
        self.assertIn("Total packets: 13", output)

    def test_blocked_connection(self):
        output = self.analyze("blocked-http.pcapng")
        self.assertIn("Multiple unanswered TCP SYN", output)
        self.assertIn("SYN: 7", output)

    def test_closed_port(self):
        output = self.analyze("closed-port.pcapng")
        self.assertIn("TCP connection refused", output)
        self.assertIn("RST: 1", output)

    def test_icmp_unreachable(self):
        output = self.analyze("icmp-unreachable.pcapng")
        self.assertIn("ICMP Port Unreachable detected", output)
        self.assertIn("ICMP Port Unreachable: 1", output)


if __name__ == "__main__":
    unittest.main()
