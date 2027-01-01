import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
CAPTURES = ROOT / "captures"


class TestJsonOutput(unittest.TestCase):

    def run_json(self, filename):
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "analyzer.py"),
                str(CAPTURES / filename),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )

        return json.loads(result.stdout)

    def test_json_structure(self):
        report = self.run_json("baseline-http.pcapng")

        self.assertIn("total_packets", report)
        self.assertIn("total_flows", report)
        self.assertIn("flows", report)
        self.assertIn("icmp", report)
        self.assertIsInstance(report["flows"], list)

    def test_json_healthy_connection(self):
        report = self.run_json("baseline-http.pcapng")

        self.assertEqual(report["total_packets"], 13)
        self.assertEqual(report["total_flows"], 1)

        flow = report["flows"][0]

        self.assertEqual(flow["protocol"], "TCP")
        self.assertEqual(flow["destination_port"], 80)
        self.assertEqual(flow["statistics"]["syn_ack"], 1)
        self.assertIn("normal TCP connection", flow["diagnosis"])

    def test_json_blocked_connection(self):
        report = self.run_json("blocked-http.pcapng")

        flow = report["flows"][0]

        self.assertEqual(flow["statistics"]["syn"], 7)
        self.assertEqual(flow["statistics"]["syn_ack"], 0)
        self.assertEqual(flow["statistics"]["rst"], 0)
        self.assertIn("Multiple unanswered", flow["diagnosis"])

    def test_json_closed_port(self):
        report = self.run_json("closed-port.pcapng")

        flow = report["flows"][0]

        self.assertEqual(flow["destination_port"], 8080)
        self.assertEqual(flow["statistics"]["rst"], 1)
        self.assertIn("connection refused", flow["diagnosis"])
        self.assertIsNone(report["icmp"])

    def test_json_icmp_unreachable(self):
        report = self.run_json("icmp-unreachable.pcapng")

        self.assertEqual(report["total_packets"], 1)
        self.assertEqual(report["total_flows"], 0)
        self.assertEqual(report["flows"], [])

        self.assertEqual(
            report["icmp"]["statistics"]["icmp_port_unreachable"],
            1,
        )

    def test_json_invalid_input(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing.pcapng"

            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "analyzer.py"),
                    str(missing),
                    "--json",
                ],
                capture_output=True,
                text=True,
            )

            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("File not found", result.stderr)


if __name__ == "__main__":
    unittest.main()
