import io
import json
import unittest
from contextlib import redirect_stdout

from scapy.all import ARP, Ether, ICMP, IP, IPv6, TCP

from analyzer import build_report, print_text_report


def tcp(flags, seq, ack=0, reply=False):
    a = ("10.0.0.1", 40000)
    b = ("10.0.0.2", 80)

    if reply:
        a, b = b, a

    return IP(src=a[0], dst=b[0]) / TCP(
        sport=a[1],
        dport=b[1],
        flags=flags,
        seq=seq,
        ack=ack,
    )


class TestDiagnostics(unittest.TestCase):

    def test_policy(self):
        packets = [IP() / ICMP(type=3, code=13)]
        result = build_report(packets)["icmp"]

        self.assertIn("firewall", result["diagnosis"])
        self.assertNotIn("routing", result["diagnosis"])
        self.assertEqual(
            result["statistics"]["icmp_admin_prohibited"],
            1,
        )

    def test_mtu(self):
        packets = [IP() / ICMP(type=3, code=4)]
        result = build_report(packets)["icmp"]

        self.assertIn("MTU", result["diagnosis"])
        self.assertNotIn("routing", result["diagnosis"])
        self.assertEqual(
            result["statistics"]["icmp_fragmentation_needed"],
            1,
        )

    def test_mixed_codes(self):
        packets = [
            IP() / ICMP(type=3, code=code)
            for code in (1, 3, 4, 13)
        ]

        result = build_report(packets)["icmp"]

        for text in (
            "routing",
            "Port Unreachable",
            "firewall",
            "MTU",
        ):
            self.assertIn(text, result["diagnosis"])

    def test_ipv6_warning(self):
        packets = [
            Ether() / IPv6() / TCP()
            for _ in range(5)
        ]

        packets.append(tcp("S", 10))
        packets.append(Ether() / ARP())

        report = build_report(packets)

        self.assertEqual(report["total_packets"], 7)
        self.assertEqual(report["total_flows"], 1)
        self.assertEqual(report["skipped_ipv6"], 5)

        encoded = json.dumps(report)
        decoded = json.loads(encoded)

        self.assertEqual(decoded["skipped_ipv6"], 5)

        output = io.StringIO()

        with redirect_stdout(output):
            print_text_report(report)

        self.assertIn(
            "Skipped IPv6 packets: 5",
            output.getvalue(),
        )

    def test_reset_after_handshake(self):
        packets = [
            tcp("S", 10),
            tcp("SA", 20, 11, True),
            tcp("A", 11, 21),
            tcp("RA", 21, 11, True),
        ]

        flow = build_report(packets)["flows"][0]

        self.assertIn(
            "established, then reset",
            flow["diagnosis"],
        )

        self.assertTrue(
            flow["statistics"]["reset_after_handshake"]
        )

    def test_missing_or_invalid_ack(self):
        cases = [
            [],
            [tcp("A", 11, 22)],
            [tcp("A", 11, 21, True)],
        ]

        for middle in cases:
            with self.subTest(middle=middle):
                packets = [
                    tcp("S", 10),
                    tcp("SA", 20, 11, True),
                    *middle,
                    tcp("RA", 21, 11, True),
                ]

                flow = build_report(packets)["flows"][0]

                self.assertNotIn(
                    "established",
                    flow["diagnosis"],
                )

                self.assertFalse(
                    flow["statistics"]["reset_after_handshake"]
                )


if __name__ == "__main__":
    unittest.main()
