import unittest
from itertools import zip_longest
from pathlib import Path

from scapy.all import rdpcap

from analyzer import analyze_packets, diagnose
from flows import get_flow_key, group_flows


ROOT = Path(__file__).resolve().parent.parent
CAPTURES = ROOT / "captures"


class TestFlowAnalysis(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.baseline = rdpcap(
            str(CAPTURES / "baseline-http.pcapng")
        )

        cls.blocked = rdpcap(
            str(CAPTURES / "blocked-http.pcapng")
        )

        cls.closed = rdpcap(
            str(CAPTURES / "closed-port.pcapng")
        )

    def test_bidirectional_flow(self):
        syn = get_flow_key(self.baseline[0])
        syn_ack = get_flow_key(self.baseline[1])

        self.assertIsNotNone(syn)
        self.assertEqual(syn, syn_ack)

    def test_single_flow(self):
        flows = group_flows(self.baseline)

        self.assertEqual(len(flows), 1)
        self.assertEqual(len(next(iter(flows.values()))), 13)

    def test_different_source_ports(self):
        first = get_flow_key(self.baseline[0])
        second = get_flow_key(self.blocked[0])

        self.assertNotEqual(first, second)

    def test_multiple_flows(self):
        packets = []

        for capture in [
            self.baseline,
            self.blocked,
            self.closed,
        ]:
            packets.extend(capture)

        flows = group_flows(packets)

        self.assertEqual(len(flows), 3)

        sizes = sorted(len(flow) for flow in flows.values())

        self.assertEqual(sizes, [2, 7, 13])

    def test_interleaved_flow_diagnosis(self):
        packets = []

        for group in zip_longest(
            self.baseline,
            self.blocked,
            self.closed,
        ):
            packets.extend(
                packet for packet in group
                if packet is not None
            )

        flows = group_flows(packets)

        self.assertEqual(len(flows), 3)

        expected = [
            (self.baseline, "normal TCP connection"),
            (self.blocked, "Multiple unanswered TCP SYN"),
            (self.closed, "TCP connection refused"),
        ]

        for capture, message in expected:
            key = get_flow_key(capture[0])
            stats = analyze_packets(flows[key])
            result = diagnose(stats)

            self.assertIn(message, result)


if __name__ == "__main__":
    unittest.main()
