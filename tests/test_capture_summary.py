import ipaddress
import unittest
from wireshark.analyze_capture import summarize

class CaptureSummaryTests(unittest.TestCase):
    def test_aggregate(self):
        rows=[["1","100","60","eth:ip:tcp","10.0.0.2","192.0.2.1","","","51000","443","",""],
              ["2","101","80","eth:ip:tcp","192.0.2.1","10.0.0.2","","","443","51000","",""]]
        result=summarize(rows,[ipaddress.ip_network("10.0.0.0/24")])
        self.assertEqual(result["packets"],2)
        self.assertEqual(result["bytes"],140)
        self.assertEqual(result["protocols"]["tcp"],2)
        self.assertEqual(result["directions"]["internal → external"],1)
        self.assertEqual(result["directions"]["external → internal"],1)
