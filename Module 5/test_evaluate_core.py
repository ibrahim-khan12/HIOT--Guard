import unittest
from evaluate_core import LABELS, counts, metrics, score_recording


class EvaluationTest(unittest.TestCase):
    def setUp(self):
        self.report = dict(schema="hiot.replay.v1", segment="hospital", config_sha256="settings",
                           capture=dict(sha256="pcap", first_epoch=0, last_epoch=500), events=[])
        for t in [10, 11, 80, 180, 300]:
            self.report["events"].append(dict(label=LABELS["policy"], detector="policy",
                                             vlan="", source="pump", target="pacs", time=t))
        self.truth = dict(schema="hiot.reviewed-intervals.v1", segment="hospital", capture_sha256="pcap",
                          intervals=[dict(detector="policy", state=s, start=a, end=b,
                                          source="pump", target="pacs", vlan="", expected_episode=True)
                                     for s,a,b in [("episode",5,100), ("episode",100,110),
                                                   ("benign",110,200), ("insufficient",200,400)]])
        self.totals = {k: counts() for k in LABELS}

    def test_grouped_openings_duplicates_misses_and_coverage(self):
        score_recording(self.report,self.truth,self.totals)
        result = metrics(self.totals["policy"])
        self.assertEqual([result[k] for k in ("hits","false_alerts","misses","unscored_alerts",
                                              "excluded_episodes")], [1,2,1,1,1])
        self.assertEqual(result["delay_seconds"], [5])
        self.assertEqual(result["false_alerts_per_benign_hour"], 40)
        self.assertIsNone(metrics(self.totals["mqtt"])["recall"])

    def test_reject_capture_mismatch_or_overlap(self):
        self.truth["intervals"][1]["start"] = 99
        with self.assertRaises(ValueError):
            score_recording(self.report,self.truth,self.totals)
        self.truth["capture_sha256"] = "different"
        with self.assertRaises(ValueError):
            score_recording(self.report,self.truth,self.totals)
