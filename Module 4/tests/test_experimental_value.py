import sys
from pathlib import Path
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from experimental_value_study import labels,select_threshold


class ExperimentalPolicyTests(unittest.TestCase):
    def test_invalid_capture_cannot_get_a_high_confidence_label(self):
        rows=[{'features':{'coverage_sufficient':1,'gap':1}}]
        self.assertEqual(labels(rows,[('infusion_pump',1.)],0.),['unknown'])

    def test_validation_threshold_rejects_added_errors_even_at_cost_of_gain(self):
        rows=[{'label':label,'features':{'coverage_sufficient':1}} for label in ('infusion_pump','other')]
        scored=[('infusion_pump',.9),('ct',.95)]
        threshold=select_threshold(rows,scored,['unknown','unknown'])
        self.assertGreater(threshold,.95)
        self.assertEqual(labels(rows,scored,threshold),['unknown','unknown'])
