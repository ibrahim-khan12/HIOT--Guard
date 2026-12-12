import json
from pathlib import Path
import runpy
import unittest

vital_category = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'tools/mqtt_pump_trial.py'))['vital_category']


class VitalMeasurementTests(unittest.TestCase):
    def test_units_and_generic_values_do_not_establish_device_type(self):
        for payload in (72, "120/80", {"pressure":120,"unit":"mmHg"},
                        {"mass":72,"unit":"kg"}, {"body_mass":72,"unit":"kg","stable":False},
                        {"systolic":75,"diastolic":120,"unit":"mmHg"}):
            with self.subTest(payload=payload):
                self.assertIsNone(vital_category(json.dumps(payload).encode().hex()))

    def test_repeated_schema_fields_are_interpreted_independently_of_identity(self):
        for payload, category in (({"systolic":118,"diastolic":76,"unit":"mmHg"}, "blood_pressure_monitor"),
                                  ({"body_mass":64.3,"unit":"kg","stable":True}, "weighing_scale")):
            self.assertEqual(vital_category(json.dumps(payload).encode().hex()), category)
