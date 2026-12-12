import unittest
from check_splits import validate


class SplitTests(unittest.TestCase):
    def setUp(self):
        self.rows = [[str(i), str(i)*64, f"run{i}", family, split]
                     for i, (family, split) in enumerate([("", "train"), ("A", "validation"), ("B", "test")])]

    def test_independent_recordings(self):
        self.assertEqual(validate(self.rows), {"train": 1, "validation": 1, "test": 1})

    def test_leakage(self):
        for column in (0, 1, 2, 3):
            with self.subTest(column=column):
                rows = [r.copy() for r in self.rows]
                rows[2][column] = rows[1][column]
                with self.assertRaises(ValueError):
                    validate(rows)
