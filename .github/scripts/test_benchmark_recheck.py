import csv
from collections import Counter
from contextlib import redirect_stdout
from io import StringIO
from itertools import permutations
import random
import subprocess
import unittest
from unittest.mock import Mock, patch

import benchmark_recheck as check


def evidence(changes, base=1, candidate=1):
    blocks = [("ABBA" if i % 2 else "BAAB", r) for i, r in enumerate(changes)]
    return check.summarize(blocks + [("AAAA", base), ("BBBB", candidate)] * 4)


class EvidenceTests(unittest.TestCase):
    def test_balanced_with_local_controls(self):
        for seed in range(10):
            orders = list(check.schedule(random.Random(seed)))
            self.assertEqual(len(orders), 24)
            for i in range(0, 24, 6):
                self.assertEqual(Counter(orders[i:i + 6]),
                                 {"ABBA": 2, "BAAB": 2, "AAAA": 1, "BBBB": 1})

    def test_ratio_cancels_multiplicative_drift_in_both_orders(self):
        self.assertAlmostEqual(check.ratio("ABBA", [10, 22, 44, 80]), 1.1)
        self.assertAlmostEqual(check.ratio("BAAB", [11, 20, 40, 88]), 1.1)
        self.assertEqual(check.ratio("AAAA", [10, 20, 40, 80]), 1)
        self.assertEqual(check.ratio("BBBB", [20, 10, 10, 20]), 0.5)

    def test_interval_uses_whole_cross_revision_blocks(self):
        values = [i / 10 for i in range(1, 17)]
        random.Random(42).shuffle(values)
        measured = evidence(values, 1000, 0.001)
        self.assertEqual((measured.low, measured.high), (0.4, 1.3))
        self.assertAlmostEqual(measured.change, 0.85)
        self.assertEqual(measured.above, 0)
        for orders in (check.QUARTER * 3, ["AAAA"] * 24, ["ABBA"] * 16):
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                check.summarize([(x, 1.2) for x in orders])

    def test_outliers_order_effects_and_threshold(self):
        self.assertFalse(evidence([1.03] * 16).repeated)
        self.assertTrue(evidence([1.04] * 15 + [0.1]).repeated)
        self.assertFalse(evidence([1.04] * 14 + [1.02, 1.02]).repeated)
        self.assertFalse(evidence([1, 3] * 8).repeated)
        self.assertFalse(evidence([1] * 15 + [100]).repeated)

    def test_either_control_can_explain_the_increase(self):
        for a, b in [(1.08, 1), (1, 1 / 1.08), (1.08, 1.08)]:
            with self.subTest(a=a, b=b):
                result = evidence([1.06] * 16, a, b)
                self.assertAlmostEqual(max(result.base_noise, result.candidate_noise), 1.08)
                self.assertEqual(result.above, 0)
                self.assertTrue(evidence([1.09] * 16, a, b).repeated)

    def test_both_passes_must_qualify(self):
        def assess(screen, result, control=False, changed=False, requested=True):
            case = check.Screen(100, 100 * screen, (screen,), control, changed)
            return check.assess(case, result, requested)

        huge = evidence([2] * 16)
        small = evidence([1.1] * 16)
        self.assertEqual(assess(2, huge), ("Repeated slowdown", True))
        self.assertEqual(assess(1.99, huge), ("Repeated slowdown", False))
        self.assertEqual(assess(2, small), ("Repeated slowdown", False))
        self.assertEqual(assess(2, evidence([1] * 16)), ("Inconclusive", False))
        self.assertEqual(assess(2, None), ("Inconclusive (budget)", False))
        self.assertEqual(assess(1, None, requested=False), ("Screen only", False))
        self.assertEqual(assess(1, huge), ("Recheck only", False))
        self.assertEqual(assess(2, huge, control=True), ("Control signal", False))
        self.assertEqual(assess(2, huge, changed=True), ("Check workload (signal)", False))
        self.assertEqual(assess(2, None, changed=True), ("Check workload (budget)", False))
        self.assertEqual(assess(0.5, evidence([0.5] * 16)), ("No repeated slowdown", False))
        self.assertEqual(assess(2, None, control=True), ("Control only (budget)", False))
        self.assertEqual(assess(1, None), ("Screen only (budget)", False))
        self.assertEqual(assess(2, huge, control=True, changed=True), ("Control signal", False))

    def test_recheck_uses_fresh_measurements_and_preserves_raw_slots(self):
        run = Mock(side_effect=lambda name, slot, timeout: 100 if slot == "A" else 110)
        raw = StringIO()
        with redirect_stdout(StringIO()):
            result = check.recheck({"x": check.Screen(10, 99, (9.9,))}, run,
                                   csv.writer(raw), random.Random(1))
        self.assertAlmostEqual(result["x"].change, 1.1)
        self.assertEqual(result["x"].above, 16)
        rows = list(csv.reader(StringIO(raw.getvalue())))
        self.assertEqual(len(rows), 24)
        for i, row in enumerate(rows, 1):
            self.assertEqual(row[:2], ["x", str(i)])
            self.assertEqual(row[3:7], ["100" if s == "A" else "110" for s in row[2]])
            self.assertAlmostEqual(float(row[7]), 0 if row[2] in ("AAAA", "BBBB") else 10)
        self.assertEqual(run.call_count, 96)

    @patch("benchmark_recheck.monotonic", return_value=7)
    def test_budget_prioritizes_large_changes_and_excludes_partial_cases(self, clock):
        cases = {"x": check.Screen(10, 20, (2,)), "slow": check.Screen(10**9, 4 * 10**9, (4,)),
                 "y": check.Screen(10, 30, (3,))}
        run = Mock(side_effect=[1] * (96 + 7) + [subprocess.TimeoutExpired("bench", 1)])
        raw = StringIO()
        with redirect_stdout(StringIO()):
            result = check.recheck(cases, run, csv.writer(raw), random.Random(1))
        self.assertEqual(list(result), ["y"])
        self.assertEqual(len(raw.getvalue().splitlines()), 25)
        self.assertEqual(run.call_args.args[0], "x")
        self.assertEqual(run.call_args.args[2], 600)
        clock.side_effect = [0, 1, 1, 601]
        self.assertFalse(check.recheck({"x": cases["x"]}, run, csv.writer(raw), random.Random(1)))

    def test_budget_accounts_for_slow_warmup(self):
        case = check.Screen(600_000_000, 600_000_000, (1,))
        self.assertGreater(check.estimate(case), 600)
        inputs = {"slow": case}
        run = Mock(return_value=600_000_000)
        writer = csv.writer(StringIO())
        self.assertFalse(check.recheck(inputs, run, writer, random.Random(0)))
        run.assert_not_called()
        self.assertIn("slow", check.recheck(inputs, run, writer, random.Random(0), budget_seconds=3600))

    def test_large_slowdowns_first_then_cheap_triggers_before_forced_rechecks(self):
        cases = {"costly": check.Screen(10**8, 12 * 10**7, (1.2,)),
                 "quiet": check.Screen(100, 101, (1.01,)),
                 "cheap": check.Screen(100, 104, (1.04,)),
                 "double": check.Screen(10**8, 2 * 10**8, (2,))}
        result = check.recheck(cases, lambda *args: 1, csv.writer(StringIO()), random.Random(0))
        self.assertEqual(list(result), ["double", "cheap", "costly", "quiet"])

    def test_cold_start_does_not_discard_the_only_case_that_can_finish(self):
        durations = iter([8] * 8 + [0.1] * 88)
        now = 0

        def run(*args):
            nonlocal now
            now += next(durations)
            return 1

        with patch("benchmark_recheck.monotonic", side_effect=lambda: now):
            result = check.recheck({"single": check.Screen(1, 2, (2,))}, run,
                                   csv.writer(StringIO()), random.Random(0))
        self.assertIn("single", result)

    def test_one_delayed_block_does_not_drop_a_case_in_a_busy_queue(self):
        now = 0
        durations = iter([16] * 4 + [0.1] * 188)

        def run(*args):
            nonlocal now
            now += next(durations)
            return 1

        cases = {"large": check.Screen(1, 3, (3,)), "small": check.Screen(1, 2, (2,))}
        with patch("benchmark_recheck.monotonic", side_effect=lambda: now), \
                patch("benchmark_recheck.schedule", return_value=check.QUARTER * check.QUARTERS):
            results = check.recheck(cases, run, csv.writer(StringIO()), random.Random(0))
        self.assertEqual(list(results), ["large", "small"])

    def test_control_order_does_not_discard_a_case_that_fits_the_budget(self):
        # All slots take 594 s. If BBBB runs before AAAA, a projection from the block count alone
        # can exceed 600 s.
        cases = {"double": check.Screen(375_000_000, 750_000_000, (2,)),
                 "other": check.Screen(10, 11, (1.1,))}

        def run(name, slot, timeout):
            nonlocal now
            now += 4.125 if slot == "A" else 8.25
            return 1

        for group in sorted(set(permutations(check.QUARTER))):
            now = 0
            with self.subTest(group=group), patch("benchmark_recheck.monotonic", side_effect=lambda: now), \
                    patch("benchmark_recheck.schedule", return_value=group * check.QUARTERS):
                result = check.recheck(cases, run, csv.writer(StringIO()), random.Random(0))
                self.assertEqual(list(result), ["double"])
                self.assertEqual(now, 594)

    def test_comparable_cases_get_priority_and_early_stop_leaves_time_for_others(self):
        cases = {"changed": check.Screen(1, 5, (5,), changed=True),
                 "control": check.Screen(1, 4, (4,), control=True),
                 "large": check.Screen(1, 3, (3,)), "small": check.Screen(1, 2, (2,))}
        calls = []
        now = 0

        def run(name, slot, timeout):
            nonlocal now
            calls.append(name)
            now += 8 if name == "large" else 0.1
            return 1

        with patch("benchmark_recheck.monotonic", side_effect=lambda: now), \
                patch("benchmark_recheck.schedule", return_value=check.QUARTER * check.QUARTERS):
            results = check.recheck(cases, run, csv.writer(StringIO()), random.Random(0))
        self.assertEqual(calls[:12], ["large"] * 12)
        self.assertEqual(calls[12:108], ["small"] * 96)
        self.assertEqual(list(results), ["small", "changed", "control"])
