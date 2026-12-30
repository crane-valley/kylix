from contextlib import redirect_stdout
from io import StringIO
import json
import subprocess
import unittest
from unittest.mock import patch

import compare_external as bench


def rows(value, algorithm="ML-KEM-768"):
    operations = ("keygen", "sign", "verify") if algorithm.startswith("ML-DSA-") else ("keygen", "encaps", "decaps")
    return [
        {"tool": tool, "algorithm": algorithm, "operation": op,
         "mean_us": value + i * 10 + j}
        for i, tool in enumerate(("Kylix", "liboqs"))
        for j, op in enumerate(operations)
    ]


class ExternalComparisonTests(unittest.TestCase):
    @patch("compare_external.subprocess.check_output")
    def test_five_trials_and_per_cell_medians(self, run):
        algorithms = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
                      "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
        samples = []
        for value in (1.25, 99, 3.125, 2, 4):
            for i, algorithm in enumerate(algorithms):
                sample = rows(value + 20 * i, algorithm)
                if algorithm == "ML-KEM-512" and value == 3.125:
                    sample[3]["mean_us"] = 40
                samples.append(json.dumps({"results": sample[::-1]}))
        run.side_effect = samples
        trials = bench.measure("kylix")
        self.assertEqual(run.call_count, 30)
        for call, algorithm in zip(run.call_args_list, algorithms * 5):
            self.assertEqual(call.args[0], [
                "kylix", "bench", "--compare", "--with", "liboqs", "-a", algorithm.lower(),
                "-i", "30000", "--report", "json",
            ])
        with redirect_stdout(StringIO()) as out:
            bench.report(trials, "AMD EPYC 9V74")
        text = out.getvalue()
        self.assertIn("AMD EPYC 9V74", text)
        self.assertEqual(text.count("**9/9**"), 2)
        self.assertIn("| Algorithm | Library | keygen | sign | verify |", text)
        self.assertIn("speed_sig -d 3", text)
        self.assertIn("| ML-DSA-44 | Kylix | 63.125 | 64.125 | 65.125 |", text)
        self.assertIn("| ML-DSA-65 | liboqs | 93.125 | 94.125 | 95.125 |", text)
        self.assertIn("| ML-DSA-87 | 5 | 104.000 / 114.000 |", text)
        self.assertIn("| ML-KEM-512 | Kylix | 3.125 | 4.125 | 5.125 |", text)
        self.assertIn("| ML-KEM-512 | liboqs | 14.000 | 14.125 | 15.125 |", text)
        self.assertIn("| ML-KEM-768 | Kylix | 23.125 | 24.125 | 25.125 |", text)
        self.assertIn("| ML-KEM-1024 | Kylix | 43.125 | 44.125 | 45.125 |", text)
        self.assertIn("| ML-KEM-1024 | 5 | 44.000 / 54.000 |", text)
        for algorithm in algorithms:
            self.assertEqual(text.count(f"| {algorithm} |"), 7)
        with self.assertRaises(ValueError):
            bench.report(trials[:-1], "CPU")
        del trials[2]["ML-KEM-1024"]
        with self.assertRaises(ValueError):
            bench.report(trials, "CPU")

    def test_ties_and_losses_do_not_count_as_wins(self):
        trial = {a: bench.parse(json.dumps({"results": rows(1, a)}), a)
                 for a in bench.OPERATIONS}
        trial["ML-KEM-512"]["Kylix", "keygen"] = 11
        trial["ML-KEM-1024"]["Kylix", "decaps"] = 14
        trial["ML-DSA-87"]["Kylix", "sign"] = 12
        with redirect_stdout(StringIO()) as out:
            bench.report([trial] * 5, "CPU")
        kem, dsa = out.getvalue().split("### ML-DSA")
        self.assertIn("**7/9**", kem)
        self.assertIn("**8/9**", dsa)

    def test_signature_measurements_must_be_complete_and_family_specific(self):
        valid = rows(1, "ML-DSA-65")
        for bad in (valid[:-1], valid + [valid[0]],
                    valid[:-1] + [dict(valid[-1], operation="decaps")]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bench.parse(json.dumps({"results": bad}), "ML-DSA-65")

    def test_incomplete_or_invalid_trial(self):
        valid = rows(1)
        for bad in (valid[:3], valid[:-1], valid + [valid[0]],
                    [dict(valid[0], algorithm="ML-KEM-512")] + valid[1:]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bench.parse(json.dumps({"results": bad}), "ML-KEM-768")
        for value in (0, -1, None, True, "1", float("nan"), float("inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                bad = rows(1)[1:] + [dict(valid[0], mean_us=value)]
                bench.parse(json.dumps({"results": bad}), "ML-KEM-768")

    @patch("compare_external.subprocess.check_output")
    def test_cpu_model(self, run):
        with patch("compare_external.platform.system", return_value="Linux"):
            run.return_value = "Architecture: x86_64\nModel name:   AMD EPYC 9V45 96-Core Processor\n"
            self.assertEqual(bench.cpu_model(), "AMD EPYC 9V45 96-Core Processor")
            self.assertEqual(run.call_args.kwargs["env"]["LC_ALL"], "C")
        with patch("compare_external.platform.system", return_value="Darwin"):
            run.return_value = "Apple M2 Pro\n"
            self.assertEqual(bench.cpu_model(), "Apple M2 Pro")
            run.assert_called_with(["sysctl", "-n", "machdep.cpu.brand_string"], text=True)
            for error in (FileNotFoundError(), subprocess.CalledProcessError(1, "sysctl")):
                run.side_effect = error
                self.assertIn("unavailable", bench.cpu_model())
