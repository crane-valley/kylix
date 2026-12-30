from contextlib import redirect_stdout
import csv
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import compare_benchmarks as bench


CASE = "ML-DSA-44/sign"


def output(value, name=CASE):
    return f"test {name} ... bench: {value:,} ns/iter (+/- 56)\n"


def binaries(rev):
    return {name: bench.Binary(Path(rev, name), rev + name, name, Path(rev, "moved")) for name in bench.TARGETS}


class ComparisonTests(unittest.TestCase):
    def test_bencher_output(self):
        self.assertEqual(bench.parse("noise\n" + output(1234)), {CASE: 1234})
        for invalid in ("", output(0), output(2) * 2, output(10).replace("10", "1,0"),
                        output(2) + output(1).replace("ns/", "ms/"), output(2).replace("iter", "iteration")):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                bench.parse(invalid)
        self.assertEqual(bench.parse("", allow_empty=True), {})

    @patch("compare_benchmarks.subprocess.check_output")
    def test_locked_build_uses_cargo_artifacts(self, run):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            target = root / "target"
            target.mkdir()
            manifest = root / "moved" / "Cargo.toml"
            manifest.parent.mkdir()
            manifest.touch()
            records = [{"reason": "build-finished"}]
            for name in bench.TARGETS:
                (target / name).write_bytes(b"exe")
                (root / name).write_bytes(b"source")
                records.append({"reason": "compiler-artifact", "executable": str(target / name),
                                "manifest_path": str(manifest),
                                "target": {"kind": ["bench"], "src_path": str(root / name), "name": name}})
            run.return_value = "\n".join(map(json.dumps, records))
            built = bench.build(tmp, target)
            self.assertEqual(set(built), set(bench.TARGETS))
            self.assertEqual(built["ml_dsa"].path, target / "ml_dsa")
            self.assertEqual(built["ml_dsa"].cwd, manifest.parent)
            self.assertIn("--locked", run.call_args.args[0])
            self.assertIn("--no-run", run.call_args.args[0])
            self.assertEqual(run.call_args.kwargs["env"]["CARGO_TARGET_DIR"], str(target))
            for bad in (records[:-1], records + records[-1:],
                        records[:-1] + [dict(records[-1], executable=str(root / "ml_dsa"))]):
                run.return_value = "\n".join(map(json.dumps, bad))
                with self.assertRaisesRegex(ValueError, "Unexpected benchmark"):
                    bench.build(tmp, target)

    @patch("compare_benchmarks.subprocess.run")
    def test_alternating_screen_uses_isolated_baselines(self, run):
        run.side_effect = lambda args, **kw: subprocess.CompletedProcess(
            args, 0, output(100) if Path(args[0]).name == "ml_dsa" else "")
        suites = {rev: bench.Suite(rev, binaries(rev)) for rev in bench.REVISIONS}
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            pairs = bench.measure(tmp, suites, 4, ["ML-DSA"], filtered=True)
        calls = run.call_args_list
        self.assertTrue(all(c.kwargs["cwd"].name == "moved" for c in calls))
        self.assertEqual([c.kwargs["cwd"].parent.name for c in calls[::3]],
                         ["base", "candidate", "candidate", "base"] * 2)
        self.assertEqual(len({c.kwargs["env"]["CRITERION_HOME"] for c in calls}), 24)
        self.assertTrue(all("--bench" in c.args[0] and c.args[0][-1] == "ML-DSA" for c in calls))
        self.assertEqual(len(pairs), 4)
        self.assertEqual(suites["base"].targets, {CASE: "ml_dsa"})

    @patch("compare_benchmarks.subprocess.run")
    def test_failed_run_surfaces_exit_code_and_stdout_when_stderr_is_empty(self, run):
        run.return_value = subprocess.CompletedProcess([], 9, "failed to start", "")
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(
                RuntimeError, "exit 9.*failed to start"):
            bench.sample(tmp, "base", binaries("base")["ml_dsa"], bench.SHORT)

    @patch("compare_benchmarks.sample")
    def test_missing_inconsistent_and_duplicate_cases(self, sample):
        for outputs in [[""] * 3, [output(1), output(2), ""],
                        ([output(1), "", ""] * 2) + ["", output(2), ""]]:
            suites = {rev: bench.Suite(rev, binaries(rev)) for rev in bench.REVISIONS}
            sample.side_effect = outputs
            with self.subTest(outputs=outputs), self.assertRaises(ValueError):
                bench.measure(Path("tmp"), suites, 2, ["x"], filtered=True)

    @patch("compare_benchmarks.sample", return_value="")
    def test_unfiltered_run_requires_results_from_every_target(self, sample):
        suites = {rev: bench.Suite(rev, binaries(rev)) for rev in bench.REVISIONS}
        with self.assertRaisesRegex(ValueError, "No Criterion"):
            bench.measure(Path("tmp"), suites, 4, bench.SHORT)
        self.assertEqual(sample.call_count, 1)

    def test_pair_ratios_order_and_unmatched_cases(self):
        pairs = [
            {"base": {"x": 100, "old": 1}, "candidate": {"x": 90, "new": 2}},
            {"candidate": {"x": 600, "new": 3}, "base": {"x": 500, "old": 4}},
        ]
        summary, raw, results = StringIO(), StringIO(), StringIO()
        suites = {rev: bench.Suite(rev, binaries(rev), dict.fromkeys(pairs[0][rev], "ml_dsa"))
                  for rev in bench.REVISIONS}
        cases = bench.write_pairs(pairs, raw, suites)
        self.assertFalse(bench.report(summary, results, suites, cases, cases, {}, 10))
        self.assertIn("+5.00% | -10.00% to +20.00% | 1/2", summary.getvalue())
        self.assertIn("Inconclusive (budget)", summary.getvalue())
        self.assertIn("Added", summary.getvalue())
        self.assertIn("Removed", summary.getvalue())
        rows = list(csv.DictReader(StringIO(raw.getvalue())))
        self.assertEqual([r["first"] for r in rows if r["benchmark"] == "x"], ["base", "candidate"])
        self.assertTrue(all(not r["change_pct"] for r in rows if r["benchmark"] != "x"))
        self.assertEqual([r["status"] for r in csv.DictReader(StringIO(results.getvalue()))],
                         ["Added", "Removed", "Inconclusive (budget)"])
        with self.assertRaisesRegex(ValueError, "No matching"):
            bench.write_pairs([{"base": {"x": 1}, "candidate": {"y": 1}}], StringIO(), suites)

    @patch("compare_benchmarks.subprocess.check_output", return_value="wrong")
    def test_reject_wrong_revision(self, git):
        with patch.dict(os.environ, PAIRS="4", BASE_SHA="expected"):
            with self.assertRaisesRegex(ValueError, "Unexpected base"):
                bench.main()


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(tmp.name)
        self.env = dict(PAIRS="2", RECHECK_MINUTES="10", GITHUB_RUN_ATTEMPT="1", PLATFORM="arm64-macos", BASE_SHA="a", CANDIDATE_SHA="b",
                        BENCH_FILTER="^ML-DSA-44/sign$", FULL="true", RUNNER_TEMP=tmp.name,
                        GITHUB_STEP_SUMMARY="summary", GITHUB_OUTPUT="output",
                        RECHECK_ALL="false", GITHUB_RUN_ID="42")
        self.builds = {rev: binaries(rev) for rev in bench.REVISIONS}

    def run_workflow(self, screen, repeated, name=CASE):
        def sample(root, rev, binary, args, *, timeout=None):
            if timeout is not None:
                self.assertEqual(args, bench.OPTIONS + ["--exact", CASE])
                self.assertEqual(binary, self.builds[rev]["ml_dsa"])
                return output(100 if rev == "base" else repeated, name)
            self.assertEqual(args, [self.env["BENCH_FILTER"]])
            if binary != self.builds[rev]["ml_dsa"]:
                return ""
            return output(100 if rev == "base" else screen)

        with patch.dict(os.environ, self.env), redirect_stdout(StringIO()) as log, \
                patch.object(bench, "build", side_effect=lambda rev, root: self.builds[rev]), \
                patch.object(bench, "sample", side_effect=sample), \
                patch.object(bench, "cpu_model", return_value="test"), \
                patch.object(bench.platform, "platform", return_value="os"), \
                patch.object(bench.subprocess, "check_output", side_effect=[
                    self.env["BASE_SHA"], self.env["CANDIDATE_SHA"], "rustc"]):
            bench.main()
        self.assertEqual(len(Path("pairs.csv").read_text().splitlines()), 3)
        metadata = json.loads(Path("run.json").read_text())
        self.assertEqual(metadata["pairs"], 2)
        self.assertEqual(metadata["budget_seconds"], int(self.env["RECHECK_MINUTES"]) * 60)
        self.assertEqual(metadata["recheck_seed"], "42:" + self.env["GITHUB_RUN_ATTEMPT"])
        with open("results.csv", newline="") as raw:
            row, = csv.DictReader(raw)
        self.log = log.getvalue()
        self.assertEqual(row["advisory"] == "True", "::warning::" in self.log)
        self.assertEqual(row["advisory"] == "True", Path("output").exists())
        return row

    def test_repeated_doubling_alerts_on_only_the_current_platform(self):
        row = self.run_workflow(200, 200)
        self.assertEqual(row["status"], "Repeated slowdown")
        self.assertEqual(row["above"], "16")
        self.assertEqual(Path("output").read_text().strip(), "arm64-macos=true")
        self.assertIn("+100.00%", Path("summary").read_text(encoding="utf-8"))
        self.assertEqual(len(Path("blocks.csv").read_text().splitlines()), 25)

    def test_large_screen_change_alone_is_not_a_warning(self):
        row = self.run_workflow(255, 100)
        self.assertEqual(row["status"], "Inconclusive")
        self.assertEqual(row["advisory"], "False")

    def test_extended_budget_and_retry_seed(self):
        self.env.update(RECHECK_MINUTES="60", GITHUB_RUN_ATTEMPT="2")
        self.assertEqual(self.run_workflow(105, 105)["above"], "16")
        self.env["RECHECK_MINUTES"] = "0"
        with self.assertRaisesRegex(ValueError, "budget"):
            self.run_workflow(105, 105)

    @patch("benchmark_recheck.estimate", return_value=600.1)
    @patch("compare_benchmarks.estimate", return_value=600.1)
    def test_unchecked_doubling_emits_only_a_notice(self, report_cost, recheck_cost):
        row = self.run_workflow(201, 201)
        self.assertEqual(row["status"], "Inconclusive (budget)")
        self.assertEqual(row["advisory"], "False")
        self.assertIn("::notice::ML-DSA-44/sign needs manual review", self.log)
        summary = Path("summary").read_text(encoding="utf-8")
        self.assertIn("estimated 601 s", summary)
        self.assertIn("select 60 minutes", summary)
        self.assertNotIn("focused filter", summary)
        self.env["RECHECK_MINUTES"] = "60"
        Path("summary").write_text("")
        self.assertEqual(self.run_workflow(201, 201)["status"], "Repeated slowdown")

    @patch("benchmark_recheck.estimate", return_value=3600.1)
    @patch("compare_benchmarks.estimate", return_value=3600.1)
    def test_too_slow_for_either_budget(self, report_cost, recheck_cost):
        row = self.run_workflow(250, 250)
        self.assertEqual(row["status"], "Inconclusive (budget)")
        summary = Path("summary").read_text(encoding="utf-8")
        self.assertIn("estimated 3601 s", summary)
        self.assertIn("Measure separately", summary)
        self.assertNotIn("select 60 minutes", summary)
        self.assertNotIn("focused filter", summary)

    def test_competing_cases_get_conditional_budget_advice(self):
        times = {"one": 100, "two": 200}
        suites = {r: bench.Suite(r, binaries(r), dict.fromkeys(times, "ml_dsa")) for r in bench.REVISIONS}
        cases = {k: bench.Screen(v, v * 2, (2,)) for k, v in times.items()}
        for minutes, fallback in [(10, "select 60 minutes"), (60, "Measure separately")]:
            summary = StringIO()
            self.assertFalse(bench.report(summary, StringIO(), suites, cases, cases, {}, minutes))
            self.assertIn("If other cases took time", summary.getvalue())
            self.assertIn(fallback, summary.getvalue())

    def test_unchanged_executable_takes_precedence_over_source_changes(self):
        b = self.builds["base"]["ml_dsa"]
        self.builds["candidate"]["ml_dsa"] = bench.Binary(Path("new"), b.digest, "edited", b.cwd)
        self.assertEqual(self.run_workflow(200, 200)["status"], "Control signal")

    def test_quiet_screen_skips_recheck(self):
        row = self.run_workflow(102, 200)
        self.assertEqual(row["status"], "Screen only")
        self.assertEqual(row["recheck_pct"], "")
        self.assertEqual(len(Path("blocks.csv").read_text().splitlines()), 1)

    def test_manual_recheck_can_expose_screen_misses(self):
        self.env["RECHECK_ALL"] = "true"
        row = self.run_workflow(100, 125)
        self.assertEqual(row["status"], "Recheck only")
        self.assertEqual(row["advisory"], "False")

    def test_identical_revision_or_binary_suppresses_alerts(self):
        self.env["CANDIDATE_SHA"] = self.env["BASE_SHA"]
        self.assertEqual(self.run_workflow(200, 200)["status"], "Control signal")
        self.env["CANDIDATE_SHA"] = "b"
        self.builds["candidate"] = self.builds["base"]
        self.assertEqual(self.run_workflow(200, 200)["status"], "Control signal")

    def test_changed_benchmark_source_needs_review(self):
        self.builds["candidate"]["ml_dsa"] = bench.Binary(Path("new"), "new", "edited", Path("moved"))
        self.assertEqual(self.run_workflow(200, 200)["status"], "Check workload (signal)")

    def test_failed_recheck_keeps_screen_without_an_alert(self):
        with self.assertRaisesRegex(ValueError, "Expected only"):
            self.run_workflow(103, 200, "ML-DSA-65/sign")
        self.assertTrue(Path("pairs.csv").exists())
        summary = Path("summary").read_text(encoding="utf-8")
        self.assertIn("Recheck failed", summary)
        self.assertIn("arm64-macos", summary)
        self.assertIn("Base `a` → candidate `b`", summary)
        self.assertFalse(Path("output").exists())
