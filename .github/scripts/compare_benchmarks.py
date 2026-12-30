import csv
from dataclasses import dataclass, field
import hashlib
from io import StringIO
import json
from math import ceil
import os
from pathlib import Path
import platform
import random
import re
from statistics import median
import subprocess
import tempfile

from benchmark_recheck import (
    ADVISORY_RATIO, DEFAULT_MINUTES, EXTENDED_MINUTES, OPTIONS, SCREEN_RATIO, Screen,
    assess, estimate, recheck,
)
from compare_external import cpu_model


REVISIONS = ("base", "candidate")
TARGETS = ("ml_dsa", "ml_kem", "slh_dsa")
BENCH = ["cargo", "bench", "--locked", "-p", "kylix-bench", "--no-run",
         "--message-format=json-render-diagnostics"]
SHORT = ["--warm-up-time", "0.25", "--measurement-time", "1",
         "--sample-size", "20", "--nresamples", "10000"]
RESULT = re.compile(r"test ([A-Za-z0-9][A-Za-z0-9_./-]*)\s+\.\.\. bench:\s+([0-9]+|[0-9]{1,3}(?:,[0-9]{3})+) ns/iter(?:\s|$)")


@dataclass(frozen=True)
class Binary:
    path: Path
    digest: str
    source: str
    cwd: Path


@dataclass
class Suite:
    sha: str
    binaries: dict
    targets: dict = field(default_factory=dict)

    def binary(self, name):
        return self.binaries[self.targets[name]]

    def metadata(self):
        return {
            "sha": self.sha, "targets": self.targets,
            "binaries": {name: {"sha256": b.digest, "source_sha256": b.source}
                         for name, b in self.binaries.items()},
        }


def build(rev, target_dir):
    args = [arg for name in TARGETS for arg in ("--bench", name)]
    text = subprocess.check_output(
        BENCH + args, cwd=rev, env=dict(os.environ, CARGO_TARGET_DIR=str(target_dir)), text=True,
    )
    binaries = {}
    for line in text.splitlines():
        message = json.loads(line)
        if message["reason"] != "compiler-artifact" or not message.get("executable"):
            continue
        target = message["target"]
        if "bench" not in target["kind"]:
            continue
        name = target["name"]
        path = Path(message["executable"]).resolve(strict=True)
        source = Path(target["src_path"]).resolve(strict=True)
        cwd = Path(message["manifest_path"]).resolve(strict=True).parent
        checkout = Path(rev).resolve()
        if (name in binaries or not path.is_relative_to(target_dir.resolve())
                or not source.is_relative_to(checkout) or not cwd.is_relative_to(checkout)):
            raise ValueError(f"Unexpected benchmark artifact for {name}")
        binaries[name] = Binary(path, hashlib.sha256(path.read_bytes()).hexdigest(),
                                hashlib.sha256(source.read_bytes()).hexdigest(), cwd)
    if binaries.keys() != set(TARGETS):
        raise ValueError(f"Unexpected benchmark targets for {rev}: {sorted(binaries)}")
    return binaries


def parse(text, *, allow_empty=False):
    times = {}
    for line in text.splitlines():
        if "... bench:" not in line:
            continue
        match = RESULT.match(line)
        if not match:
            raise ValueError(f"Unexpected Criterion result: {line!r}")
        name, value = match.groups()
        ns = int(value.replace(",", ""))
        if name in times or ns <= 0:
            raise ValueError(f"Duplicate or invalid measurement for {name}")
        times[name] = ns
    if not times and not allow_empty:
        raise ValueError(f"No Criterion measurements. Check the benchmark filter. Output {text[-500:]!r}")
    return times


def sample(root, rev, binary, options, *, timeout=None):
    with tempfile.TemporaryDirectory(dir=root) as home:
        result = subprocess.run(
            [str(binary.path), "--bench", "--output-format", "bencher", "--noplot", *options],
            cwd=binary.cwd, env=dict(os.environ, CRITERION_HOME=home),
            capture_output=True, encoding="utf-8", errors="replace", timeout=timeout,
        )
        if result.returncode:
            raise RuntimeError(f"Criterion failed on {rev} ({binary.path.name}, exit {result.returncode}): "
                               f"{(result.stderr or result.stdout)[-2000:]!r}")
        return result.stdout


def measure(root, suites, count, options, *, filtered=False):
    pairs = []
    for i in range(count):
        pair = {}
        for rev in (REVISIONS if i % 2 == 0 else REVISIONS[::-1]):
            print(f"Pair {i + 1}/{count} - {rev}", flush=True)
            suite = suites[rev]
            runs, origin = {}, {}
            for target in TARGETS:
                text = sample(root, rev, suite.binaries[target], options)
                times = parse(text, allow_empty=filtered)
                if times.keys() & runs.keys():
                    raise ValueError("Duplicate case across benchmark targets")
                runs.update(times)
                origin.update(dict.fromkeys(times, target))
                for line in text.splitlines():
                    if RESULT.match(line):
                        print(line, flush=True)
            if not runs:
                raise ValueError("No Criterion measurements. Check the benchmark filter.")
            if i and origin != suite.targets:
                raise ValueError(f"Inconsistent benchmark names across {rev} runs")
            suite.targets = origin
            pair[rev] = runs
        pairs.append(pair)
    return pairs


def write_pairs(pairs, raw, suites):
    base, candidate = suites["base"], suites["candidate"]
    names = pairs[0]["base"].keys()
    other = pairs[0]["candidate"].keys()
    if not names & other:
        raise ValueError("No matching benchmark names between revisions")
    writer = csv.writer(raw)
    writer.writerow(["benchmark", "pair", "first", "base_sha", "candidate_sha",
                     "base_ns", "candidate_ns", "change_pct"])
    cases = {}
    for name in sorted(names | other):
        ratios = []
        for i, pair in enumerate(pairs, 1):
            a = pair["base"].get(name)
            b = pair["candidate"].get(name)
            delta = None
            if a and b:
                ratios.append(b / a)
                delta = 100 * (b / a - 1)
            writer.writerow([name, i, next(iter(pair)), base.sha, candidate.sha, a, b, delta])
        if ratios:
            before, after = (median(p[rev][name] for p in pairs) for rev in REVISIONS)
            a, b = base.binary(name), candidate.binary(name)
            cases[name] = Screen(
                before, after, tuple(ratios),
                control=base.sha == candidate.sha or a.digest == b.digest,
                changed=a.source != b.source or base.targets[name] != candidate.targets[name],
            )
    return cases


def targeted(root, suites, selected, seed, budget_seconds):
    def run(name, slot, timeout):
        rev = "base" if slot == "A" else "candidate"
        binary = suites[rev].binary(name)
        text = sample(root, rev, binary, OPTIONS + ["--exact", name], timeout=timeout)
        times = parse(text)
        if times.keys() != {name}:
            raise ValueError(f"Expected only {name} during recheck on {rev}, got {sorted(times)}")
        return times[name]

    with open("blocks.csv", "w", newline="") as raw:
        writer = csv.writer(raw)
        writer.writerow(["benchmark", "block", "order", "ns1", "ns2", "ns3", "ns4", "change_pct", "elapsed_s"])
        return recheck(selected, run, writer, random.Random(seed), budget_seconds=budget_seconds)


def pct(ratio):
    return 100 * (ratio - 1)


def report(summary, raw, suites, cases, selected, checks, minutes):
    base, candidate = suites["base"], suites["candidate"]
    writer = csv.writer(raw)
    writer.writerow(["benchmark", "status", "screen_pct", "recheck_pct", "low_pct", "high_pct",
                     "base_noise_pct", "candidate_noise_pct", "above", "advisory"])
    print("**The first pass is a screen.** A positive median alone cannot establish a regression. "
          "A repeated slowdown applies to these binaries on this runner. "
          "Neither a quiet screen nor an inconclusive result rules one out.\n", file=summary)
    print("Median times in ns/iter. Changes use paired ratios. Negative is faster.\n", file=summary)
    print("| Benchmark | Base | Candidate | Screen | Range | Faster pairs | Assessment |", file=summary)
    print("|---|---:|---:|---:|---:|---:|---|", file=summary)
    alert = False
    for name in sorted(base.targets.keys() | candidate.targets.keys()):
        if name not in cases:
            status = "Added" if name in candidate.targets else "Removed"
            print(f"| `{name}` | — | — | — | — | — | {status} |", file=summary)
            writer.writerow([name, status, *([None] * 7), False])
            continue
        screen = cases[name]
        ratios = screen.ratios
        evidence = checks.get(name)
        status, advisory = assess(screen, evidence, name in selected)
        if advisory:
            print(f"::warning::{name} median time at least doubled in both passes on this runner")
            alert = True
        elif (not screen.control and not screen.changed and screen.change >= ADVISORY_RATIO
              and evidence is None):
            print(f"::notice::{name} needs manual review. The screen time at least doubled, "
                  "but the recheck did not finish within budget. No slowdown confirmed.")
        stats = ([pct(evidence.change), pct(evidence.low), pct(evidence.high),
                  pct(evidence.base_noise), pct(evidence.candidate_noise), evidence.above]
                 if evidence else [None] * 6)
        writer.writerow([name, status, pct(screen.change), *stats, advisory])
        print(f"| `{name}` | {screen.base_ns:,.1f} | {screen.candidate_ns:,.1f} "
              f"| {pct(screen.change):+.2f}% "
              f"| {pct(min(ratios)):+.2f}% to {pct(max(ratios)):+.2f}% "
              f"| {sum(r < 1 for r in ratios)}/{len(ratios)} | {status} |", file=summary)

    print(f"\n### Same-runner recheck ({len(checks)}/{len(selected)} completed)\n", file=summary)
    print("Screen increases of at least 3% trigger a short recheck. "
          "A repeated slowdown requires 15 of 16 fresh blocks above both 3% and typical "
          "same-binary variation. Identical revisions or executables are controls. "
          "A control or workload signal means the recheck passed the numerical threshold "
          "but the comparison needs manual review.\n", file=summary)
    if len(selected) != len(checks):
        print(f"The {minutes}-minute recheck budget did not cover every case. "
              "Estimates exclude process setup and sampling overruns.\n", file=summary)
        for name in sorted(selected.keys() - checks.keys()):
            seconds = ceil(estimate(selected[name]))
            if seconds > EXTENDED_MINUTES * 60:
                advice = "Measure separately. The estimate exceeds even the extended budget."
            else:
                advice = ("If this case needs more time, select 60 minutes for the manual recheck."
                          if minutes < EXTENDED_MINUTES else "Measure separately if 60 minutes is insufficient.")
                if seconds <= minutes * 60 and len(selected) > 1:
                    advice = "If other cases took time away from this one, use a focused filter. " + advice
            print(f"- `{name}` (estimated {seconds} s) — {advice}", file=summary)
        print(file=summary)
    if checks:
        print("ABBA and BAAB run in shuffled order. A/A and B/B compare each binary to itself. "
              "Median intervals use ranks 4–13 of 16 (97.9% nominal coverage for independent "
              "blocks). Blocks may be correlated.\n", file=summary)
        print("| Benchmark | Recheck | Median interval | A/A noise | B/B noise | Above both |", file=summary)
        print("|---|---:|---:|---:|---:|---:|", file=summary)
        for name, e in sorted(checks.items()):
            print(f"| `{name}` | {pct(e.change):+.2f}% | {pct(e.low):+.2f}% to {pct(e.high):+.2f}% "
                  f"| {pct(e.base_noise):.2f}% | {pct(e.candidate_noise):.2f}% | {e.above}/16 |",
                  file=summary)
    return alert


def main():
    count = int(os.environ["PAIRS"])
    if count not in (2, 4, 6, 12):
        raise ValueError("Choose 2, 4, 6 or 12 pairs")
    minutes = int(os.environ.get("RECHECK_MINUTES", DEFAULT_MINUTES))
    if minutes not in (DEFAULT_MINUTES, EXTENDED_MINUTES):
        raise ValueError("Choose a 10 or 60 minute recheck budget")
    seed = f"{os.environ.get('GITHUB_RUN_ID', 'local')}:{os.environ.get('GITHUB_RUN_ATTEMPT', '1')}"
    shas = []
    for rev in REVISIONS:
        actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=rev, text=True).strip()
        if actual != os.environ[rev.upper() + "_SHA"]:
            raise ValueError(f"Unexpected {rev} revision")
        shas.append(actual)
    full = os.environ["FULL"] == "true"
    options = [] if full else SHORT.copy()
    pattern = os.environ.get("BENCH_FILTER")
    if pattern:
        if pattern.startswith("-"):
            raise ValueError("The filter must be a Criterion regex, not a flag")
        options.append(pattern)
    force = os.environ.get("RECHECK_ALL") == "true"
    mode = "Criterion defaults" if full else "short samples"
    heading = (f"### Same-runner comparison - {os.environ['PLATFORM']} - {mode}\n\n"
               f"Base `{shas[0]}` → candidate `{shas[1]}` - {count} alternating pairs\n")
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp:
        root = Path(tmp).resolve()
        suites = {rev: Suite(sha, build(rev, root / rev)) for rev, sha in zip(REVISIONS, shas)}
        pairs = measure(root, suites, count, options, filtered=bool(pattern))
        raw_pairs = StringIO()
        cases = write_pairs(pairs, raw_pairs, suites)
        Path("pairs.csv").write_bytes(raw_pairs.getvalue().encode("utf-8"))
        selected = {k: v for k, v in cases.items() if force or v.change >= SCREEN_RATIO}
        metadata = {
            "platform": os.environ["PLATFORM"], "cpu": cpu_model(), "os": platform.platform(),
            "rustc": subprocess.check_output(["rustc", "-Vv"], text=True).strip(),
            "run_id": os.environ.get("GITHUB_RUN_ID"), "attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "pairs": count, "screen_ratio": SCREEN_RATIO,
            "screen_options": options, "recheck_options": OPTIONS, "recheck_all": force,
            "budget_seconds": minutes * 60, "recheck_seed": seed, "selected": sorted(selected),
            "revisions": {rev: suite.metadata() for rev, suite in suites.items()},
        }
        Path("run.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        try:
            checks = targeted(root, suites, selected, seed, minutes * 60)
        except (OSError, subprocess.SubprocessError, RuntimeError, ValueError):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
                print(heading, file=summary)
                print("### Recheck failed. No assessment issued.\n", file=summary)
                print("See the step log and partial measurements. Initial screen only.\n", file=summary)
                for name, screen in cases.items():
                    print(f"- `{name}` {pct(screen.change):+.2f}%", file=summary)
            raise
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary, \
            open("results.csv", "w", newline="") as raw:
        print(heading, file=summary)
        alert = report(summary, raw, suites, cases, selected, checks, minutes)
    if alert:
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print(f"{os.environ['PLATFORM']}=true", file=out)


if __name__ == "__main__":
    main()
