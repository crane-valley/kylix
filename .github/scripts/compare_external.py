import json
import math
import os
import platform
from statistics import median
import subprocess
import sys


TRIALS = 5
ITERATIONS = 30_000
TOOLS = ("Kylix", "liboqs")
FAMILIES = {
    "ML-KEM": (("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"), ("keygen", "encaps", "decaps"), "speed_kem"),
    "ML-DSA": (("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"), ("keygen", "sign", "verify"), "speed_sig"),
}
OPERATIONS = {
    algorithm: operations
    for algorithms, operations, _ in FAMILIES.values()
    for algorithm in algorithms
}


def cpu_model():
    try:
        if platform.system() == "Darwin":
            model = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"], text=True
            ).strip()
        else:
            info = subprocess.check_output(["lscpu"], env=dict(os.environ, LC_ALL="C"), text=True)
            model = next((line.split(":", 1)[1].strip() for line in info.splitlines()
                          if line.startswith("Model name:")), "")
        if model:
            return " ".join(model.split())
    except (OSError, subprocess.CalledProcessError):
        pass
    return f"Model unavailable ({platform.machine()})"


def parse(text, algorithm):
    operations = OPERATIONS[algorithm]
    times = {}
    for row in json.loads(text)["results"]:
        key = row["tool"], row["operation"]
        if (row["algorithm"] != algorithm or key[0] not in TOOLS
                or key[1] not in operations or key in times):
            raise ValueError(f"Unexpected or duplicate measurement for {key}")
        value = row["mean_us"]
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise ValueError(f"Invalid mean time for {key}")
        times[key] = value
    missing = [(t, op) for t in TOOLS for op in operations if (t, op) not in times]
    if missing:
        raise ValueError(f"Missing {algorithm} measurements: {missing}")
    return times


def measure(binary):
    trials = []
    for i in range(TRIALS):
        trial = {}
        for algorithm in OPERATIONS:
            print(f"{algorithm} trial {i + 1}/{TRIALS}", file=sys.stderr, flush=True)
            command = [binary, "bench", "--compare", "--with", "liboqs", "-a",
                       algorithm.lower(), "-i", str(ITERATIONS), "--report", "json"]
            trial[algorithm] = parse(subprocess.check_output(command, text=True), algorithm)
        trials.append(trial)
    return trials


def report(trials, model):
    if len(trials) != TRIALS or any(t.keys() != OPERATIONS.keys() for t in trials):
        raise ValueError(f"Expected {TRIALS} complete trials")
    print(f"**CPU** `{model}`\n")
    for family, (algorithms, operations, tool_name) in FAMILIES.items():
        print(f"### {family}\n")
        report_family(trials, algorithms, operations, tool_name)


def report_family(trials, algorithms, operations, tool_name):
    medians = {
        (algorithm, tool, op): median(t[algorithm][tool, op] for t in trials)
        for algorithm in algorithms for tool in TOOLS for op in operations
    }
    wins = sum(
        medians[a, "Kylix", op] < medians[a, "liboqs", op]
        for a in algorithms for op in operations
    )
    print(f"Kylix had a lower median in **{wins}/{len(algorithms) * len(operations)}** comparisons.\n")
    print(f"Median of {TRIALS} trial means in µs per operation. Lower is faster. "
          f"Each trial uses {ITERATIONS:,} Kylix iterations per operation "
          f"and liboqs `{tool_name} -d 3` for each parameter set.\n")
    print("| Algorithm | Library | " + " | ".join(operations) + " |")
    print("|---|---|---:|---:|---:|")
    for algorithm in algorithms:
        for tool in TOOLS:
            cells = [f"{medians[algorithm, tool, op]:.3f}" for op in operations]
            print(f"| {algorithm} | {tool} | " + " | ".join(cells) + " |")

    print("\n<details>\n<summary>Trial means in µs (Kylix / liboqs)</summary>\n")
    print("| Algorithm | Trial | " + " | ".join(operations) + " |")
    print("|---|---:|---:|---:|---:|")
    for algorithm in algorithms:
        for i, trial in enumerate(trials, 1):
            times = trial[algorithm]
            cells = [" / ".join(f"{times[tool, op]:.3f}" for tool in TOOLS) for op in operations]
            print(f"| {algorithm} | {i} | " + " | ".join(cells) + " |")
    print("\n</details>\n")


if __name__ == "__main__":
    model = cpu_model()
    report(measure(sys.argv[1]), model)
