"""Benchmark scope through publication on disposable notebooks.

Run with .venv/bin/python tests/benchmark_execution.py [--cli] [--repeat 5].
CLI mode includes a fresh process for each command. Setup, compilation, and
independent checks of published results are outside the measured intervals.
"""

import argparse
import shlex
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path
from statistics import median
from time import perf_counter

from execution_demo import install
from test_runtime import Runtime, dump, supported

CASES = (
    "summary",
    "large-input",
    "dense-input",
    "large-output",
    "history",
    "paired",
    "paired-large",
    "quoted",
)


def cli_call(app, line, stdin=""):
    args = shlex.split(line)
    binary = args.pop(0) if args[0] == "researchd" else "research"
    proc = subprocess.run(
        [app / binary, *args, "--format", "toml"],
        input=stdin,
        text=True,
        capture_output=True,
        timeout=180,
        check=False,
    )
    if proc.returncode or proc.stderr:
        raise RuntimeError((line, proc.stdout, proc.stderr))
    return tomllib.loads(proc.stdout)


def design(case, name):
    if name == "paired-large":
        tool = Path("fixtures/paired-tool.toml")
        exp = Path("fixtures/paired-experiment.toml")
        descriptor = tomllib.loads(tool.read_text())
        design = tomllib.loads(exp.read_text())
        protocol = design["protocol"]
        execution = protocol["execution"]
        campaign = execution["campaign"]
        campaign["units"] = [{"key": f"u{i}", "seed": i} for i in range(1, 17)]
        campaign["budget"].update(
            max_cells=32, max_attempts=64, cpu_seconds=320, output_bytes=4194304
        )
        protocol["resource_limits"]["max_runs"] = descriptor["resource_limits"][
            "max_runs"
        ] = 64
        descriptor["adapter"]["inputs"] = [
            {
                "name": "sample",
                "path": "sample.csv",
                "media_type": "text/csv",
                "columns": ["value"],
                "required": True,
            }
        ]
        protocol["inputs"] = ["AST-000001@2"]
        execution["steps"][0].update(
            inputs=protocol["inputs"], input_bindings={"sample": protocol["inputs"][0]}
        )
        tool.write_text(dump(descriptor))
        exp.write_text(dump(design))
        case.setup_design("paired", sample="value\n" + "4\n" * 524288)
    elif name == "paired":
        case.setup_design("paired")
    elif name == "quoted":
        path = Path("fixtures/count-tool.toml")
        path.write_text(
            path.read_text().replace('["value"]', '["value", "description"]')
        )
        case.setup_design(
            "count", sample="value,description\n" + '4,"text, quoted"\n' * 131072
        )
        return 131073
    elif name in ("large-input", "dense-input"):
        rows, width = (131072, 63) if name == "large-input" else (524288, 1)
        case.setup_design("count", sample="value\n" + ("4" * width + "\n") * rows)
        return rows + 1
    elif name == "large-output":
        for kind in ("tool", "experiment"):
            path = Path(f"fixtures/summary-{kind}.toml")
            path.write_text(path.read_text().replace("= 65536", "= 4194304"))
        case.setup_design(
            variant=lambda src: src.replace(
                r'fprintf(f,"mean\n',
                r'fputs("mean\n",f);for(int i=0;i<262144;i++)fprintf(f,"',
            )
        )
    else:
        case.setup_design()
        if name == "history":
            for i in range(50):
                case.call(
                    "direction create --input -",
                    stdin=dump(
                        {"title": f"Test {i}", "question": "Why?", "hypothesis": "X"}
                    ),
                )
    return 4.0


def sample(name, installed=None):
    case = Runtime("test_summary")
    try:
        case.setUp()
        expected = design(case, name)
        if installed:
            app, policy = installed
            case.t.trust = policy / "trust.toml"
            shutil.copy2(case.runfile, policy / "research-runner.new")
            (policy / "research-runner.new").replace(policy / "research-runner")
            case.call = lambda *a, **kw: cli_call(app, *a, **kw)
        start = perf_counter()
        if name.startswith("paired"):
            plan = case.call(
                "campaign plan --input - --body-only", stdin=dump(case.spec)
            )
            Path("plan.toml").write_text(dump(plan))
            cmd = (
                "campaign submit --input plan.toml --request-id paired --expect-digest "
            )
            cmd += plan["plan_digest"]
            grant = case.approve(cmd, case.exp + ".freeze")
            job = case.call(cmd + " --approval " + grant)["result"]
        else:
            job = case.execute()
        queued = perf_counter()
        result = case.call("researchd --root research --once")["result"]
        finished = perf_counter()
        case.assertEqual(
            result["processed"],
            32 if name == "paired-large" else 4 if name == "paired" else 1,
        )
        if name.startswith("paired"):
            show = case.t.call("campaign show " + job["campaign_id"])["result"]
            case.assertEqual(
                show["coverage"]["complete_pairs"], 16 if name == "paired-large" else 2
            )
        else:
            run = case.t.call("show " + job["run_id"])["result"]["record"]
            case.assertEqual(run["observations"][0]["value"], expected)
            if name == "large-output":
                out = case.t.call("run outputs " + run["id"])["items"][0]
                case.assertEqual(
                    Path(out["path"]).read_bytes(), b"mean\n" + b"4.0\n" * 262144
                )
        return [
            (queued - start) * 1000,
            (finished - queued) * 1000,
            (finished - start) * 1000,
        ]
    finally:
        case.doCleanups()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", action="store_true")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--case", action="append", choices=CASES)
    args = parser.parse_args()
    if not supported():
        raise SystemExit("Native execution dependencies unavailable")
    with tempfile.TemporaryDirectory() as folder:
        installed = install(Path(folder)) if args.cli else None
        if installed:
            cli_call(installed[0], "version")
        print("Median ms       admission    worker     total")
        for name in args.case or CASES:
            rows = [sample(name, installed) for _ in range(args.repeat)]
            print(f"{name:14}", *(f"{median(v):9.1f}" for v in zip(*rows)), flush=True)
