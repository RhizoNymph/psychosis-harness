"""Read and run only the original v1 fixture manifests."""

import csv
import math
import time

from .contract import Error, dump, require


def measurements(s, m):
    start = time.monotonic()
    values = {}
    steps = []
    code = 0
    for step in m["steps"]:
        tool = s.resolve(step["tool_ref"])
        name = tool["executable"]
        params = step.get("parameters", {})
        if name == "builtin:failure":
            raise Error("JOB_FAILED", "Verifier invariant failed")
        if name == "builtin:nonzero":
            code = 3
        require(
            code in tool.get("acceptable_exit_codes", [0]),
            "Unexpected exit",
            "JOB_FAILED",
        )
        if name == "builtin:window-means":
            if params.get("task") == "select":
                item = s.resolve(step["inputs"][0])
                require(item["bytes"] <= 8 * 1024**2, "Input too large", "JOB_FAILED")
                groups = {"fixation": {}, "templating": {}}
                with (s.root.parent / item["path"]).open() as f:
                    for row in csv.DictReader(f):
                        group = groups[row["condition"]]
                        key = row["replicate"]
                        value = float(row[params["column"]])
                        require(
                            key not in group and math.isfinite(value),
                            "Invalid replicate",
                            "JOB_FAILED",
                        )
                        group[key] = value
                for k, v in groups.items():
                    require(
                        len(v) == params[k + "_n"], "Incomplete coverage", "JOB_FAILED"
                    )
                values["window_rows"] = sum(map(len, groups.values()))
            elif params.get("task") == "means":
                for k, v in groups.items():
                    values[k + "_mean"] = math.fsum(v.values()) / len(v)
            else:
                raise Error("JOB_FAILED", "Unknown window task")
        else:
            require(
                step["outputs"] == ["row_count"],
                "Unsupported verifier metric",
                "JOB_FAILED",
            )
            values["row_count"] = len((1, 2, 3, 4))
            if m["inputs"]:
                item = s.resolve(m["inputs"][0])
                require(item["bytes"] <= 8 * 1024**2, "Input too large", "JOB_FAILED")
                with (s.root.parent / item["path"]).open() as f:
                    values["row_count"] = sum(1 for _ in csv.DictReader(f))
        steps.append(
            {
                "order": step["order"],
                "status": "succeeded",
                "inputs": step.get("inputs", []),
                "outputs": step["outputs"],
            }
        )
        require(
            time.monotonic() - start <= m["limits"].get("wall_seconds", 30),
            "Timeout",
            "JOB_FAILED",
        )
    require(
        len(dump(values).encode()) <= m["limits"].get("output_bytes", 65536),
        "Output limit",
        "JOB_FAILED",
    )
    return (
        {
            k: {
                "value": v,
                "unit": "rows"
                if k in ("row_count", "window_rows")
                else "divisions per population per 50 steps",
            }
            for k, v in values.items()
        },
        steps,
        code,
    )
