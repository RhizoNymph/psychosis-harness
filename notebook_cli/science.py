from pathlib import Path

from .contract import require
from .schema import check, fields


def artifact_path(s, b):
    path = Path(b["path"])
    workspace = s.root.parent
    require(
        not path.is_absolute() and ".." not in path.parts and "\\" not in str(path),
        "Unsafe artifact path",
        "UNTRUSTED_PATH",
    )
    p = workspace
    for x in path.parts:
        p = p / x
        require(not p.is_symlink(), "Unsafe artifact symlink", "UNTRUSTED_PATH")
    require(not p.is_relative_to(s.root), "Artifact within notebook", "UNTRUSTED_PATH")
    require(p.is_file(), "Artifact missing", "INPUT_DRIFT")
    return p


def artifact(s, b, register=False):
    if not b.get("path"):
        require(
            b.get("uri")
            and (b.get("version") or b.get("sha256") or b.get("missing_reason")),
            "Remote evidence needs version or limitation",
        )
        if register:
            b["id"] = s.alloc("AST")
        return {"accessible": False, "verified": False, "reason": "Remote citation"}
    p = artifact_path(s, b)
    import hashlib

    with p.open("rb") as stream:
        h = hashlib.file_digest(stream, "sha256").hexdigest()
    require(
        b.get("sha256", h if register else "") == h, "Artifact changed", "INPUT_DRIFT"
    )
    if register:
        b.update(sha256=h, bytes=p.stat().st_size, id=s.alloc("AST"))
    return {"accessible": True, "verified": True, "digest": h}


STEP = fields(
    "name?, input_bindings{}, order! integer, action!, evidence_keys[], after[{}], operation! = inspect|analyze|replay|evaluate|manual, tool_ref?, parameters{}, inputs[], outputs[], check!, protocol_ref?, run_ref?"
)
CHECK = fields(
    "key!, metric!, unit!, role! = claim|diagnostic, comparison! = equal|absolute|range|greater-than|less-than|review, value?, other_metric?, absolute_tolerance? number, lower? number, upper? number, rationale!"
)
CHECK["value"]["type"] = "any"


def number(x):
    return type(x) in (int, float)


def recipe(r):
    p = r["reproduction"]
    ev = r.get("evidence", [])
    keys = {x["key"] for x in ev}
    require(len(keys) == len(ev), "Duplicate evidence key")
    if r["status"] == "supported":
        require(
            any(x["relation"] == "supports" for x in ev), "Supporting evidence required"
        )
    if r["classification"] == "reproduced":
        require(
            all(
                r.get(k)
                for k in [
                    "prior_art",
                    "target_location",
                    "assumptions",
                    "method",
                    "agreement",
                    "comparison",
                ]
            )
            and (r.get("tolerance") or r.get("tolerance_reason")),
            "Missing prior-work comparison",
        )
    if p["readiness"] != "ready":
        require(p.get("gaps"), "List actionable gaps")
        return
    check(p.get("criteria"), fields("success!, failure!, inconclusive!"))
    auto = p["execution"] == "automated"
    outputs = set()
    for k in ("required_tools", "experiments", "required_artifacts", "source_runs"):
        for x in p.get(k, []):
            require("@" in x, "Pin " + x)
    if auto:
        require(
            p.get("limits")
            and all(type(v) == int and v > 0 for v in p["limits"].values()),
            "Missing or invalid limits",
        )
    for n, step in enumerate(p.get("steps", []), 1):
        check(step, STEP)
        require(
            step["order"] == n
            and (step.get("evidence_keys") or step.get("after"))
            and set(step.get("evidence_keys", [])) <= keys
            and all(type(i) == int and 0 < i < n for i in step.get("after", [])),
            "Invalid step dependencies",
        )
        if auto:
            require(
                step["operation"] != "manual"
                and step.get("tool_ref") in p.get("required_tools", []),
                "Undeclared step tool",
            )
        for x in step.get("inputs", []):
            require(
                x in outputs or x in p.get("required_artifacts", []),
                "Unknown input " + x,
            )
        for x in step.get("outputs", []):
            require(x not in outputs, "Duplicate output")
            outputs.add(x)
    seen = set()
    units = {}
    claim = False
    for c in p.get("expected", []):
        check(c, CHECK)
        op = c["comparison"]
        v = c.get("value")
        other = c.get("other_metric")
        require(c["key"] not in seen, "Duplicate check")
        seen.add(c["key"])
        for metric in [c["metric"]] + ([other] if other else []):
            require(
                metric in outputs and units.setdefault(metric, c["unit"]) == c["unit"],
                "Unknown metric or incompatible unit",
            )
        if op == "absolute":
            require(
                number(v) and c.get("absolute_tolerance", -1) >= 0, "Invalid tolerance"
            )
        if op == "range":
            require(
                "lower" in c and "upper" in c and c["lower"] <= c["upper"],
                "Invalid bounds",
            )
        if op == "equal":
            require(type(v) in (int, float, bool, str), "Missing scalar")
        if op in ("greater-than", "less-than"):
            require(
                (number(v) and not other) or (other and v is None), "Invalid operands"
            )
        if op == "review":
            require(not auto, "Human review required")
        claim |= c["role"] == "claim"
    require(claim, "A claim check is required")


def evaluate(p, observations):
    rows = []
    state = set()
    for c in p["expected"]:
        key = c["metric"]
        obs = observations.get(key, {})
        x = obs.get("value")
        op = c["comparison"]
        other = observations.get(c.get("other_metric"), {})
        y = c.get("value", other.get("value"))
        unit = c["unit"]
        row = {
            "key": c["key"],
            "metric": key,
            "unit": unit,
            "role": c["role"],
            "expected": c,
            "outcome": "missing",
        }
        if x is not None:
            row.update(observed=x, outcome="invalid")
            if obs.get("unit") == unit and other.get("unit", unit) == unit:
                ok = None
                if op == "equal":
                    ok = type(x) == type(y) and x == y
                elif op == "range" and number(x):
                    ok = c["lower"] <= x <= c["upper"]
                elif number(x) and number(y) and op != "review":
                    row["delta"] = x - y
                    ok = {
                        "absolute": abs(x - y) <= c.get("absolute_tolerance", 0),
                        "greater-than": x > y,
                        "less-than": x < y,
                    }[op]
                if ok is not None:
                    row["outcome"] = "pass" if ok else "fail"
        if c["role"] == "claim":
            state.add(row["outcome"])
        rows.append(row)
    return (
        "inconclusive"
        if state - {"pass", "fail"}
        else "disagreed"
        if "fail" in state
        else "matched"
    ), rows
