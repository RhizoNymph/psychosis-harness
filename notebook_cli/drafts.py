"""Derive reviewable measurements from pinned, sealed attempts."""

from .contract import fingerprint, require
from .science import artifact
from .storage import pin


def draft(s, experiment, selection):
    require(
        bool(selection.get("runs")) != bool(selection.get("campaign")),
        "Select runs or one campaign",
    )
    require(
        not selection.get("analysis_runs")
        and not selection.get("exclusions")
        and selection.get("coverage_policy", "complete") == "complete",
        "Only complete frozen coverage is supported",
    )
    runs = selection.get("runs", [])
    if "campaign" in selection:
        cmp = s.resolve(selection["campaign"], "campaign")
        require(
            pin(cmp) == selection["campaign"] and cmp["experiment"] == experiment,
            "Pin a campaign of this experiment",
        )
        runs = [x["selected_run"] for x in cmp["cells"] if "selected_run" in x]
        require(
            len(runs) == len(cmp["cells"]),
            "Incomplete campaign coverage",
            "INCOMPLETE_PLAN",
        )
    require(runs and len(set(runs)) == len(runs), "Duplicate run")
    results = s.resolve(experiment + ".results")
    fr = s.resolve(experiment + ".freeze")
    fields = []
    seen = set()
    units = {}
    gaps = []
    for ref in runs:
        r = s.resolve(ref, "run")
        require(
            pin(r) == ref
            and r["experiment"] == experiment
            and r["freeze_ref"] == pin(fr)
            and r["status"] == "succeeded",
            "Select pinned, successful runs from the same freeze",
        )
        require(
            r.get("receipt") and r.get("observations"),
            "Legacy or missing receipt",
            "INCOMPLETE_PLAN",
        )
        if r.get("campaign"):
            require("campaign" in selection, "Select the complete campaign")
        unit = r["unit_key"]
        condition = r["manifest"].get("cell", {}).get("condition", "")
        require((unit, condition) not in seen, "Duplicate analytical unit")
        seen.add((unit, condition))
        producers = {
            name: step["tool_ref"]
            for step in r["manifest"]["steps"]
            for name in step["outputs"]
        }
        for x in r["observations"]:
            ast = s.resolve(x["artifact_ref"], "artifact")
            require(
                ast.get("producer_run") == r["id"]
                and units.setdefault(x["metric"], x["unit"]) == x["unit"],
                "Mismatched provenance or units",
            )
            if "as-of" not in s.f:
                artifact(s, ast)
            row = {
                "name": x["metric"],
                "unit": x["unit"],
                "n": x["n"],
                "method": producers[x["metric"]],
                "run_refs": [ref],
                "artifact_refs": [x["artifact_ref"]],
                "locator": x["locator"],
                "unit_key": unit,
                "condition": condition or "single",
            }
            if "value" in x:
                row["value"] = x["value"]
            else:
                row["missing_reason"] = x["missing_reason"]
                gaps.append(ref + " missing " + x["metric"])
            fields.append(row)
    coverage = {
        "attempts": len(runs),
        "independent_units": len({x[0] for x in seen}),
        "measurements": len(fields),
        "missing": len(gaps),
    }
    h = fingerprint([fr["plan_digest"], results["revision"], selection, fields])
    body = {
        "outcome": "pending",
        "runs": runs,
        "selection": selection,
        "base_revision": results["revision"],
        "selection_digest": h,
        "coverage": coverage,
        "contributing_pins": runs,
        "measurements": fields,
    }
    return {
        "body": body,
        "base_revision": results["revision"],
        "selection_digest": h,
        "coverage": coverage,
        "gaps": gaps,
    }


def review(s, exp, b):
    require(
        b.get("interpretation") and b.get("selection"),
        "Review the selection and supply an interpretation",
    )
    expected = draft(s, exp, b["selection"])["body"]
    for key, value in expected.items():
        if key != "outcome":
            require(
                fingerprint(b.get(key)) == fingerprint(value),
                "Changed selection or measurement",
                "PLAN_CHANGED",
                field=key,
            )
