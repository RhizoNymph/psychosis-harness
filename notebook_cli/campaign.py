"""Finite paired designs. One reservation covers only its ordered member hashes."""

import re

from .contract import fingerprint, require
from .execution import NAME, exact, resolve, scope
from .jobs import authorization, cancel, reserve, reviewed
from .schema import SCHEMAS, check
from .storage import pin


def expand(s, spec):
    check(spec, SCHEMAS["payload/campaign"])
    exp = spec["experiment"]
    fr = s.resolve(exp + ".freeze", "freeze")
    graph = fr["manifest"]["graph"]
    require(
        pin(fr) == spec["freeze_ref"]
        and fingerprint(spec) == fingerprint(graph["execution"].get("campaign")),
        "Campaign differs from freeze",
        "PLAN_CHANGED",
    )
    conditions = spec["conditions"]
    units = spec["units"]
    tries = spec["max_attempts_per_cell"]
    require(
        spec["pairing"] == "by-unit" and spec["max_parallel"] == 1 and 1 <= tries <= 8,
        "Only sequential paired designs are supported",
    )
    require(
        len(conditions) == len(set(conditions)) >= 2
        and all(re.fullmatch(NAME, c) for c in conditions),
        "Invalid conditions",
    )
    require(
        len(units) == len({x["key"] for x in units}) == len({x["seed"] for x in units})
        and all(re.fullmatch(NAME, x["key"]) and x["seed"] >= 0 for x in units),
        "Duplicate or invalid units",
    )
    budget = spec["budget"]
    exact(budget, "max_cells max_attempts cpu_seconds output_bytes")
    count = len(units) * len(conditions)
    attempts = count * tries
    require(
        all(type(v) == int and v > 0 for v in budget.values())
        and 0 < count <= min(32, budget["max_cells"])
        and attempts <= min(graph["limits"].get("max_runs", 0), budget["max_attempts"]),
        "Excess campaign size",
        "LIMIT_UNSUPPORTED",
    )
    tool = s.resolve(graph["tools"][0])
    require(
        tool["adapter"]["seed_mode"] == "explicit", "Campaign requires explicit seeds"
    )
    cells = []
    members = []
    for u in units:
        for c in conditions:
            cell = {
                "key": fingerprint([fr["plan_digest"], c, u["key"], 1, u["seed"]]),
                "unit_key": u["key"],
                "condition": c,
                "replicate": 1,
                "seed": u["seed"],
            }
            # Every cell uses the same freeze, inputs, limits and tool.
            # Resolve them once per expansion. Dispatch still rechecks each
            # member independently against the approved digest.
            if not members:
                m = resolve(s, tool, exp, {}, cell=cell)
            else:
                m = dict(members[0], cell=cell, unit_key=cell["unit_key"])
            cells.append(
                dict(
                    cell,
                    member_digest=fingerprint(m),
                    parameters=m["parameters"],
                    limits=m["limits"],
                    dependencies=[],
                )
            )
            members.append(m)
    limits = members[0]["limits"]
    cost = {k: limits[k] * attempts for k in ("cpu_seconds", "output_bytes")}
    require(
        all(cost[k] <= budget[k] for k in cost),
        "Aggregate budget exceeded",
        "LIMIT_UNSUPPORTED",
    )
    plan = {
        "schema_version": 1,
        "source": spec,
        "freeze_digest": fr["plan_digest"],
        "tools": graph["tools"],
        "cells": cells,
        "dependencies": [],
        "budget": budget,
    }
    plan["plan_digest"] = fingerprint(plan)
    s.blockers[:] = list(dict.fromkeys(s.blockers))
    aggregate = dict(members[0], plan=plan, limits=budget)
    scope(
        s,
        fr,
        aggregate,
        {"campaign": spec},
        spec["title"],
        [x["member_digest"] for x in cells],
    )
    s.preview.update(
        plan_digest=plan["plan_digest"],
        reservation=dict(cost, attempts=attempts),
        paths=[
            "campaigns/<CMP>.toml",
            "jobs/<JOB>.toml",
            "experiments/<EXP>/runs/<RUN>.toml",
        ],
    )
    return plan, members


def coverage(cells):
    units = {x["unit_key"] for x in cells}
    complete = sum(
        all(x.get("selected_run") for x in cells if x["unit_key"] == u) for u in units
    )
    counts = {
        k: sum(x["status"] == k for x in cells)
        for k in (
            "succeeded",
            "failed",
            "cancelled",
            "unknown",
            "blocked",
            "interrupted",
        )
    }
    return dict(
        counts,
        cells=len(cells),
        independent_units=len(units),
        complete_pairs=complete,
        usable_units=complete,
        missing=len(cells) - sum("selected_run" in x for x in cells),
        pending=sum(x["status"] in ("queued", "running") for x in cells),
        retried=sum(len(x["attempts"]) > 1 for x in cells),
        excluded=0,
    )


def release(s, r, cell, m, approval, parent=None):
    result = reserve(
        s, "run enqueue", m, s.resolve(m["tools"][0]), approval, {}, parent
    )
    j = s.resolve(result["job_id"])
    run = s.resolve(result["run_id"])
    j.update(
        occurrence_key=fingerprint(
            [s.uuid, r["id"], cell["key"], len(cell["attempts"])]
        ),
        campaign=r["id"],
        cell_key=cell["key"],
    )
    run.update(campaign=r["id"], cell_key=cell["key"])
    if parent:
        run["retry_of"] = parent["run_refs"][0]
    cell["attempts"].append(j["id"])
    cell["status"] = "queued"
    r["job_refs"].append(j["id"])
    return result


def authority(s, r):
    grant = s.resolve(r["policy_ref"], "approval")
    require(
        grant["action"] == "authorize"
        and reviewed(s, grant)
        and not any(x.get("revokes") == grant["id"] for x in s.of("approval")),
        "Campaign authority unavailable",
        "APPROVAL_REQUIRED",
    )
    require(
        "expires_at" not in grant or grant["expires_at"] > s.now,
        "Campaign grant expired",
        "APPROVAL_EXPIRED",
    )
    return grant


def verify_member(s, j):
    r = s.resolve(j["campaign"])
    grant = authority(s, r)
    idx = next(i for i, x in enumerate(r["cells"]) if x["key"] == j["cell_key"])
    cell = r["cells"][idx]
    m = j["trigger_snapshot"]
    require(
        j["id"] == cell["attempts"][-1]
        and grant["id"] == j["policy_ref"]
        and len(cell["attempts"]) <= r["plan"]["source"]["max_attempts_per_cell"],
        "Unreserved attempt",
        "PLAN_CHANGED",
    )
    expected = resolve(s, s.resolve(m["tools"][0]), r["experiment"], {}, cell=m["cell"])
    require(
        not s.blockers
        and fingerprint(m)
        == fingerprint(expected)
        == j["execution_digest"]
        == grant["member_digests"][idx],
        "Member changed",
        "PLAN_CHANGED",
    )


def refresh(s):
    for r in s.of("campaign"):
        for cell in r["cells"]:
            j = s.resolve(cell["attempts"][-1])
            cell["status"] = j["status"]
            if j["status"] == "succeeded" and "selected_run" not in cell:
                run = s.resolve(j["run_refs"][0])
                if all("value" in x for x in run["observations"]):
                    cell["selected_run"] = (
                        run["id"]
                        + "@"
                        + str(run["revision"] + int(run["id"] in s.changed()))
                    )
        r["usage"] = {
            key: sum(s.resolve(i).get("usage", {}).get(key, 0) for i in r["job_refs"])
            for key in ("cpu_seconds", "output_bytes")
        }
        if r["status"] in ("paused", "cancelled"):
            continue
        statuses = {x["status"] for x in r["cells"]}
        r["status"] = (
            "running"
            if "running" in statuses
            else "queued"
            if "queued" in statuses
            else "blocked"
            if statuses & {"blocked", "unknown"}
            else "completed"
        )


def retry(s, j):
    r = s.resolve(j["campaign"])
    grant = authority(s, r)
    cell = next(x for x in r["cells"] if x["key"] == j["cell_key"])
    require(
        r["status"] not in ("cancelled", "paused")
        and j["status"] == "interrupted"
        and j.get("retryable")
        and len(cell["attempts"]) < r["plan"]["source"]["max_attempts_per_cell"]
        and all(s.resolve(t)["idempotent"] for t in j["trigger_snapshot"]["tools"]),
        "No retryable reserved attempt",
        "ILLEGAL_TRANSITION",
    )
    verify_member(s, j)
    result = release(s, r, cell, j["trigger_snapshot"], grant, j)
    r.update(status="queued")
    return dict(result, parent_job=j["id"])


def command(s, a, b):
    c = s.cmd
    f = s.f
    if c in ("campaign plan", "campaign submit"):
        spec = b if c == "campaign plan" else b["source"]
        plan, members = expand(s, spec)
        if c == "campaign plan":
            if f.get("body-only"):
                return plan
            return {
                "plan": plan,
                "plan_digest": plan["plan_digest"],
                "coverage": {
                    "cells": len(members),
                    "independent_units": len(spec["units"]),
                    "planned_pairs": len(spec["units"]),
                    "conditions": spec["conditions"],
                    "missing_combinations": [],
                    "concurrency": 1,
                },
                "budget": dict(plan["budget"], reserved=s.preview["reservation"]),
                "file_budgets": s.preview["file_budgets"],
                "blockers": s.blockers,
            }
        require(
            fingerprint(plan) == fingerprint(b)
            and plan["plan_digest"] == f["expect-digest"],
            "Reviewed plan changed",
            "PLAN_CHANGED",
        )
        require(
            not any(x["freeze_ref"] == spec["freeze_ref"] for x in s.of("campaign")),
            "Freeze already reserved",
            "REQUEST_CONFLICT",
        )
        grant = authorization(s, s.preview["scope"], f.get("approval"))
        if not f.get("approval"):
            s.blockers.append("Specify a campaign approval")
        if f.get("dry-run"):
            return {}
        require(
            grant and not s.blockers,
            "Explicit reviewed campaign grant required",
            "APPROVAL_REQUIRED",
        )
        r = s.add(
            "campaign",
            {
                "title": spec["title"],
                "experiment": spec["experiment"],
                "freeze_ref": spec["freeze_ref"],
                "status": "queued",
                "plan_digest": plan["plan_digest"],
                "policy_ref": grant["id"],
                "plan": plan,
                "budget": plan["budget"],
                "usage": {},
                "dependencies": [],
                "cells": [],
                "job_refs": [],
            },
        )
        for row, m in zip(plan["cells"], members, strict=True):
            cell = dict(row, attempts=[])
            r["cells"].append(cell)
            release(s, r, cell, m, grant)
        return {
            "campaign_id": r["id"],
            "plan_digest": r["plan_digest"],
            "status": r["status"],
            "cell_count": len(members),
        }
    r = s.resolve(a["campaign"], "campaign")
    if c == "campaign show":
        return {
            "record": r,
            "coverage": coverage(r["cells"]),
            "budget": r["budget"],
            "blockers": [
                x["key"] for x in r["cells"] if x["status"] in ("blocked", "unknown")
            ],
            "next_actions": ["Review coverage before drafting results"],
        }
    if c == "campaign members":
        return [x for x in r["cells"] if f.get("status", x["status"]) == x["status"]]
    s.expect(r)
    require(
        r["status"] not in ("completed", "cancelled"),
        "Campaign is terminal",
        "ILLEGAL_TRANSITION",
    )
    cancelled = []
    if c == "campaign pause":
        r.update(status="paused")
    elif c == "campaign resume":
        require(
            r["status"] in ("paused", "blocked"),
            "Campaign not paused or blocked",
            "ILLEGAL_TRANSITION",
        )
        require(
            f.get("approval", r["policy_ref"]) == r["policy_ref"],
            "Different grant",
            "PLAN_CHANGED",
        )
        authority(s, r)
        for ref in r["job_refs"]:
            j = s.resolve(ref)
            if j["status"] in ("blocked", "queued"):
                verify_member(s, j)
                if j["status"] == "blocked":
                    j["status"] = "queued"
        r.update(status="queued")
    else:
        for i in r["job_refs"]:
            j = s.resolve(i)
            if j["status"] in ("running", "queued", "blocked"):
                cancel(s, j)
                cancelled.append(i)
        r["status"] = "cancelled"
    refresh(s)
    return {
        "id": r["id"],
        "status": r["status"],
        "remaining": coverage(r["cells"])["pending"],
        "cancel_requested": cancelled,
    }
