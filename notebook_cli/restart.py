"""A bounded restart view derived entirely from one committed Store."""

from collections import Counter
from heapq import nlargest

from .campaign import coverage
from .domain import OPEN
from .schema import STATUS
from .storage import pin

LIMIT = 3


def excerpt(text, width=120):
    if not isinstance(text, str):
        return "[see record]"
    return text if len(text) <= width else text[: width - 1] + "…"


def sample(count, items):
    return {"count": count, "omitted": count - len(items), "items": items}


def curated(s):
    state = s.resolve("STATE")
    base = state.get("as_of_transaction")
    saved = s.history["STATE"][-1]["transaction"]
    actions = state.get("next_actions", [])
    result = {
        "ref": pin(state),
        "saved": saved,
        "objective": excerpt(state["objective"]),
        "knowledge_summary": excerpt(state["knowledge_summary"]),
        "next_actions": sample(
            len(actions), [excerpt(a["action"]) for a in actions[:LIMIT]]
        ),
    }
    stale_pins = []
    for field in ("active_directions", "active_experiments", "important_findings"):
        refs = state.get(field, [])
        result[field] = sample(len(refs), refs[:LIMIT])
        for ref in refs:
            i, _, revision = ref.partition("@")
            if (
                revision
                and i in s.records
                and int(revision) != s.records[i]["revision"]
            ):
                stale_pins.append(ref)
    result["stale_pins"] = sample(len(stale_pins), stale_pins[:LIMIT])
    # STATE edits record the snapshot *before* the edit. Do not count the
    # commit that recorded the review itself as an intervening change.
    if base in s.transactions:
        since = len(s.transactions) - int(base[4:])
        stale = since > 0 and not (since == 1 and saved == s.snapshot)
        result.update(
            as_of_transaction=base,
            transactions_since=since,
            freshness="behind"
            if stale
            else "changed-pins"
            if stale_pins
            else "current",
            stale=stale or bool(stale_pins),
        )
    else:
        result.update(freshness="unknown" if base else "unversioned", stale=True)
    return result


def authored(s):
    # Actor strings are not proof of a human. Use the originating operation
    # to exclude auto-journaled mutations and worker events, even after reflow.
    entries = {
        e["id"]: (e, day["date"], week["revision"])
        for week in s.of("week")
        for day in week["days"]
        for e in day["entries"]
    }
    logs, actions, corrected = [], [], set()
    total = steps = 0
    for tx in reversed(s.transactions.values()):
        if tx["operation"] not in ("log add", "log correct"):
            continue
        e, date, revision = entries[tx["log_id"]]
        ref = f"{e['id']}@{revision}"
        total += 1
        if len(logs) < LIMIT:
            row = {
                "ref": ref,
                "date": date,
                "recorded_at": e["recorded_at"],
                "actor": excerpt(e["actor"], 48),
                "event": e["event"],
                "narrative": excerpt(e["narrative"]),
                "corrected": e["id"] in corrected,
            }
            if "corrects" in e:
                row["corrects"] = e["corrects"]
            logs.append(row)
        if e["id"] not in corrected:
            next_steps = e.get("next_steps", [])
            if not next_steps and e["event"] == "next":
                next_steps = [e["narrative"]]
            steps += len(next_steps)
            for step in next_steps[: LIMIT - len(actions)]:
                actions.append({"ref": ref, "action": excerpt(step)})
        if "corrects" in e:
            corrected.add(e["corrects"].split("@")[0])
    return sample(total, logs), sample(steps, actions)


def restart(s):
    def recent(rows):
        return nlargest(
            LIMIT,
            rows,
            key=lambda r: (int(s.history[r["id"]][-1]["transaction"][4:]), r["id"]),
        )

    def records(kind, statuses, field="status"):
        rows = [r for r in s.of(kind) if r[field] in statuses]
        items = []
        for r in recent(rows):
            item = {"ref": pin(r), "title": excerpt(r["title"], 72), field: r[field]}
            if kind == "finding":
                item["classification"] = r["classification"]
            items.append(item)
        return sample(len(rows), items)

    jobs = s.of("job")
    counts = Counter(j["status"] for j in jobs)
    attention = {}
    for status in STATUS["job"]:
        rows = recent(j for j in jobs if j["status"] == status)
        attention[status] = [pin(j) for j in rows]

    campaigns = s.of("campaign")
    totals = Counter(coverage([]))
    for campaign in campaigns:
        totals.update(coverage(campaign["cells"]))
    items = []
    for campaign in recent(campaigns):
        exp = campaign["experiment"]
        result = s.resolve(exp + ".results")
        items.append(
            {
                "ref": pin(campaign),
                "status": campaign["status"],
                "experiment": pin(s.resolve(exp)),
                "results": pin(result),
                "outcome": result["outcome"],
                "coverage": coverage(campaign["cells"]),
            }
        )
    logs, steps = authored(s)
    return {
        "snapshot": s.snapshot,
        "view": "historical" if "as-of" in s.f else "current",
        "curated": curated(s),
        "directions": {status: records("direction", (status,)) for status in OPEN},
        "active_experiments": records(
            "experiment", ("planned", "frozen", "running", "analyzing")
        ),
        "pending_reviews": records("proposal", ("pending",)),
        "unresolved": {
            "draft_findings": records("finding", ("draft",)),
            "pending_results": records("results", ("pending",), "outcome"),
            "draft_experiments": records("experiment", ("draft",)),
            "proposed_decisions": records("decision", ("proposed",)),
        },
        "recent_log": logs,
        "next_steps": steps,
        "jobs": {
            "count": len(jobs),
            "by_status": {status: counts[status] for status in STATUS["job"]},
            "recent_refs": attention,
        },
        "campaigns": dict(sample(len(campaigns), items), totals=dict(totals)),
        "drill_down": [
            f"research {cmd} --as-of {s.snapshot} --format toml"
            for cmd in (
                "show ID@REV",
                "list KIND",
                "log timeline",
                "job events JOB-ID",
                "campaign members CMP-ID@REV",
                "changes --since TXN-ID",
            )
        ],
    }
