from collections import deque

from .contract import REF, re, require
from .storage import nested

LINKS = {
    "direction": "followups alternatives findings prior_art related decision_refs",
    "source": "related_sources",
    "concept": "related prior_art",
    "experiment": "directions depends_on prior_art",
}
TARGETS = {
    "code_entry": "artifact",
    "artifact_ref": "artifact",
    "campaign": "campaign",
    "job_refs": "job",
    "followups": "direction",
    "directions": "direction",
    "findings": "finding",
    "prior_art": "source",
    "related_sources": "source",
    "decision_refs": "decision",
    "experiments": "experiment",
    "experiment": "experiment",
    "runs": "run",
    "run_refs": "run",
    "source_runs": "run",
    "required_artifacts": "artifact",
    "artifact_refs": "artifact",
    "required_tools": "tool",
    "tool_ref": "tool",
    "finding": "finding",
    "replication_ref": "replication",
    "concepts": "concept",
    "corrects": "log",
    "job_id": "job",
    "freeze_ref": "freeze",
    "replay_of": "run",
    "retry_of": "replication",
    "producer_run": "run",
    "decision_ref": "decision",
    "replication_refs": "replication",
    "policy_ref": "approval",
    "automation_ref": "automation",
    "approval_ref": "approval",
    "protocol_ref": "protocol",
    "run_ref": "run",
    "active_directions": "direction",
    "active_experiments": "experiment",
    "important_findings": "finding",
}
ANY = {
    "refs",
    "review_refs",
    "evidence",
    "supersedes",
    "superseded_by",
    "derived_from",
    "depends_on",
    "related",
    "alternatives",
    "inputs",
    "implementation_refs",
    "evaluator_ref",
    "artifacts",
    "target",
    "supporting",
    "contradicting",
    "conflicting_refs",
    "entry_points",
    "revokes",
    "input_refs",
    "output_artifacts",
    "input_artifacts",
}
ACYCLIC = {"followups", "superseded_by", "supersedes", "depends_on", "derived_from"}


def entities(s):
    for r in s.records.values():
        yield r
        for item, k in nested(r):
            yield s.resolve(item["id"])


def summary(s, r):
    d = {
        k: r[k]
        for k in (
            "id",
            "kind",
            "title",
            "revision",
            "status",
            "updated_at",
            "classification",
        )
        if k in r
    }
    if r["kind"] == "transaction":
        return {
            "id": r["id"],
            "kind": "transaction",
            "title": r["operation"],
            "revision": 1,
            "path": "history/transactions/" + r["id"] + ".toml",
        }
    d["path"] = s.paths[r.get("owner_id", r["id"])]
    if "execution_status" in r:
        d["status"] = r["execution_status"]
    return d


def links(r, d, path=""):
    for k, v in d.items():
        if k in (
            "extensions",
            "manifest",
            "receipt",
            "plan",
            "binding",
            "parameter_schema",
            "input_bindings",
            "trigger_snapshot",
            "parameters",
            "days",
            "proposed_changes",
            "base_revisions",
            "arguments",
            "environment",
        ):
            continue
        if k == "campaign" and isinstance(v, dict):
            continue
        if k == "items" and r["kind"] == "artifacts":
            continue
        if not isinstance(v, (dict, list)) and k not in TARGETS and k not in ANY:
            continue
        for j, x in enumerate(v if isinstance(v, list) else [v]):
            p = path + k + (f"[{j}]" if isinstance(v, list) else "")
            if isinstance(x, dict):
                yield from links(r, x, p + ".")
                continue
            if k not in TARGETS and k not in ANY:
                continue
            if k in ("alternatives", "related") and r["kind"] not in (
                "direction",
                "concept",
            ):
                continue
            if k in ("inputs", "target", "evaluator_ref", "implementation_refs") and (
                not isinstance(x, str) or not re.fullmatch(REF, x)
            ):
                continue
            if k == "evidence" and r["kind"] not in (
                "decision",
                "synthesis",
                "proposal",
            ):
                continue
            if (
                k == "followups"
                and r["kind"] != "direction"
                and not re.fullmatch(REF, x)
            ):
                continue
            require(
                isinstance(x, str) and re.fullmatch(REF, x),
                "Invalid reference in " + p,
                "INVALID_REFERENCE",
            )
            i, _, rev = x.partition("@")
            edge = {
                "from": r["id"],
                "relation": d.get("relation", k),
                "to": i,
                "source_field": p,
            }
            if rev:
                edge["pin"] = int(rev)
            yield edge, k, x


def edges(s, validate=False):
    rows = []
    groups = {}
    # The graph cannot change during this validation pass. Resolve each
    # target once per required kind, retaining revision pins in the key.
    resolved = set()
    for r in entities(s):
        seen = set()
        for edge, k, x in links(r, r):
            if validate:
                kind = TARGETS.get(k)
                if k in (
                    "related",
                    "alternatives",
                    "supersedes",
                    "superseded_by",
                    "depends_on",
                    "derived_from",
                ):
                    kind = r["kind"]
                if k == "artifacts":
                    kind = "artifacts" if r["kind"] == "freeze" else "artifact"
                if k == "followups" and r["kind"] != "direction":
                    kind = None
                if k == "concepts":
                    require("@" in x, "Pin concept definition revisions")
                if k == "retry_of" and r["kind"] == "run":
                    kind = "run"
                if (x, kind) not in resolved:
                    s.resolve(x, kind)
                    resolved.add((x, kind))
                if k in LINKS.get(r["kind"], "").split():
                    require((k, x) not in seen, "Duplicate edge")
                    seen.add((k, x))
                    require(edge["from"] != edge["to"], "Self link", "CYCLE")
                if k in ACYCLIC and (k != "followups" or r["kind"] == "direction"):
                    groups.setdefault(k, {}).setdefault(r["id"], []).append(edge["to"])
            rows.append(edge)
    for k, g in groups.items():
        check_cycles(k, g)
    return sorted(
        rows, key=lambda x: (x["from"], x["relation"], x["to"], x["source_field"])
    )


def traverse(s, a):
    tree = s.cmd == "direction tree"
    path = s.cmd == "path"
    relation = "followups" if tree else s.f.get("relation")
    rows = [e for e in edges(s) if not relation or e["relation"] == relation]
    direction = "out" if tree else s.f.get("direction", "both")
    depth = s.f.get("depth", 32 if tree else 2)
    if not a:
        return {
            "nodes": [summary(s, r) for r in entities(s)],
            "edges": rows,
            "truncated": False,
        }
    start = s.resolve(a.get("target", a.get("from")))["id"]
    goal = s.resolve(a["to"])["id"] if path else None
    queue = deque([([start], [])])
    seen = {start}
    out = []
    truncated = False
    while queue:
        ids, route = queue.popleft()
        i = ids[-1]
        if goal == i:
            return {
                "found": True,
                "nodes": [summary(s, s.resolve(x)) for x in ids],
                "edges": route,
            }
        for e in rows:
            if e["from"] == i and direction != "in":
                j = e["to"]
            elif e["to"] == i and direction != "out":
                j = e["from"]
            else:
                continue
            if not path and len(route) >= depth:
                if j not in seen:
                    truncated = True
                continue
            if e not in out:
                out.append(e)
            if j not in seen:
                seen.add(j)
                queue.append((ids + [j], route + [e]))
    if path:
        return {"found": False, "nodes": [], "edges": []}
    return {
        "nodes": [summary(s, s.resolve(x)) for x in sorted(seen)],
        "edges": out,
        "truncated": truncated,
    }


def differences(x, y, p=""):
    rows = []
    for k in sorted(x.keys() | y.keys()):
        if x.get(k) == y.get(k) and type(x.get(k)) == type(y.get(k)):
            continue
        if isinstance(x.get(k), dict) and isinstance(y.get(k), dict):
            rows.extend(differences(x[k], y[k], p + k + "."))
            continue
        row = {
            "field": p + k,
            "operation": "add" if k not in x else "remove" if k not in y else "replace",
        }
        if k in x:
            row["before"] = x[k]
        if k in y:
            row["after"] = y[k]
        rows.append(row)
    return rows


def check_cycles(k, g):
    visiting = set()
    done = set()

    def visit(i):
        if i in done:
            return
        require(i not in visiting, "Cycle in " + k, "CYCLE")
        visiting.add(i)
        for j in g.get(i, []):
            visit(j)
        visiting.remove(i)
        done.add(i)

    for i in g:
        visit(i)
