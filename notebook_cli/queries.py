import tomllib
from collections import defaultdict

from .contract import Error, dump, fingerprint, require, valid
from .domain import OPEN, edit, validate
from .graph import differences, edges, entities, summary, traverse
from .journal import append
from .schema import ALIASES, STATUS, check, editable, writable
from .science import artifact
from .storage import pin, safe, write


def report(issues):
    return {
        "passed": not issues,
        "issues": issues,
        "checks": [
            {
                "name": "integrity",
                "outcome": "fail" if issues else "pass",
                "detail": f"{len(issues)} issues",
            }
        ],
    }


def inspect(s, a):
    issues = []
    drift = s.drift()
    for i, h in drift.items():
        issues.append(
            {
                "code": "INPUT_DRIFT",
                "location": s.paths[i],
                "message": "Unadopted change",
                "sha256": h,
            }
        )
    managed = set(s.paths.values())
    for p in s.root.rglob("*"):
        relative = p.relative_to(s.root)
        if p.is_file() and not p.is_symlink() and p.suffix == ".toml":
            if (
                relative.parts[0]
                not in (
                    "history",
                    "generated",
                    "schemas",
                    "templates",
                    "imports",
                    ".pending",
                )
                and str(relative) not in managed
            ):
                issues.append(
                    {
                        "code": "VALIDATION_FAILED",
                        "location": str(relative),
                        "message": "Untracked record",
                    }
                )
            if s.cmd == "validate":
                try:
                    data = tomllib.loads(p.read_text())
                    if not valid(data):
                        raise ValueError()
                except ValueError:
                    issues.append(
                        {
                            "code": "SCHEMA_VIOLATION",
                            "location": str(relative),
                            "message": "Invalid or nonfinite TOML",
                        }
                    )
        if p.is_symlink() or p.is_file() and p.suffix != ".toml":
            issues.append(
                {
                    "code": "UNTRUSTED_PATH",
                    "location": str(p.relative_to(s.root)),
                    "message": "Unexpected file",
                }
            )

    def test(fn, i):
        try:
            fn()
        except Error as e:
            issues.append({"code": e.info["code"], "location": i, "message": str(e)})

    test(lambda: validate(s), "project")
    if s.f.get("artifacts"):
        for r in s.of("artifacts"):
            for x in r.get("items", []):
                test(lambda x=x: artifact(s, x), x["id"])
    if s.cmd == "doctor" or s.cmd == "validate" and s.f.get("artifacts"):
        from .backend import reconcile

        for j in s.of("job"):
            if (
                j["status"] != "succeeded"
                or j.get("trigger_snapshot", {}).get("version") != 2
            ):
                continue
            try:
                receipt = reconcile(s, j)
                require(
                    receipt and fingerprint(receipt) == j["receipt_digest"],
                    "Missing or altered receipt",
                    "INPUT_DRIFT",
                )
            except (Error, OSError, KeyError, ValueError, TypeError, AttributeError):
                issues.append(
                    {
                        "code": "INPUT_DRIFT",
                        "location": j["id"],
                        "message": "Check sealed receipt and output hashes",
                    }
                )
    if s.cmd == "doctor":
        cache = safe(s.root, "generated/catalog.toml")
        if (
            not cache.exists()
            or tomllib.loads(cache.read_text()).get("snapshot") != s.snapshot
        ):
            issues.append(
                {
                    "code": "STALE_INDEX",
                    "location": "generated/catalog.toml",
                    "message": "Run research reindex",
                }
            )
        from .execution import blockers, descriptor
        from .jobs import supported

        for tool in s.of("tool"):
            if "adapter" in tool:
                test(lambda tool=tool: descriptor(s, tool), tool["id"])
                for reason in blockers(
                    s, {"profiles": [tool["adapter"]["profile_digest"]]}
                ):
                    issues.append(
                        {
                            "code": "LIMIT_UNSUPPORTED",
                            "location": tool["id"],
                            "message": reason,
                        }
                    )
            elif not supported(tool):
                issues.append(
                    {
                        "code": "LIMIT_UNSUPPORTED",
                        "location": tool["id"],
                        "message": "No local execution adapter",
                    }
                )
    if s.cmd == "synthesis check":
        for x in s.of("synthesis"):
            for step in x.get("transitions", []):
                if step["status"] == "supported" and not step.get("supporting"):
                    issues.append(
                        {
                            "code": "UNSUPPORTED",
                            "location": x["id"],
                            "message": "Transition lacks evidence",
                        }
                    )
                if step.get("contradicting"):
                    issues.append(
                        {
                            "code": "CONFLICT",
                            "location": x["id"],
                            "message": "Contradictory evidence",
                        }
                    )
        for e in edges(s):
            if (
                e["from"] in ("THEORY", "RIVALS", "CONFLICTS", "UNKNOWNS")
                and e.get("pin", s.resolve(e["to"])["revision"])
                != s.resolve(e["to"])["revision"]
            ):
                issues.append(
                    {
                        "code": "STALE",
                        "location": e["source_field"],
                        "message": "Premise has changed",
                    }
                )
    if s.cmd == "scan":
        h = fingerprint(issues)
        if s.f.get("adopt"):
            require(h == s.f["expect-digest"], "Scan changed", "PLAN_CHANGED")
            s.preview.update(digest=h)
            for i in drift:
                r = s.resolve(i)
                raw = (s.root / s.paths[i]).read_bytes()
                try:
                    new = tomllib.loads(raw.decode())
                except ValueError as exc:
                    raise Error(
                        "SCHEMA_VIOLATION", "Invalid external TOML", path=s.paths[i]
                    ) from exc
                require(
                    valid(new) and new.get("kind") == r["kind"],
                    "Invalid external record",
                )
                require(r["kind"] in ALIASES["edit"], "Immutable record")
                body = editable(new)
                check(body, writable(r["kind"]))
                require(
                    {k: v for k, v in new.items() if k not in body}
                    == {k: v for k, v in r.items() if k not in editable(r)},
                    "Managed field changed",
                )
                edit(s, r, body)
                s.adopt[i] = raw
            if drift:
                append(
                    s,
                    {"event": "work", "narrative": s.f["reason"], "refs": list(drift)},
                )
        return {"report": report(issues), "digest": h}
    if issues and s.cmd == "validate":
        raise Error(
            "VALIDATION_FAILED", "Notebook integrity check failed", issues=issues
        )
    return {"report": report(issues)}


def index(s):
    rows = edges(s)
    items = [summary(s, x) for x in entities(s)]
    if not s.f.get("dry-run"):
        for name, data in [
            ("catalog", {"items": items}),
            ("graph", {"edges": rows}),
            ("status", {"record_count": len(items)}),
        ]:
            write(
                safe(s.root, "generated/" + name + ".toml"),
                dump(dict(snapshot=s.snapshot, **data)).encode(),
            )
    return {"snapshot": s.snapshot, "record_count": len(items), "edge_count": len(rows)}


def changes(s, since):
    if not since:
        return list(s.transactions.values())
    keys = list(s.transactions)
    return list(s.transactions.values())[keys.index(since) + 1 :]


def identifiers(r):
    for k in ("doi", "url", "repository", "locator"):
        if k in r:
            yield (
                k,
                r[k]
                .casefold()
                .removeprefix("https://doi.org/")
                .removeprefix("doi:")
                .strip()
                .rstrip("/"),
            )


def replication_rows(s, r, pinned):
    rows = []
    counts = {}
    for x in reversed(s.of("replication")):
        i, n = x["finding"].split("@")
        if i != r["id"] or pinned and int(n) != r["revision"]:
            continue
        group = counts.setdefault(
            n, {"attempted": 0, "matched": 0, "disagreed": 0, "groups": set()}
        )
        group["attempted"] += 1
        if x["verdict"] in ("matched", "disagreed"):
            group[x["verdict"]] += 1
        reviews = [d for d in s.of("decision") if d.get("replication_ref") == pin(x)]
        review = reviews[-1] if reviews else {}
        ind = (
            review.get("independence", "unverified")
            if review.get("disposition") == "accept"
            else "unverified"
        )
        if (
            ind == "independent"
            and x["verdict"] == "matched"
            and x["method"] == "independent-implementation"
        ):
            group["groups"].add(review["independence_group"])
        if s.f.get("independent") and ind != "independent":
            continue
        if (
            s.f.get("verdict", x["verdict"]) != x["verdict"]
            or s.f.get("status", x["execution_status"]) != x["execution_status"]
        ):
            continue
        rows.append(
            dict(
                summary(s, x),
                finding=x["finding"],
                verdict=x["verdict"],
                execution_status=x["execution_status"],
                method=x["method"],
                independence=ind,
                stale=s.resolve(i)["revision"] != int(n),
            )
        )
    for group in counts.values():
        group["independent_matches"] = len(group.pop("groups"))
    return rows, counts


def query(s, a, env):
    c = s.cmd
    f = s.f
    if c == "evidence export":
        from .evidence import export

        return export(s, a["bundle"])
    if c in ("validate", "scan", "doctor", "synthesis check"):
        return inspect(s, a)
    if c == "tool capabilities":
        from .execution import capabilities

        return capabilities()
    if c in ("run outputs", "run diagnostics"):
        run = s.resolve(a["run"], "run")
        if c == "run outputs":
            return run.get("outputs", [])
        from .execution import file_limit_diagnostic

        job = s.resolve(run["job_id"])
        diagnostics = job.get("diagnostics", [])
        if "step" in f:
            diagnostics = [x for x in diagnostics if x.get("step") == f["step"]]
        tail = (
            "[diagnostic content redacted]"
            if any(sum(d.get("log_bytes", {}).values()) for d in diagnostics)
            else ""
        )
        return dict(
            tail=tail[: f.get("tail-bytes", 4096)],
            phase=job.get("phase", job["status"]),
            events=job.get("events", []),
            truncated=job.get("truncated", False),
            usage=job.get("usage", {}),
            diagnostics=[file_limit_diagnostic(row) for row in diagnostics],
            **({"failure": job["failure"]} if job.get("failure") else {}),
        )
    if c == "reindex":
        return index(s)
    r = s.resolve(a["target"]) if "target" in a else None
    if c == "show":
        if f.get("body-only"):
            return editable(r) if r["kind"] in ALIASES["edit"] else r
        result = {"record": r}
        if f.get("links"):
            result.update(
                links=[e for e in edges(s) if r["id"] in (e["from"], e["to"])]
            )
        if r["kind"] == "finding":
            rows, counts = replication_rows(s, r, True)
            result.update(
                independent_replications=counts.get(str(r["revision"]), {}).get(
                    "independent_matches", 0
                ),
                reviews=[
                    pin(d) for d in s.of("decision") if d.get("finding") == pin(r)
                ],
            )
        if r["kind"] == "decision":
            successors = [
                pin(x)
                for x in s.of("decision")
                if x.get("supersedes") == pin(r) and x["status"] == "accepted"
            ]
            if successors:
                result.update(superseded_by=successors)
        if r["kind"] == "log":
            result.update(
                corrections=[
                    x["id"] for x in entities(s) if x.get("corrects") == r["id"]
                ]
            )
        return result
    if c in ("list", "direction open"):
        k = a.get("kind", "direction")
        status = f.get("status")
        if status:
            require(
                status in STATUS.get(k, []), "Unsupported status", "INVALID_ARGUMENT"
            )
        rows = []
        for key, kind in [
            ("experiment", "experiment"),
            ("run", "run"),
            ("campaign", "campaign"),
        ]:
            if key in f:
                s.resolve(f[key], kind)
        for x in s.of(k):
            if "run" in f and f["run"] not in x["run_refs"]:
                continue
            if (
                "experiment" in f
                and x.get("experiment", x.get("trigger_snapshot", {}).get("experiment"))
                != f["experiment"]
            ):
                continue
            if "campaign" in f and x.get("campaign") != f["campaign"]:
                continue
            rows.append(summary(s, x))
        return sorted(
            [
                x
                for x in rows
                if (
                    x.get("status") == status
                    if status
                    else k != "direction" or f.get("all") or x["status"] in OPEN
                )
            ],
            key=lambda x: x["id"],
        )
    if c == "history":
        return s.history[r.get("owner_id", r["id"])][::-1]
    if c == "changes":
        return changes(s, f["since"])
    if c == "restart":
        from .restart import restart

        return restart(s)
    if c == "brief":
        state = s.resolve("STATE")
        return {
            "record": state,
            "execution": execution_summary(s),
            "changes": changes(s, state.get("as_of_transaction")),
            "next_actions": state.get("next_actions", []),
            "active_directions": [
                pin(x) for x in s.of("direction") if x["status"] in OPEN
            ],
        }
    if c in ("graph", "path", "direction tree"):
        return traverse(s, a)
    if c in ("backlinks", "concept uses"):
        return [
            e
            for e in edges(s)
            if e["to"] == r["id"]
            and ("@" not in a["target"] or e.get("pin") == r["revision"])
        ]
    if c in ("diff", "experiment compare", "run compare"):
        left, right = (s.resolve(a[k]) for k in ("left", "right"))
        diff = differences(left, right)
        if c == "diff":
            require(left["id"] == right["id"], "Different records", "INVALID_REFERENCE")
            return {"diff": {"entries": diff}}
        if c == "run compare" and left.get("manifest", {}).get("version") == 2:

            def hashes(r):
                return {x["name"]: x["sha256"] for x in r.get("outputs", [])}

            def metrics(r):
                return {
                    x["metric"]: [x["unit"], x.get("value", x.get("missing_reason"))]
                    for x in r.get("observations", [])
                }

            comparable = (
                left["status"] == right["status"] == "succeeded"
                and left["freeze_ref"] == right["freeze_ref"]
                and left.get("unit_key") == right.get("unit_key")
            )
            return {
                "comparison": {
                    "comparable": comparable,
                    "byte_equal": comparable and hashes(left) == hashes(right),
                    "metric_agreement": comparable and metrics(left) == metrics(right),
                    "differences": diff,
                    "limitations": []
                    if comparable
                    else ["Different units, freezes or incomplete attempts"],
                }
            }
        if c == "experiment compare":
            for key in ("protocol", "artifacts", "results"):

                def component(x, key=key):
                    tx = s.history[x["id"]][x["revision"] - 1]["transaction"]
                    row = next(
                        v
                        for v in reversed(s.history[x["id"] + "." + key])
                        if v["transaction"] <= tx
                    )
                    return tomllib.loads(s.image(row).decode())

                diff += differences(component(left), component(right), key + ".")
        return {
            "comparison": {"comparable": True, "differences": diff, "limitations": []}
        }
    if c == "search":
        q = a["query"].casefold()
        hits = []
        for x in entities(s):
            if "kind" in f and x["kind"] != f["kind"]:
                continue
            text = dump(x)
            offset = text.casefold().find(q)
            if offset < 0:
                continue
            rank = (
                0
                if q == x["id"].casefold()
                else 1
                if q in [v.casefold() for v in [x["title"], *x.get("aliases", [])]]
                else 2
                if q in x["title"].casefold()
                else 3
            )
            hits.append(
                (
                    rank,
                    x["id"],
                    dict(
                        summary(s, x), snippet=text[max(offset - 40, 0) : offset + 80]
                    ),
                )
            )
        return [v for _, _, v in sorted(hits)]
    if c in ("source lookup", "source duplicates"):
        groups = defaultdict(list)
        out = []
        for x in s.of("source"):
            for key, v in [("id", x["id"].casefold()), *identifiers(x)]:
                groups[(key, v)].append(x["id"])
                if a and a["identifier"].casefold().removeprefix(
                    "https://doi.org/"
                ).removeprefix("doi:").rstrip("/") in (
                    v,
                    v + "@" + x.get("commit", x.get("version", "")),
                ):
                    out.append(dict(summary(s, x), matched_by=key))
                    break
        return (
            out
            if a
            else [
                {"ids": ids, "matched_by": k}
                for (k, v), ids in groups.items()
                if len(ids) > 1
            ]
        )
    if c == "artifact verify":
        return dict(id=r["id"], **artifact(s, r))
    if c == "finding reproduction":
        return {
            "finding": pin(r),
            "recipe": r["reproduction"],
            "gaps": r["reproduction"].get("gaps", []),
        }
    if c in ("finding evidence", "finding replications"):
        rows, counts = replication_rows(s, r, "@" in a["target"])
        if c == "finding replications":
            env.update(counts_by_revision=counts)
            return rows
        return {
            "evidence": [
                x
                for x in r.get("evidence", [])
                if f.get("relation", x["relation"]) == x["relation"]
            ],
            "replications": rows,
            "gaps": r["reproduction"].get("gaps", []),
        }
    if c == "finding replication":
        result = {"record": r}
        if "compare" in f:
            x = s.resolve(f["compare"], "replication")
            same = x["plan_digest"] == r["plan_digest"]
            result.update(
                comparison={
                    "comparable": same,
                    "differences": differences(
                        {v["key"]: v for v in r["comparisons"]},
                        {v["key"]: v for v in x["comparisons"]},
                    ),
                    "limitations": [] if same else ["Different plans"],
                }
            )
        return result
    if c == "automation explain":
        return {"record": r, "dependencies": r.get("depends_on", [])}
    if c in ("gaps", "conflicts", "stale"):
        rows = []
        for x in s.records.values():
            reasons = []
            if c == "gaps":
                if x["kind"] == "direction" and not x.get("findings"):
                    reasons.append("No linked findings")
                reasons += x.get("reproduction", {}).get("gaps", [])
                if (
                    x["kind"] == "run"
                    and x["status"] == "succeeded"
                    and not x.get("receipt")
                ):
                    reasons.append("Legacy run lacks a sealed output receipt")
                if x["kind"] == "job" and x["status"] in (
                    "blocked",
                    "failed",
                    "unknown",
                    "interrupted",
                ):
                    reasons.append("Inspect job events for " + x["status"] + " work")
                if x["kind"] == "campaign":
                    from .campaign import coverage

                    missing = coverage(x["cells"])["missing"]
                    if missing:
                        reasons.append(f"{missing} cells lack a usable selection")
            if c == "conflicts" and (
                x.get("status") == "contested"
                or x.get("verdict") == "disagreed"
                or x.get("contradictions")
            ):
                reasons.append("Disputed evidence")
            if c == "stale" and (
                x.get("summary_stale")
                or any(
                    s.resolve(i)["revision"] != n
                    for i, n in x.get("base_revisions", {}).items()
                )
            ):
                reasons.append("Changed base")
            for reason in reasons:
                rows.append({"id": x["id"], "reason": reason, "refs": [x["id"]]})
        if c == "stale":
            for e in edges(s):
                if "pin" in e and s.resolve(e["to"])["revision"] != e["pin"]:
                    rows.append(
                        {
                            "id": e["from"],
                            "reason": "Changed premise",
                            "refs": [e["to"]],
                        }
                    )
        return rows
    raise Error("USAGE", "Unsupported query " + c)


def execution_summary(s):
    from .campaign import coverage

    return {
        "campaigns": [
            {"id": r["id"], "status": r["status"], "coverage": coverage(r["cells"])}
            for r in s.of("campaign")
        ],
        "blocked_jobs": [x["id"] for x in s.of("job") if x["status"] == "blocked"],
        "failed_attempts": [
            x["id"]
            for x in s.of("job")
            if x["status"] in ("failed", "unknown", "interrupted")
        ],
        "pending_reviews": [
            x["id"] for x in s.of("proposal") if x["status"] == "pending"
        ],
    }
