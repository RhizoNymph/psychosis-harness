from copy import deepcopy
from zoneinfo import ZoneInfo

from .contract import ALIASES, SPEC, Error, fingerprint, require
from .graph import LINKS, edges
from .journal import append
from .schema import EVENTS, STATUS, check, edit_schema, editable, writable
from .science import artifact, recipe
from .storage import pin

OPEN = ["proposed", "active", "blocked", "partially-resolved"]


def validate(s):
    # Check the complete post-transaction graph, including generated links.
    edges(s, True)
    dates = []
    nested_ids = set()
    for n, w in enumerate(sorted(s.of("week"), key=lambda x: x["week_number"]), 1):
        ds = w["days"]
        require(
            n == w["week_number"]
            and 1 <= len(ds) <= 7
            and w["start_date"] == ds[0]["date"]
            and w.get("end_date") == (ds[-1]["date"] if len(ds) == 7 else None),
            "Invalid week boundaries",
        )
        require(len(dates) == (n - 1) * 7, "Incomplete earlier week")
        for day in ds:
            require(
                day["entries"]
                and day["id"] not in nested_ids
                and (not dates or day["date"] > dates[-1]),
                "Invalid day order",
            )
            dates.append(day["date"])
            nested_ids.add(day["id"])
            for j, entry in enumerate(day["entries"], 1):
                require(
                    entry["id"] not in nested_ids
                    and j == entry["order"]
                    and entry["event"] in EVENTS,
                    "Invalid journal entry",
                )
                nested_ids.add(entry["id"])
    require(
        s.project.get("first_research_date") == (dates[0] if dates else None),
        "Incorrect first research date",
    )
    for r in s.of("artifacts"):
        for x in r.get("items", []):
            require(x["id"] not in nested_ids, "Duplicate artifact ID")
            nested_ids.add(x["id"])
    for r in s.records.values():
        k = r["kind"]
        if k in ALIASES["edit"] or k in ("decision", "tool", "results"):
            check(editable(r), edit_schema(k))
        require(
            r["schema_version"] == 1 and r["revision"] > 0 and r["title"].strip(),
            "Invalid record metadata",
        )
        if k in STATUS:
            require(
                r.get("execution_status", r.get("status")) in STATUS[k],
                "Invalid lifecycle",
            )
        if k == "direction":
            if r["status"] == "blocked":
                require(r.get("blockers"), "Missing blocker")
            if r["status"] == "superseded":
                require(r.get("superseded_by"), "Missing successor")
        if k == "finding":
            recipe(r)
            for evidence in r.get("evidence", []):
                exp = s.resolve(evidence["experiment"], "experiment")
                for ref in evidence.get("runs", []):
                    run = s.resolve(ref, "run")
                    require(
                        run["experiment"] == exp["id"],
                        "Evidence refers to an unrelated run",
                    )
                    if evidence["relation"] == "supports":
                        require(
                            run["status"] == "succeeded",
                            "Supporting run must have succeeded",
                        )
                for ref in evidence.get("artifacts", []):
                    require(
                        s.resolve(ref, "artifact")["owner_id"]
                        == exp["id"] + ".artifacts"
                        or ref
                        in s.records.get(exp["id"] + ".freeze", {})
                        .get("manifest", {})
                        .get("inputs", {})
                        or any(
                            ref in s.resolve(x).get("input_artifacts", [])
                            for x in evidence.get("runs", [])
                        ),
                        "Artifact belongs to another experiment",
                    )
            if r["reproduction"]["readiness"] == "ready":
                refs = {
                    ref for e in r.get("evidence", []) for ref in e.get("artifacts", [])
                }
                require(
                    set(r["reproduction"].get("required_artifacts", [])) <= refs,
                    "Recipe inputs must cite evidence",
                )
        if k == "experiment":
            require(
                r["directions"] and r["design_version"] > 0,
                "Direction and design version required",
            )
        if k == "source":
            require(
                any(r.get(x) for x in ("doi", "url", "locator", "repository")),
                "Source requires an identifier",
            )
        if k == "automation":
            t = r["trigger"]
            require(
                r["action"] in [x.split()[0] for x in SPEC["daemon"]["actions"]],
                "Unknown action",
            )
            require(
                t["kind"]
                in [
                    "event",
                    "calendar",
                    "interval",
                    "manual",
                    "research-week-complete",
                ],
                "Invalid trigger",
            )
            require(
                t.get("missed", "coalesce-latest")
                in ("skip", "coalesce-latest", "bounded-catch-up"),
                "Invalid missed policy",
            )
            if t.get("missed") == "bounded-catch-up":
                require(
                    0 < t.get("catch_up_limit", 0) <= 32,
                    "Require a catch-up cap of 1 to 32",
                )
            if r["action"] == "reproduce-finding":
                require(
                    "@" in r.get("target", "")
                    and r.get("inputs", {}).get("plan_digest"),
                    "Pin finding and plan digest",
                )
            if t["kind"] == "calendar":
                require(
                    t.get("at") and ZoneInfo(t["timezone"]),
                    "Calendar requires time and zone",
                )
            if t["kind"] == "interval":
                require(
                    t.get("seconds", 0) > 0 and t.get("anchor"),
                    "Interval requires seconds and anchor",
                )
            require(
                all(v > 0 for v in r["limits"].values()) and r["retry"]["attempts"] > 0,
                "Invalid budgets",
            )
        if k == "proposal":
            for row in r.get("proposed_changes", []):
                target = s.resolve(row["target"])
                require(
                    row["operation"] in ("set", "replace")
                    and target["kind"]
                    in (
                        "state",
                        "overview",
                        "principles",
                        "synthesis",
                        "direction",
                        "concept",
                    )
                    and row.get("field") in writable(target["kind"]),
                    "Unsupported proposal operation",
                )
                require(
                    row["target"] in r.get("base_revisions", {}),
                    "Missing proposal base",
                )


def create(s, k, b, slug=None):
    require(k in ALIASES["create"] + ["tool"], "Use a specialized command", "USAGE")
    require(not slug or k != "experiment", "Experiment has no slug", "USAGE")
    require(not slug or b.get("slug", slug) == slug, "Conflicting slug")
    slug = b.pop("slug", slug)
    if k == "experiment":
        e = b["experiment"]
        require(
            e.setdefault("status", "draft") in ("draft", "planned"),
            "Invalid initial status",
        )
        r = s.add(k, e)
        i = r["id"]
        folder = "experiments/" + i + "/"
        s.paths[i] = folder + "experiment.toml"
        b["results"] = {"outcome": "pending"}
        items = b.setdefault("artifacts", {}).setdefault("items", [])
        for x in items:
            artifact(s, x, True)
        for component in ["protocol", "artifacts", "results"]:
            body = b[component]
            body.setdefault("title", e["title"] + " — " + component)
            s.add(component, body, i + "." + component, folder + component + ".toml")
        return r
    if k == "tool":
        if "adapter" in b:
            from .execution import descriptor

            descriptor(s, b)
        require(slug, "Supply a tool slug", "USAGE")
        return s.add(
            k,
            dict(b, trust_state="untrusted"),
            "TOOL-" + slug,
            "tools/" + slug + ".toml",
        )
    if k in ("direction", "decision", "proposal", "finding"):
        default = {
            "direction": "proposed",
            "decision": "proposed",
            "proposal": "pending",
            "finding": "draft",
        }[k]
        require(
            b.setdefault("status", default) == default
            or k == "finding"
            and b["status"] in ["supported", "contested"]
            or k == "direction"
            and b["status"] in OPEN,
            "Invalid initial status",
        )
    if k == "finding":
        require(b["classification"] != "novel", "Novelty requires accepted review")
    if k == "decision":
        require(
            b.get("choices") and b.get("revisit_if"),
            "Supply choices and revisit conditions",
        )
    if k == "automation":
        require(not b.setdefault("enabled", False), "Register disabled")
    if k == "proposal":
        b["author"] = s.actor
        for i, n in b.get("base_revisions", {}).items():
            require(
                s.resolve(i)["revision"] == n, "Stale proposal", "REVISION_CONFLICT"
            )
    return s.add(k, b, slug=slug)


def edit(s, r, b, reviewed=False):
    k = r["kind"]
    i = r["id"]
    require(k in ALIASES["edit"], "Not editable", "ILLEGAL_TRANSITION")
    if (
        k in ("project", "state", "overview", "synthesis", "principles")
        and not reviewed
    ):
        s.operator()
    if k == "project":
        require(
            not s.of("week") or b["timezone"] == r["timezone"],
            "Calendar migration required",
        )
        ZoneInfo(b["timezone"])
    if k in ("experiment", "protocol"):
        require(
            i.split(".")[0] + ".freeze" not in s.records,
            "Frozen design",
            "ILLEGAL_TRANSITION",
        )
    if k == "proposal":
        require(
            r["status"] == "pending"
            and b.get("base_revisions") == r.get("base_revisions"),
            "Proposal bases locked",
        )
    if k == "automation":
        require(not r["enabled"], "Disable before editing")
    if k == "source":
        require(r["category"] == b["category"], "Cannot change source family")
        require(
            set(r.get("verified_parts", [])) <= set(b.get("verified_parts", [])),
            "Preserve verified observations",
        )
    if b == editable(r):
        return
    for key in editable(r):
        r.pop(key)
    r.update(b)
    if k == "finding":
        r.pop("review_refs", None)
    if k == "automation":
        r.pop("approval_ref", None)
    if k in ("state", "synthesis"):
        r.update(reviewed_by=s.actor, as_of_transaction=s.snapshot)


def transition(s, r, status):
    k = r["kind"]
    old = r.get("status")
    reason = s.f["reason"]
    require(
        k in ALIASES["transition"] and status in STATUS[k],
        "Invalid status",
        "INVALID_ARGUMENT",
    )
    if old == status:
        return
    allowed = False
    if k == "direction":
        allowed = (
            old in OPEN + ["inconclusive", "deprioritized"]
            or old in ["resolved", "abandoned"]
            and status == "active"
        )
        if status in ("resolved", "abandoned", "superseded") or old in (
            "resolved",
            "abandoned",
        ):
            r["closure_reason"] = reason
    if k == "decision":
        s.operator()
        allowed = old == "proposed" and status in ["accepted", "rejected"]
        r.update(
            decided_by=s.actor,
            decided_at=s.now,
            evidence=[pin(s.resolve(x)) for x in r.get("evidence", [])],
        )
    if k == "experiment":
        allowed = (
            (old, status)
            in [
                ("draft", "planned"),
                ("planned", "draft"),
                ("analyzing", "completed"),
                ("analyzing", "inconclusive"),
            ]
            or status == "abandoned"
            and old in ("draft", "planned", "frozen", "analyzing")
        )
        if status in ("completed", "inconclusive"):
            require(
                s.resolve(r["id"] + ".results")["outcome"] != "pending",
                "Results required",
            )
        require(
            not any(
                x["experiment"] == r["id"]
                and x["status"] in ("queued", "running", "unknown")
                for x in s.of("run")
            ),
            "Unsettled attempts",
        )
    if k == "finding":
        allowed = (
            status
            in {
                "draft": ["supported", "contested"],
                "supported": ["contested"],
                "contested": ["supported", "refuted"],
            }.get(old, [])
            or old in ["draft", "supported", "contested"]
            and status in ("withdrawn", "superseded")
        )
        if status == "superseded":
            require(r.get("superseded_by"), "Missing successor")
        if status in ("contested", "refuted"):
            require(
                any(x["relation"] == "contradicts" for x in r.get("evidence", [])),
                "Contradiction required",
            )
    require(
        allowed,
        "Cannot transition from " + str(old) + " to " + status,
        "ILLEGAL_TRANSITION",
    )
    r["status"] = status


def freeze(s, r):
    i = r["id"]
    p = s.resolve(i + ".protocol")
    a = s.resolve(i + ".artifacts")
    require(r["status"] == "planned", "Plan before freeze", "ILLEGAL_TRANSITION")
    require(
        p.get("procedure")
        and p.get("outcomes")
        and (p.get("seed_plan") or p.get("seeds"))
        and p.get("resource_limits"),
        "Incomplete protocol",
        "INCOMPLETE_PLAN",
    )
    require(
        all(type(v) == int and v > 0 for v in p["resource_limits"].values()),
        "Invalid limits",
    )
    if r["mode"] == "confirmatory":
        require(
            all(p.get(x) for x in ["heldout_ids", "evaluator_ref", "controls"])
            and "exclusions" in p
            and (p.get("sample_size") or p.get("precision_goal"))
            and r.get("independent_unit")
            and r.get("alternatives"),
            "Incomplete confirmation",
            "INCOMPLETE_PLAN",
        )
        for fr in s.of("freeze"):
            require(
                not set(fr["manifest"]["heldout_ids"]) & set(p["heldout_ids"]),
                "Holdout already reserved",
            )
    if r["mode"] == "reproduction":
        require(
            all(
                p.get(x)
                for x in ("target_claim", "target_location", "tolerance_reason")
            ),
            "Missing reproduction criteria",
        )
    inputs = {}
    for x in a.get("items", []):
        require(artifact(s, x)["verified"], "Unverified input", "INCOMPLETE_PLAN")
        inputs[pin(s.resolve(x["id"]))] = x["sha256"]
    for x in p.get("inputs", []):
        item = s.resolve(x, "artifact")
        require(artifact(s, item)["verified"], "Unverified input")
        inputs[pin(item)] = item["sha256"]
    docs = {}
    for x in [
        i,
        p["id"],
        a["id"],
        i + ".results",
        *r.get("prior_art", []),
        *p.get("implementation_refs", []),
    ] + ([p["evaluator_ref"]] if p.get("evaluator_ref") else []):
        doc = s.resolve(x)
        docs[pin(doc)] = s.history[doc["id"]][doc["revision"] - 1]["sha256"]
    m = {
        "documents": docs,
        "inputs": inputs,
        "parameters": p.get("parameters", {}),
        "limits": p["resource_limits"],
        "heldout_ids": p.get("heldout_ids", []),
        "seeds": p.get("seeds", []),
        "seed_plan": p.get("seed_plan", "Deterministic seeds"),
    }
    if "execution" in p:
        from .execution import bindings, blockers, file_budgets

        if r["mode"] == "confirmatory":
            require(
                all(
                    p.get(k)
                    for k in (
                        "population",
                        "inclusion_rules",
                        "missingness_policy",
                        "multiple_testing",
                        "contrasts",
                    )
                ),
                "Incomplete confirmation rules",
            )
        graph = bindings(s, p["execution"], p["resource_limits"])
        m.update(graph=graph, version=2)
        if s.f.get("dry-run"):
            s.preview["file_budgets"] = file_budgets(
                s, p["execution"]["steps"], graph["limits"], design=True
            )
        s.preview.update(
            graph=graph,
            design_digest=fingerprint(m),
            limits=graph["limits"],
            missing_controls=blockers(s, graph),
        )
    fr = s.add(
        "freeze",
        {
            "title": "Frozen " + r["title"],
            "experiment": pin(r),
            "protocol": pin(p),
            "artifacts": pin(a),
            "manifest": m,
            "transaction": s.tx,
            "plan_digest": fingerprint(m),
        },
        i + ".freeze",
        "experiments/" + i + "/freeze.toml",
    )
    r["status"] = "frozen"
    return {"freeze_ref": pin(fr), "plan_digest": fr["plan_digest"]}


def decision(s, title, reason, extra):
    return s.add(
        "decision",
        dict(
            title=title,
            status="accepted",
            context=s.cmd,
            trigger=s.f["reason"],
            choices=[{"option": title}],
            chosen=title,
            rationale=reason,
            decided_at=s.now,
            decided_by=s.actor,
            **extra,
        ),
    )


def mutation(s, a, b):
    c = s.cmd
    f = s.f
    slug = f.get("slug")
    result = {}
    ref = next(
        (a[k] for k in ("target", "parent", "from", "experiment", "source") if k in a),
        None,
    )
    r = s.resolve(ref) if ref else None
    if c in ("artifact register", "results record"):
        r = s.resolve(ref + (".artifacts" if c == "artifact register" else ".results"))
    if "expect-revision" in f:
        s.expect(r)
    if c in (
        "create",
        "tool register",
        "direction followup",
        "decision revisit",
        "proposal supersede",
    ):
        k = a.get("kind", c.split()[0])
        old = r
        r = create(s, k, b, slug)
        if k == "experiment":
            result.update(
                components=[
                    r["id"] + "." + x for x in ["protocol", "results", "artifacts"]
                ]
            )
        if k == "tool":
            result.update(trust_state=r["trust_state"])
        if c == "direction followup":
            old.setdefault("followups", []).append(r["id"])
            result.update(parent=ref, parent_revision=old["revision"] + 1)
        if c in ("decision revisit", "proposal supersede"):
            r.update(supersedes=pin(old))
            result.update(supersedes=pin(old))
            if k == "proposal":
                require(old["status"] == "pending", "Not pending")
                old.update(status="superseded")
    elif c == "edit":
        edit(s, r, b)
    elif c == "transition":
        result.update(previous=r.get("status"), status=a["status"])
        transition(s, r, a["status"])
    elif c in ("link", "unlink"):
        key = a["relation"]
        target = a["to"]
        s.resolve(target)
        require(
            key in LINKS.get(r["kind"], "").split(),
            "Relation not writable",
            "INVALID_REFERENCE",
        )
        require(ref + ".freeze" not in s.records, "Frozen design", "ILLEGAL_TRANSITION")
        if c == "link" and target not in r.get(key, []):
            r.setdefault(key, []).append(target)
        if c == "unlink" and target in r.get(key, []):
            r[key].remove(target)
        result.update(relation=key, target=target)
    elif c == "source verify":
        check({**editable(r), **b}, writable("source"))
        r.setdefault("inspections", []).append(deepcopy(b))
        for key, v in b.items():
            r[key] = (
                list(dict.fromkeys(r.get(key, []) + v)) if isinstance(v, list) else v
            )
        result.update(verified_parts=r["verified_parts"])
    elif c == "experiment freeze":
        result.update(freeze(s, r))
    elif c == "experiment fork":
        base = r["id"]
        e = deepcopy(editable(r))
        e.update(
            mode=f["mode"], derived_from=pin(r), design_version=r["design_version"] + 1
        )
        p = deepcopy(editable(s.resolve(base + ".protocol")))
        p.pop("heldout_ids", None)
        r = create(s, "experiment", {"experiment": e, "protocol": p})
        result.update(derived_from=e["derived_from"])
    elif c == "artifact register":
        require(
            ref + ".freeze" not in s.records
            or b["role"] in ("output", "report", "figure"),
            "Input set frozen",
            "ILLEGAL_TRANSITION",
        )
        artifact(s, b, True)
        if "id" not in b:
            b["id"] = s.alloc("AST")
        r.setdefault("items", []).append(b)
        result.update(id=b["id"], manifest_id=r["id"])
    elif c == "results record":
        e = s.resolve(ref)
        if (
            "selection" in b
            or "selection_digest" in b
            or any(
                s.resolve(x, "run").get("manifest", {}).get("version") == 2
                for x in b.get("runs", [])
            )
        ):
            from .drafts import review

            review(s, ref, b)
        if r["outcome"] != "pending":
            require(f.get("reason"), "Amending results requires --reason", "USAGE")
        require(
            e["status"]
            not in ("completed", "invalidated", "abandoned", "inconclusive"),
            "Experiment closed",
            "ILLEGAL_TRANSITION",
        )
        require(
            b["outcome"] != "pending"
            and (b.get("runs") or b.get("retrospective") and b.get("missing_fields")),
            "Terminal outcome and run references or retrospective gaps required",
        )
        for x in b.get("runs", []):
            run = s.resolve(x, "run")
            require(
                run["experiment"] == ref
                and run["status"] not in ("running", "queued", "unknown"),
                "Invalid attempt",
            )
            if run["status"] != "succeeded":
                require(
                    b["outcome"]
                    in (
                        "inconclusive",
                        "numerical-failure",
                        "implementation-error",
                        "invalid-design",
                    ),
                    "Failed execution is not evidence",
                )
        for m in b.get("measurements", []):
            require(
                ("value" in m) != ("missing_reason" in m),
                "Supply value or missing_reason",
            )
        for key in editable(r):
            if key != "title":
                r.pop(key)
        r.update(b)
        e.update(status="analyzing")
        result.update(outcome=b["outcome"])
    elif c == "state refresh":
        state = s.resolve("STATE")
        r = create(
            s,
            "proposal",
            {
                "title": "Review working brief",
                "base_revisions": {"STATE": state["revision"]},
                "summary": "Review changes through " + s.snapshot,
                "rationale": "Refresh the accepted brief",
                "proposed_changes": [],
            },
        )
        result.update(base_revisions=r["base_revisions"])
    elif c in ("proposal accept", "proposal reject"):
        s.operator()
        require(r["status"] == "pending", "Not pending", "ILLEGAL_TRANSITION")
        ids = []
        if c.endswith("accept"):
            origin = s.transactions[s.history[r["id"]][0]["transaction"]]
            require(
                origin["caller"] != s.uid
                or origin["operation"] in ("researchd", "state refresh"),
                "Self-review prohibited",
                "NOT_AUTHORIZED",
            )
            for i, n in r["base_revisions"].items():
                require(
                    s.resolve(i)["revision"] == n, "Stale proposal", "REVISION_CONFLICT"
                )
            for row in r.get("proposed_changes", []):
                target = s.resolve(row["target"])
                body = editable(target)
                body[row["field"]] = row["value"]
                check(body, writable(target["kind"]))
                edit(s, target, body, True)
                ids.append(target["id"])
        dec = decision(s, c, f["reason"], {"refs": [pin(r)]})
        r.update(
            status=c.split()[1] + "ed",
            reviewed_at=s.now,
            reviewer=s.actor,
            decision_ref=pin(dec),
        )
        result.update(decision_ref=pin(dec), changed_ids=ids)
    elif c.startswith("finding review"):
        s.operator()
        key = "finding" if c == "finding review" else "replication_ref"
        require(
            b[key] == pin(r) and b["evidence"], "Review must bind target and evidence"
        )
        if key == "replication_ref":
            require(
                r["execution_status"] not in ("queued", "running", "unknown"),
                "Review a terminal replication",
            )
            require(
                b["disposition"] in ["accept", "contest", "insufficient"]
                and b["independence"] in ["independent", "shared", "unverified"],
                "Invalid review",
            )
            if b["independence"] == "independent" and b["disposition"] == "accept":
                require(b.get("independence_group"), "Missing evidence group")
        else:
            require(
                b["disposition"] in ["accept", "contest", "request-changes"]
                and all("@" in x for x in b["evidence"]),
                "Pin review evidence",
            )
        r = decision(s, c, b.pop("rationale"), b)
        result.update(b)
    elif c == "finding classify":
        d = s.resolve(f["decision"], "decision")
        cl = a["class"]
        require(
            d.get("finding") == pin(r)
            and d.get("requested_classification") == cl
            and d.get("disposition") == "accept"
            and d["status"] == "accepted",
            "Matching review required",
            "APPROVAL_REQUIRED",
        )
        require(
            cl in ("candidate-novel", "novel", "unresolved", "reproduced"),
            "Invalid class",
        )
        if cl == "novel":
            require(
                all(
                    d.get("novelty_search", {}).get(k)
                    for k in [
                        "question",
                        "queries",
                        "collections",
                        "dates",
                        "closest_sources",
                        "differences",
                        "limits",
                    ]
                ),
                "Incomplete novelty search",
            )
        r.update(classification=cl)
        result.update(classification=cl)
        s.paths[ref] = (
            "findings/"
            + ("novel" if cl == "candidate-novel" else cl)
            + "/"
            + s.paths[ref].split("/")[-1]
        )
    else:
        raise Error("NOT_AUTHORIZED", "Unsupported operation")
    if (
        s.changed()
        and c not in ("tool register",)
        and r["kind"] not in ("automation", "proposal")
    ):
        append(
            s,
            {
                "event": "decision" if "decision" in c or "review" in c else "work",
                "narrative": c
                + " — "
                + r["title"]
                + " — "
                + r.get(
                    "question",
                    r.get("claim", r.get("outcome", r.get("status", r["id"]))),
                )
                + (" — " + f["reason"] if "reason" in f else ""),
                "refs": s.changed(),
            },
        )
    return dict({"id": r["id"], "path": s.paths[r["id"]]}, **result)
