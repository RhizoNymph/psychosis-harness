import tomllib

from .contract import Error, digest, fingerprint, require
from .domain import decision
from .journal import append
from .science import artifact, evaluate
from .storage import lock, pin, safe

BUILTINS = (
    "builtin:verifier",
    "builtin:window-means",
    "builtin:failure",
    "builtin:nonzero",
)


def supported(tool):
    name = tool["executable"]
    return (
        name in BUILTINS
        and tool["executable_sha256"] == digest(name.encode())
        and not tool["network"]
        and not tool["arguments"]
        and tool["cwd"] == "."
        and not any(
            tool.get(k)
            for k in ("allowed_writes", "environment_keys", "code_artifacts")
        )
    )


def daemon_state(s):
    control = next(
        (x["control"] for x in reversed(s.transactions.values()) if "control" in x), {}
    )
    p = safe(s.root, "generated/heartbeat.toml")
    beat = tomllib.loads(p.read_text()) if p.exists() else {}
    online = False
    try:
        with lock(s.root / "jobs", lease=True):
            pass
    except Error:
        online = True
    return dict(
        online=online,
        paused=control.get("paused", False),
        enabled=s.project["daemon_enabled"],
        active_jobs=[j["id"] for j in s.of("job") if j["status"] == "running"],
        stop_requested=bool(
            online and beat.get("lease") and control.get("stop") == beat["lease"]
        ),
        draining=control.get("draining", False),
        **(beat if online else {}),
    )


def plan(s, target, experiment=None, settings=None, replay_of=None):
    settings = settings or {}
    finding = target["kind"] == "finding"
    if finding:
        p = target["reproduction"]
        tools = p.get("required_tools", [])
        inputs = p.get("required_artifacts", [])
        limits = p.get("limits", {})
        steps = p.get("steps", [])
        outputs = [x for step in steps for x in step.get("outputs", [])]
        s.preview.update(
            finding=pin(target),
            readiness=p["readiness"],
            criteria=p.get("criteria", {}),
            checks=p.get("expected", []),
            next_action="Review scope and authorize the check",
        )
        s.preview.update(
            inputs=inputs, limits=limits, tools=tools, steps=steps, outputs=outputs
        )
        if p["execution"] != "automated" or p["readiness"] != "ready":
            s.preview.update(
                next_action="Use research finding record-replication with a pinned finding"
            )
            s.blockers.extend(p.get("gaps", []) or ["Manual review required"])
            return None
        if any("adapter" in s.resolve(x, "tool") for x in tools):
            from .execution import resolve_claim

            return resolve_claim(s, target)
        purpose = p["scope"]
        context = {
            "finding": pin(target),
            "claim": target["claim"],
            "recipe": p,
            "evidence": target.get("evidence", []),
        }
    else:
        require(
            target["kind"] == "tool" and experiment,
            "Expected tool and frozen experiment",
            "INVALID_REFERENCE",
        )
        e = s.resolve(experiment, "experiment")
        i = e["id"]
        require(
            e["status"]
            in (
                ("completed", "inconclusive", "analyzing", "frozen")
                if replay_of
                else ("analyzing", "frozen", "running")
            ),
            "Not eligible for execution",
            "ILLEGAL_TRANSITION",
        )
        fr = s.resolve(i + ".freeze")
        m = fr["manifest"]
        if "graph" in m:
            from .execution import resolve

            return resolve(s, target, i, settings, replay_of)
        require(
            "adapter" not in target, "Bind the adapter before freeze", "INCOMPLETE_PLAN"
        )
        tools = [pin(target)]
        inputs = list(m["inputs"])
        limits = dict(m["limits"])
        parameters = m["parameters"]
        require(
            not settings.get("seed_refs")
            and settings.get("input_artifacts", inputs) == inputs
            and all(
                k in parameters and fingerprint(parameters[k]) == fingerprint(v)
                for k, v in settings.get("parameters", {}).items()
            ),
            "Selection outside freeze",
        )
        for k, v in settings.get("limits", {}).items():
            require(type(v) == int and 0 < v <= limits.get(k, 0), "Invalid budget")
            limits[k] = v
        purpose = target["purpose"]
        outputs = ["row_count"]
        steps = [
            {
                "order": 1,
                "operation": "evaluate",
                "action": purpose,
                "tool_ref": pin(target),
                "inputs": inputs,
                "outputs": outputs,
            }
        ]
        context = {
            "experiment": i,
            "freeze_ref": pin(fr),
            "freeze_digest": fr["plan_digest"],
            "parameters": parameters,
            "settings": settings,
        }
        if replay_of:
            context["replay_of"] = replay_of
    documents = {}
    dependencies = (
        p.get("experiments", []) + p.get("source_runs", [])
        if finding
        else [context["freeze_ref"]]
    )
    for x in [pin(target), *tools, *inputs, *dependencies]:
        r = s.resolve(x)
        owner = r.get("owner_id", r["id"])
        documents[x] = s.history[owner][r["revision"] - 1]["sha256"]
        if r["kind"] == "artifact":
            require(artifact(s, r)["verified"], "Local inputs required", "INPUT_DRIFT")
        if r["kind"] == "run":
            require(
                r["status"] == "succeeded",
                "Only successful runs can be replayed",
                "INCOMPLETE_PLAN",
            )
    for x in tools:
        tool = s.resolve(x, "tool")
        if not supported(tool):
            s.blockers.append("No reviewed built-in adapter for " + x)
        for k, v in tool.get("resource_limits", {}).items():
            require(type(v) == int and v > 0, "Invalid tool limits")
            limits = dict(limits)
            limits[k] = min(limits.get(k, v), v)
    if set(limits) - {"wall_seconds", "output_bytes", "max_runs"}:
        s.blockers.append("Unsupported resource limits")
    manifest = dict(
        version=1,
        documents=documents,
        steps=steps,
        inputs=inputs,
        tools=tools,
        outputs=outputs,
        limits=limits,
        **context,
    )
    pd = fingerprint(manifest)
    scope = {
        "target": target["id"],
        "target_revision": target["revision"],
        "scope": purpose,
        "allowed_inputs": inputs,
        "parameter_bounds": context.get("parameters", {}),
        "limits": limits,
        "max_uses": 1,
    }
    scope["policy_digest"] = fingerprint([s.uuid, pd, scope])
    s.preview.update(
        steps=steps,
        inputs=inputs,
        tools=tools,
        outputs=outputs,
        limits=limits,
        plan_digest=pd,
        policy_digest=scope["policy_digest"],
        scope=scope,
    )
    return manifest


def reviewed(s, scope):
    return scope["policy_digest"] in s.policy.get("policy_digests", [])


def authorization(s, scope, approval=None, job=None):
    permitted = []
    for x in s.of("approval"):
        if x["action"] != "authorize" or approval and approval != x["id"]:
            continue
        if any(x.get(k) != v for k, v in scope.items()) or not reviewed(s, scope):
            continue
        if any(a.get("revokes") == x["id"] for a in s.of("approval")):
            continue
        if "expires_at" in x and x["expires_at"] <= s.now:
            if approval and not s.f.get("dry-run"):
                raise Error("APPROVAL_EXPIRED", "Approval expired")
            continue
        used = sum(
            j.get("policy_ref") == x["id"] and j["id"] != job for j in s.of("job")
        )
        if used < x["max_uses"]:
            permitted.append(x)
    if len(permitted) != 1:
        s.blockers.append("Execution needs one matching operator approval")
        s.required.append(scope["target"] + "@" + str(scope["target_revision"]))
        if len(permitted) > 1 and not s.f.get("dry-run"):
            raise Error("APPROVAL_AMBIGUOUS", "Specify --approval")
        return None
    return permitted[0]


def event(s, j, status, message):
    j["status"] = status
    j.setdefault("events", []).append(
        {
            "job_id": j["id"],
            "phase": j.get("phase", status),
            "status": status,
            "recorded_at": s.now,
            "attempt": j["attempt_count"],
            "message": message,
        }
    )


def new_job(s, action, manifest, key, **extra):
    j = s.add(
        "job",
        dict(
            title=action,
            status="queued",
            action=action,
            occurrence_key=key,
            scheduled_at=s.now,
            attempt_count=0,
            trigger_snapshot=manifest,
            execution_digest=fingerprint(manifest),
            attempts=[],
            run_refs=[],
            replication_refs=[],
            **extra,
        ),
    )
    event(s, j, "queued", "Queued for worker")
    return j


def enqueue(s, a, b, parent=None):
    c = s.cmd
    f = s.f
    if c == "finding reproduce":
        target = s.resolve(a["target"], "finding")
        m = plan(s, target)
    else:
        replay_of = None
        if c == "run replay":
            run = s.resolve(a["run"])
            require(
                run["status"] == "succeeded",
                "Replay requires a completed run",
                "ILLEGAL_TRANSITION",
            )
            replay_of = pin(run)
            target = s.resolve(run["tool_ref"])
            experiment = run["experiment"]
            original = s.resolve(run["job_id"])["trigger_snapshot"]
            require(
                "settings" in original and run.get("freeze_ref"),
                "Missing historical replay pins",
                "INCOMPLETE_PLAN",
            )
            b = original["settings"]
        else:
            target = s.resolve(f["tool"], "tool")
            experiment = a["experiment"]
        m = plan(s, target, experiment, b, replay_of)
    s.preview.update(
        paths=[
            "jobs/<JOB>.toml",
            "replications/<FND>/<REP>.toml"
            if c == "finding reproduce"
            else "experiments/<EXP>/runs/<RUN>.toml",
        ]
    )
    if m is None:
        if f.get("dry-run"):
            return {}
        raise Error(
            "INCOMPLETE_PLAN",
            "Manual or incomplete recipe",
            "Inspect research finding reproduction.",
        )
    if c == "run enqueue" and "max_runs" in m["limits"]:
        require(
            sum(
                x["experiment"] == experiment and "replay_of" not in x
                for x in s.of("run")
            )
            < m["limits"]["max_runs"],
            "Run limit exhausted",
            "ILLEGAL_TRANSITION",
        )
    if m.get("version") == 2 and s.blockers and not f.get("dry-run"):
        raise Error(
            "LIMIT_UNSUPPORTED", s.blockers[0], "Review research tool capabilities."
        )
    if c == "run replay" and not f.get("approval"):
        s.blockers.append("Replay requires explicit approval")
    approval = authorization(s, s.preview["scope"], f.get("approval"))
    if f.get("dry-run"):
        return {}
    require(
        approval,
        "Execution requires approval",
        "APPROVAL_REQUIRED",
        recovery="Ask an operator to review the dry-run scope.",
    )
    require(
        not s.blockers,
        "Execution blocked by tool or budget policy",
        "LIMIT_UNSUPPORTED",
    )
    return reserve(s, c, m, target, approval, a, parent)


def reserve(s, c, m, target, approval, a, parent=None):
    j = new_job(
        s,
        c,
        m,
        fingerprint([s.uuid, s.tx]),
        policy_ref=approval["id"],
        unqualified="@" not in a.get("target", "@"),
    )
    if parent:
        j.update(parent_job=parent["id"])
    result = {
        "job_id": j["id"],
        "status": "queued",
        "plan_digest": j["execution_digest"],
    }
    if "finding" in m:
        i = s.alloc("REP")
        r = s.add(
            "replication",
            {
                "title": target["title"],
                "finding": m["finding"],
                "plan_digest": j["execution_digest"],
                "method": m["recipe"]["method"],
                "origin": "cli",
                "execution_status": "queued",
                "verdict": "pending",
                "actor": s.actor,
                "job_id": j["id"],
                "approval_ref": approval["id"],
                "manifest": m,
                "comparisons": [],
            },
            i,
            f"replications/{target['id']}/{i}.toml",
        )
        if parent:
            r["retry_of"] = parent["replication_refs"][0]
        j["replication_refs"] = [i]
        result.update(
            finding=m["finding"],
            replication_id=i,
            execution_status="queued",
            verdict="pending",
        )
    else:
        i = s.alloc("RUN")
        e = m["experiment"]
        r = s.add(
            "run",
            {
                "title": target["title"],
                "experiment": e,
                "freeze_ref": m["freeze_ref"],
                "attempt": 1 + sum(x["experiment"] == e for x in s.of("run")),
                "status": "queued",
                "job_id": j["id"],
                "tool_ref": pin(target),
                "parameters": m["parameters"],
                "resource_limits": m["limits"],
                "input_artifacts": m["inputs"],
                "argv": [target["executable"]],
                "environment": {},
            },
            i,
            f"experiments/{e}/runs/{i}.toml",
        )
        if parent:
            r["retry_of"] = parent["run_refs"][0]
        if m["version"] == 2:
            r.update(
                manifest=m,
                unit_key=m["unit_key"],
                plan_digest=fingerprint(m),
                phase="queued",
                argv=["program", *target["arguments"]],
            )
        j["run_refs"] = [i]
        result.update(run_id=i)
        if "replay_of" in m:
            r["replay_of"] = result["replay_of"] = m["replay_of"]
    return result


def approve(s, r, b):
    s.operator()
    require(
        b["target"] == r["id"] and b["target_revision"] == r["revision"],
        "Approval target changed",
        "PLAN_CHANGED",
    )
    if r["kind"] == "freeze" and "binding" in b:
        from .campaign import expand

        expand(s, b["binding"]["campaign"])
    elif r["kind"] == "tool" and "binding" in b:
        bind = b["binding"]
        plan(s, r, bind["experiment"], bind["settings"], bind.get("replay_of"))
    elif r["kind"] == "finding":
        plan(s, r)
    elif r["kind"] == "tool":
        for fr in s.of("freeze"):
            for replay_of in [None] + [
                pin(x)
                for x in s.of("run")
                if x["tool_ref"] == pin(r)
                and x["status"] == "succeeded"
                and x["freeze_ref"] == pin(fr)
            ]:
                try:
                    plan(s, r, fr["experiment"].split("@")[0], {}, replay_of)
                except Error:
                    continue
                if s.preview["policy_digest"] == b["policy_digest"]:
                    break
            if s.preview.get("policy_digest") == b["policy_digest"]:
                break
    scope = s.preview.get("scope")
    require(
        scope
        and fingerprint({k: v for k, v in b.items() if k != "expires_at"})
        == fingerprint(scope),
        "Scope differs from preview",
        "PLAN_CHANGED",
    )
    require(
        "expires_at" not in b or b["expires_at"] > s.now,
        "Expired approval",
        "APPROVAL_EXPIRED",
    )
    if not reviewed(s, b) and s.f.get("dry-run"):
        s.blockers.append("Review this digest in the external trust file")
    else:
        require(
            reviewed(s, b),
            "Policy digest absent from local trust store",
            "NOT_AUTHORIZED",
            recovery="Review the exact digest outside the notebook.",
        )
    require(
        not s.blockers or s.f.get("dry-run"),
        "Unsupported adapter or limits",
        "LIMIT_UNSUPPORTED",
    )
    x = s.add(
        "approval",
        dict(
            b,
            title="Authorize " + pin(r),
            action="authorize",
            approved_at=s.now,
            actor=s.actor,
            reason=s.f["reason"],
        ),
    )
    return {"id": x["id"], "target": r["id"], "policy_digest": b["policy_digest"]}


def record(s, r, b):
    p = r["reproduction"]
    require(
        p["readiness"] == "ready"
        and bool(b.get("performed_at")) != bool(b.get("performed_date"))
        and b["provenance"]
        and b["step_results"],
        "Incomplete external report",
    )
    observations = {}
    for row in b["observations"]:
        require(
            row.get("metric")
            and row.get("unit")
            and row.get("locator")
            and ("value" in row) != ("missing_reason" in row)
            and row["metric"] not in observations,
            "Invalid observation",
        )
        observations[row["metric"]] = row
    verdict, comparisons = evaluate(p, observations)
    if any(x["status"] != "succeeded" for x in b["step_results"]) or len(
        b["step_results"]
    ) != len(p["steps"]):
        verdict = "inconclusive"
    i = s.alloc("REP")
    m = {
        "finding": pin(r),
        "recipe": p,
        "claim": r["claim"],
        "evidence": r.get("evidence", []),
    }
    s.add(
        "replication",
        dict(
            title=r["title"],
            finding=pin(r),
            plan_digest=fingerprint(m),
            origin="external",
            execution_status="succeeded",
            actor=s.actor,
            manifest=m,
            comparisons=comparisons,
            verdict=verdict,
            **b,
        ),
        i,
        f"replications/{r['id']}/{i}.toml",
    )
    append(
        s,
        {
            "event": "observation",
            "narrative": "External check " + verdict,
            "refs": [pin(r), i],
        },
    )
    return {
        "id": i,
        "finding": pin(r),
        "execution_status": "succeeded",
        "verdict": verdict,
    }


def cancel(s, j):
    if j["status"] in ("queued", "blocked", "claimed", "retry-wait"):
        event(s, j, "cancelled", s.f["reason"])
        for i in j["run_refs"]:
            s.resolve(i).update(status="cancelled", finished_at=s.now)
        for i in j["replication_refs"]:
            s.resolve(i).update(
                execution_status="cancelled", verdict="inconclusive", ended_at=s.now
            )
    if j["status"] in ("running", "cancelled"):
        j["cancel_requested"] = True


def operation(s, a, b):
    c = s.cmd
    f = s.f
    if c in ("run enqueue", "run replay", "finding reproduce"):
        return enqueue(s, a, b)
    if c.startswith("daemon ") or c == "status":
        state = daemon_state(s)
        if c == "status":
            from .queries import execution_summary

            return {
                "execution": execution_summary(s),
                "snapshot": s.snapshot,
                "daemon": state,
                "active_directions": sum(
                    x["status"] == "active" for x in s.of("direction")
                ),
                "active_experiments": sum(
                    x["status"] in ["planned", "frozen", "running", "analyzing"]
                    for x in s.of("experiment")
                ),
                "queued": sum(x["status"] == "queued" for x in s.of("job")),
                "running": len(state["active_jobs"]),
                "warnings": [],
            }
        if c == "daemon stop" and state["online"]:
            s.txdata.update(
                control={
                    "paused": state["paused"],
                    "stop": state["lease"],
                    "draining": f.get("drain", False),
                }
            )
            state.update(stop_requested=True, draining=f.get("drain", False))
        if c in ("daemon pause", "daemon resume") and state["paused"] != (
            c == "daemon pause"
        ):
            state.update(paused=c == "daemon pause")
            s.txdata.update(control={"paused": state["paused"]})
        return state
    r = s.resolve(a["target"])
    i = r["id"]
    if "expect-revision" in f:
        s.expect(r)
    if c == "tool inspect" and "adapter" in r:
        from .execution import blockers, descriptor

        adapter = descriptor(s, r)
        reasons = blockers(s, {"profiles": [adapter["profile_digest"]]})
        return {
            "record": r,
            "digest": fingerprint(r),
            "trusted": not reasons
            and any(
                x["target"] == i
                and x["target_revision"] == r["revision"]
                and reviewed(s, x)
                and x["action"] == "authorize"
                and ("expires_at" not in x or x["expires_at"] > s.now)
                and not any(a.get("revokes") == x["id"] for a in s.of("approval"))
                for x in s.of("approval")
            ),
            "blockers": reasons,
            "profile_digest": adapter["profile_digest"],
            "code_digest": r["executable_sha256"],
        }
    if c == "tool inspect":
        trusted = supported(r) and any(
            x["target"] == i
            and x["target_revision"] == r["revision"]
            and x["action"] == "authorize"
            and reviewed(s, x)
            and ("expires_at" not in x or x["expires_at"] > s.now)
            and not any(a.get("revokes") == x["id"] for a in s.of("approval"))
            for x in s.of("approval")
        )
        return {
            "record": r,
            "digest": fingerprint(r),
            "trusted": trusted,
            "blockers": []
            if trusted
            else ["Scope-specific approval required"]
            if supported(r)
            else ["Unsupported adapter"],
        }
    if c == "approve":
        return approve(s, r, b)
    if c == "revoke":
        s.operator()
        require(
            r["action"] == "authorize"
            and not any(x.get("revokes") == i for x in s.of("approval")),
            "Invalid revocation",
        )
        x = s.add(
            "approval",
            {
                "title": "Revoke " + i,
                "action": "revoke",
                "revokes": i,
                "target": r["target"],
                "target_revision": r["target_revision"],
                "scope": r["scope"],
                "policy_digest": r["policy_digest"],
                "approved_at": s.now,
                "actor": s.actor,
                "reason": f["reason"],
            },
        )
        affected = []
        for j in s.of("job"):
            if j.get("policy_ref") == i and j["status"] in [
                "queued",
                "blocked",
                "running",
            ]:
                cancel(s, j)
                affected.append(j["id"])
        if s.of("campaign"):
            from .campaign import refresh

            refresh(s)
        return {"id": x["id"], "revokes": i, "affected_jobs": affected}
    if c == "finding record-replication":
        return record(s, r, b)
    if c.startswith("automation "):
        return automation(s, r, b)
    if c == "job events":
        return r.get("events", [])
    if c == "job cancel":
        cancel(s, r)
        if "campaign" in r:
            from .campaign import refresh

            refresh(s)
        return {
            "job_id": i,
            "status": r["status"],
            "cancel_requested": r.get("cancel_requested", False),
        }
    if c == "job retry" and "campaign" in r:
        from .campaign import retry

        return retry(s, r)
    if c == "job retry":
        require(
            r["status"] in ("failed", "cancelled", "interrupted"),
            "Unsafe retry",
            "ILLEGAL_TRANSITION",
        )
        m = r["trigger_snapshot"]
        if m.get("version") == 2:
            require(
                r.get("retryable")
                and all(s.resolve(ref)["idempotent"] for ref in m["tools"]),
                "No verified transient failure",
                "ILLEGAL_TRANSITION",
            )
        s.cmd = r["action"]
        f["tool"] = m["tools"][0]
        result = enqueue(
            s,
            {
                "target": m.get("finding"),
                "experiment": m.get("experiment"),
                "run": m.get("replay_of"),
            },
            m.get("settings", {}),
            r,
        )
        s.cmd = c
        return dict(result, parent_job=i)
    if c == "job resolve":
        s.operator()
        require(
            r["status"] == "unknown"
            and b["job_id"] == i
            and r["attempt_count"] == b["expected_attempt"]
            and b["evidence"],
            "Resolution needs evidence for current unknown attempt",
        )
        require(
            b["disposition"] in ("failed", "still-unknown"),
            "Completion or retry requires a verified receipt",
            "NOT_AUTHORIZED",
        )
        d = decision(s, c, b["rationale"], {"refs": [i], "evidence": b["evidence"]})
        event(
            s,
            r,
            "failed" if b["disposition"] == "failed" else "unknown",
            b["rationale"],
        )
        return {"job_id": i, "status": r["status"], "decision_ref": pin(d)}
    status = r["status"]
    if status != "succeeded":
        raise Error(
            {
                "failed": "JOB_FAILED",
                "cancelled": "JOB_CANCELLED",
                "unknown": "JOB_UNKNOWN",
                "interrupted": "JOB_INTERRUPTED",
            }.get(status, "WAIT_TIMEOUT"),
            "Job is " + status,
            "Inspect research job events " + i,
            id=i,
            status=status,
        )
    return {
        "job_id": i,
        "status": status,
        "run_refs": r["run_refs"],
        "replication_refs": r["replication_refs"],
    }


MAINTENANCE = {
    "validate",
    "reindex",
    "audit-artifacts",
    "brief",
    "review-week",
    "review-directions",
    "review-literature",
    "check-synthesis",
}


def automation(s, r, b):
    c = s.cmd
    if c == "automation disable":
        s.operator()
        r.update(enabled=False)
        for j in s.of("job"):
            if (
                j.get("automation_ref", "").split("@")[0] == r["id"]
                and j["status"] == "queued"
            ):
                event(s, j, "blocked", "Automation disabled")
        return {"id": r["id"], "enabled": False}
    if r["action"] not in MAINTENANCE | {"reproduce-finding"}:
        s.blockers.append("No authorized action adapter")
    if not s.project["daemon_enabled"]:
        s.blockers.append("Scheduler disabled in project")
    if b.get("inputs"):
        s.blockers.append("Maintenance takes no parameters")
    manifest = {
        "automation": pin(r),
        "action": r["action"],
        "trigger": r["trigger"],
        "limits": r["limits"],
        "inputs": [],
        "tools": [],
        "steps": [{"order": 1, "action": r["action"]}],
        "outputs": ["report"],
    }
    if r["action"] == "reproduce-finding":
        target = s.resolve(r["target"], "finding")
        manifest = plan(s, target)
        if manifest:
            check_automation(s, r, manifest)
            authorization(s, s.preview["scope"])
    if c == "automation enable":
        s.operator()
        if not s.f.get("dry-run"):
            require(not s.blockers, "Automation blocked", "APPROVAL_REQUIRED")
        if not r["enabled"]:
            r.update(enabled=True, enabled_at=s.now, enabled_transaction=s.tx)
        return {"id": r["id"], "enabled": True}
    if not r["enabled"]:
        s.blockers.append("Disabled automation")
    if c == "automation preview":
        return dict(
            plan=manifest or {},
            blockers=s.blockers,
            next_occurrences=[],
            required_approvals=s.required,
            **s.preview,
        )
    if not manifest:
        return {}
    s.preview.update(
        {k: manifest[k] for k in ("inputs", "tools", "steps", "outputs", "limits")}
    )
    if s.f.get("dry-run"):
        return {}
    require(not s.blockers, "Automation blocked", "APPROVAL_REQUIRED")
    key = fingerprint([s.uuid, r["id"], s.f["request-id"]])
    if r["action"] == "reproduce-finding":
        j = queue_check(s, r, key)
    else:
        j = new_job(s, r["action"], manifest, key, automation_ref=pin(r))
    return {"job_id": j["id"], "status": j["status"], "occurrence_key": key}


def check_automation(s, r, manifest):
    target = s.resolve(r["target"].split("@")[0])
    require(
        pin(target) == r["target"]
        and target["status"] not in ("superseded", "withdrawn"),
        "Stale scheduled finding",
        "PLAN_CHANGED",
    )
    require(
        fingerprint(manifest) == r["inputs"]["plan_digest"],
        "Scheduled plan changed",
        "PLAN_CHANGED",
    )
    for k in ("wall_seconds", "output_bytes"):
        require(
            k in manifest["limits"] and manifest["limits"][k] <= r["limits"][k],
            "Review a tighter recipe for this automation",
            "LIMIT_UNSUPPORTED",
        )


def queue_check(s, r, key):
    previous = s.cmd
    try:
        s.cmd = "finding reproduce"
        target = s.resolve(r["target"], "finding")
        m = plan(s, target)
        require(m, "No automated plan", "INCOMPLETE_PLAN")
        check_automation(s, r, m)
        result = enqueue(s, {"target": r["target"]}, {})
        j = s.resolve(result["job_id"])
        j.update(automation_ref=pin(r), occurrence_key=key, unqualified=True)
        s.resolve(result["replication_id"]).update(origin="automation")
        return j
    finally:
        s.cmd = previous
