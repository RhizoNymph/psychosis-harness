import csv
import signal
import time
import uuid
from zoneinfo import ZoneInfo

from . import backend, legacy
from .contract import Error, dt, fingerprint, generated, require
from .domain import create, validate
from .jobs import (
    MAINTENANCE,
    authorization,
    daemon_state,
    event,
    new_job,
    plan,
    queue_check,
)
from .journal import append
from .science import artifact, evaluate
from .storage import Store, lock, pending, pin, replay, safe, snapshot_parser, write


def schedule(s):
    if not s.project["daemon_enabled"]:
        return
    used = {j["occurrence_key"] for j in s.of("job")}
    for r in s.of("automation"):
        if not r["enabled"] or r["action"] not in MAINTENANCE | {"reproduce-finding"}:
            continue
        t = r["trigger"]
        kind = t["kind"]
        due = []
        if kind == "interval":
            n = int((s.now - t["anchor"]).total_seconds() // t["seconds"])
            for idx in range(
                max(0, n - min(32, t.get("catch_up_limit", 1)) + 1), n + 1
            ):
                when = t["anchor"] + dt.timedelta(seconds=idx * t["seconds"])
                if when > r["enabled_at"]:
                    due.append(str(idx))
        if kind == "calendar":
            zone = ZoneInfo(t["timezone"])
            date = s.now.astimezone(zone).date()
            wall = dt.datetime.combine(date, t["at"])
            # A spring gap runs at the first representable minute. Fold zero is the earlier offset.
            when = wall.replace(tzinfo=zone, fold=0).astimezone(dt.timezone.utc)
            while when.astimezone(zone).replace(tzinfo=None) != wall:
                wall = wall.replace(second=0, microsecond=0) + dt.timedelta(minutes=1)
                when = wall.replace(tzinfo=zone, fold=0).astimezone(dt.timezone.utc)
            if r["enabled_at"] < when <= s.now and (
                not t.get("weekdays") or date.strftime("%A").lower() in t["weekdays"]
            ):
                due.append(str(date) + str(t["at"]) + t["timezone"])
        if kind == "research-week-complete":
            for w in s.of("week"):
                if len(w["days"]) == 7 and w["updated_at"] > r["enabled_at"]:
                    due.append(w["days"][-1]["id"])
        if kind == "event":
            for tx in s.transactions.values():
                if tx["id"] <= r["enabled_transaction"] or tx["operation"].startswith(
                    (
                        "researchd",
                        "migrate",
                        "automation",
                        "daemon",
                        "job",
                        "log move-day",
                    )
                ):
                    continue
                if t.get("event", tx["operation"]) != tx["operation"]:
                    continue
                for i in tx["ids"]:
                    x = s.resolve(i)
                    if t.get("entity_kind", x["kind"]) == x["kind"] and t.get(
                        "status", x.get("status")
                    ) == x.get("status"):
                        due.append(tx["id"] + i)
        for occurrence in due:
            key = fingerprint([s.uuid, r["id"], occurrence])
            if key in used:
                continue
            if r["action"] == "reproduce-finding":
                s.blockers.clear()
                s.preview.clear()
                s.required.clear()
                try:
                    queue_check(s, r, key)
                except Error as exc:
                    j = new_job(
                        s,
                        r["action"],
                        {"occurrence": occurrence},
                        key,
                        automation_ref=pin(r),
                    )
                    event(s, j, "blocked", str(exc))
            else:
                new_job(
                    s,
                    r["action"],
                    {
                        "occurrence": occurrence,
                        "action": r["action"],
                        "limits": r["limits"],
                    },
                    key,
                    automation_ref=pin(r),
                )
            used.add(key)
            if len(s.changed()) >= 32:
                return


def verify(s, j):
    # load() already checked drift under this same writer lock.
    m = j["trigger_snapshot"]
    require(
        m.get("version", 1) in (1, 2),
        "Unsupported execution version",
        "UNSUPPORTED_SCHEMA",
    )
    if "campaign" in j:
        from .campaign import verify_member

        verify_member(s, j)
        return
    if "automation_ref" in j:
        r = s.resolve(j["automation_ref"].split("@")[0])
        require(
            r["enabled"]
            and pin(r) == j["automation_ref"]
            and r["action"] in MAINTENANCE | {"reproduce-finding"}
            and s.project["daemon_enabled"],
            "Automation disabled",
            "APPROVAL_REQUIRED",
        )
        if r["action"] in MAINTENANCE:
            return
    if "finding" in m:
        r = s.resolve(m["finding"])
        require(
            not j["unqualified"] or pin(s.resolve(r["id"])) == m["finding"],
            "Claim changed",
            "PLAN_CHANGED",
        )
        current = plan(s, r)
    else:
        current = plan(
            s,
            s.resolve(m["tools"][0]),
            m["experiment"],
            m["settings"],
            m.get("replay_of"),
        )
    require(
        fingerprint(current) == j["execution_digest"], "Plan changed", "PLAN_CHANGED"
    )
    require(
        authorization(s, s.preview["scope"], j["policy_ref"], j["id"])
        and not s.blockers,
        "Authority missing",
        "APPROVAL_REQUIRED",
    )


def persist(s, env):
    if s.of("campaign"):
        from .campaign import refresh

        refresh(s)
    s.prepare()
    validate(s)
    env.update(s.commit({}))


def update_attempt(s, j, status, values, steps, code):
    finished = status != "running"
    m = j["trigger_snapshot"]
    ids = j["run_refs"] + j["replication_refs"]
    refs = list(ids)
    narrative = j["action"] + " " + status
    for i in ids:
        r = s.resolve(i)
        if i.startswith("RUN"):
            if m.get("version") == 2:
                r["phase"] = j["phase"]
                r["checks"] = [
                    dict(
                        name=x["metric"],
                        passed="value" in x,
                        unit=x["unit"],
                        **(
                            {"value": x["value"]}
                            if "value" in x
                            else {"detail": x["missing_reason"]}
                        ),
                    )
                    for x in r.get("observations", [])
                ]
                if j.get("failure"):
                    r["failure"] = j["failure"]
            r.update(status=status)
            if finished:
                r.update(
                    finished_at=s.now,
                    exit_code=code,
                    checks=r["checks"]
                    if m.get("version") == 2
                    else [
                        {
                            "name": k,
                            "passed": status == "succeeded",
                            "value": v["value"],
                        }
                        for k, v in values.items()
                    ],
                )
            else:
                r.update(started_at=s.now)
            if "replay_of" not in m:
                s.resolve(r["experiment"]).update(
                    status="analyzing" if finished else "running"
                )
            refs.append(r["experiment"])
        else:
            r.update(execution_status=status)
            refs.append(r["finding"])
            if finished:
                observations = values
                if m.get("version") == 2:
                    observations = {x["metric"]: x for x in r.get("observations", [])}
                verdict, rows = evaluate(m["recipe"], observations)
                r.update(
                    ended_at=s.now,
                    comparisons=rows,
                    step_results=steps,
                    observations=observations,
                    verdict=verdict if status == "succeeded" else "inconclusive",
                )
                narrative += " — " + r["verdict"]
                if r["verdict"] == "disagreed":
                    create(
                        s,
                        "proposal",
                        {
                            "title": "Review " + i,
                            "summary": narrative,
                            "rationale": "Claim check disagreed",
                            "evidence": [i, r["finding"]],
                            "base_revisions": {},
                            "proposed_changes": [],
                        },
                    )
            else:
                r.update(started_at=s.now)
    if ids:
        append(
            s,
            {
                "event": "failure"
                if status in ("failed", "unknown")
                else "observation"
                if finished
                else "work",
                "narrative": narrative,
                "refs": refs,
                "job_id": j["id"],
            },
        )


def recover_attempt(s, j):
    status = "unknown"
    code = 1
    steps = []
    if j["trigger_snapshot"].get("version") == 2:
        j.update(phase="unknown")
        try:
            receipt = backend.reconcile(s, j)
            if receipt and not j.get("cancel_requested"):
                verify(s, j)
                backend.publish(s, j, receipt)
                steps = receipt["steps"]
                code = steps[-1]["usage"]["exit_code"]
                status = "succeeded"
        except (ValueError, KeyError, TypeError, OSError, Error, csv.Error):
            j["failure"] = "Unverified completion. Review sealed evidence."
    j["attempts"][-1].update(status=status, ended_at=s.now)
    event(
        s,
        j,
        status,
        "Recovered verified receipt"
        if status == "succeeded"
        else "Worker exited before verified completion",
    )
    update_attempt(s, j, status, {}, steps, code)


def service(root, f, env, clock):
    require(root.is_dir() and (root / "jobs").is_dir(), "No project", "NO_PROJECT")
    mode = "check" if f.get("check") else "once" if f.get("once") else "loop"
    lease = str(uuid.uuid4())
    processed = 0
    failures = []
    stopping = False
    parse = snapshot_parser()

    def stop(*args):
        nonlocal stopping
        stopping = True

    def load():
        for stage in pending(root):
            require(mode != "check", "Pending transaction", "RECOVERY_REQUIRED")
            replay(root, stage)
        s = Store(root, clock(), f, "researchd", parse=parse)
        env.update(project_uuid=s.uuid)
        require(not s.drift(), "Notebook has manual changes", "INPUT_DRIFT")
        return s

    if mode == "check":
        with lock(root):
            s = load()
            validate(s)
            return {
                "mode": mode,
                "state": "paused" if daemon_state(s)["paused"] else "ready",
                "processed": 0,
                "failed": 0,
            }
    first_pass = True
    with lock(root / "jobs", lease=True):
        if mode == "loop":
            for sig in [signal.SIGTERM, signal.SIGINT]:
                signal.signal(sig, stop)
        while not stopping:
            with lock(root):
                s = load()
                if first_pass:
                    validate(s)
                    require(
                        mode == "once" or s.project["daemon_enabled"],
                        "Foreground loop disabled",
                        "NOT_AUTHORIZED",
                    )
                    first_pass = False
                write(
                    safe(root, "generated/heartbeat.toml"),
                    generated({"lease": lease, "heartbeat": s.now}).encode(),
                )
                state = daemon_state(s)
                if state["stop_requested"]:
                    break
                if state["paused"] and mode == "once":
                    return {
                        "mode": mode,
                        "state": "paused",
                        "processed": 0,
                        "failed": 0,
                    }
                for j in s.of("job"):
                    if j["status"] == "running":
                        recover_attempt(s, j)
                if not state["paused"]:
                    schedule(s)
                if s.changed():
                    persist(s, env)
                queue = [
                    j["id"]
                    for j in s.of("job")
                    if j["status"] == "queued"
                    and j["scheduled_at"] <= s.now
                    and not (
                        "campaign" in j
                        and s.resolve(j["campaign"])["status"]
                        in ("paused", "cancelled")
                    )
                ][:32]
            for i in queue:
                with lock(root):
                    s = load()
                    state = daemon_state(s)
                    if stopping or state["stop_requested"] or state["paused"]:
                        break
                    j = s.resolve(i)
                    if j["status"] != "queued":
                        continue
                    if "campaign" in j and s.resolve(j["campaign"])["status"] in (
                        "paused",
                        "cancelled",
                    ):
                        continue
                    try:
                        verify(s, j)
                    except Error as e:
                        event(s, j, "blocked", str(e))
                        persist(s, env)
                        continue
                    j.update(
                        lease_owner=lease,
                        attempt_count=1,
                        attempts=[
                            {
                                "number": 1,
                                "owner": lease,
                                "status": "running",
                                "started_at": s.now,
                            }
                        ],
                    )
                    external = j["trigger_snapshot"].get("version") == 2
                    if external:
                        j.update(phase="prepared", backend_handle=lease + "/" + i)
                        event(s, j, "claimed", "Verified pins and reserved execution")
                        j.update(phase="launch-intent")
                    event(s, j, "running", "Worker started")
                    update_attempt(s, j, "running", {}, [], 0)
                    persist(s, env)
                progress = []
                failure = ""
                transient = False
                status = "succeeded"
                values = {}
                steps = []
                code = 0
                try:
                    if external:

                        def control(phase=None, job_id=i, progress=progress):
                            with lock(root):
                                snapshot = load()
                                live = snapshot.resolve(job_id)
                                state = daemon_state(snapshot)
                                require(
                                    live.get("lease_owner") == lease
                                    and live["status"] == "running",
                                    "Expired worker",
                                    "LEASE_CONFLICT",
                                )
                                require(
                                    not live.get("cancel_requested")
                                    and not (
                                        state["stop_requested"]
                                        and not state["draining"]
                                    ),
                                    "Cancellation requested",
                                    "JOB_CANCELLED",
                                )
                                verify(snapshot, live)
                                if phase and live.get("phase") != phase:
                                    live["phase"] = phase
                                    event(
                                        snapshot,
                                        live,
                                        "running",
                                        "Step "
                                        + str(len(progress) + (phase == "launched"))
                                        + " "
                                        + phase,
                                    )
                                    persist(snapshot, env)
                                write(
                                    safe(root, "generated/heartbeat.toml"),
                                    generated(
                                        {"lease": lease, "heartbeat": snapshot.now}
                                    ).encode(),
                                )

                        receipt = backend.execute(s, j, control, progress)
                        steps = receipt["steps"]
                        code = steps[-1]["usage"]["exit_code"]
                    elif j["action"] in MAINTENANCE:
                        validate(s)
                        if j["action"] == "audit-artifacts":
                            for r in s.of("artifacts"):
                                for x in r.get("items", []):
                                    artifact(s, x)
                    else:
                        values, steps, code = legacy.measurements(
                            s, j["trigger_snapshot"]
                        )
                except (
                    Error,
                    ValueError,
                    KeyError,
                    OSError,
                    TypeError,
                    IndexError,
                    UnboundLocalError,
                    csv.Error,
                    OverflowError,
                ) as exc:
                    transient = isinstance(exc, backend.LaunchUnavailable)
                    status = "interrupted" if transient else "failed"
                    failure = (
                        exc.info["code"]
                        if isinstance(exc, Error)
                        else "Invalid output or unavailable runtime"
                    )
                    code = progress[-1]["exit_code"] if progress else 1
                with lock(root):
                    s = load()
                    j = s.resolve(i)
                    require(
                        j["lease_owner"] == lease and j["status"] == "running",
                        "Lost worker lease",
                        "LEASE_CONFLICT",
                    )
                    ctrl = daemon_state(s)
                    if (
                        j.get("cancel_requested")
                        or ctrl["stop_requested"]
                        and not ctrl["draining"]
                    ):
                        status = "cancelled"
                    else:
                        try:
                            verify(s, j)
                        except Error:
                            status = "failed"
                            values = {}
                            code = 1
                    if external:
                        j["diagnostics"] = [
                            dict(row, step=step["name"])
                            for step, row in zip(
                                j["trigger_snapshot"]["steps"], progress
                            )
                        ]
                        j["truncated"] = any(row["truncated"] for row in progress)
                        if status == "succeeded":
                            try:
                                sealed = backend.reconcile(s, j)
                                require(
                                    sealed == receipt,
                                    "Sealed bytes changed",
                                    "INPUT_DRIFT",
                                )
                                backend.publish(s, j, sealed)
                            except (
                                Error,
                                ValueError,
                                OSError,
                                KeyError,
                                TypeError,
                                csv.Error,
                            ):
                                status = "failed"
                                failure = "Unverified receipt"
                        if status != "succeeded":
                            j.update(
                                phase="incomplete",
                                failure=failure or status,
                                retryable=transient and status == "interrupted",
                            )
                            j["usage"] = {
                                "cpu_seconds": sum(x["cpu_seconds"] for x in progress),
                                "peak_bytes": max(
                                    (x["peak_bytes"] for x in progress), default=0
                                ),
                            }
                    if status == "succeeded" and j["action"] == "reindex":
                        from .queries import index

                        index(s)
                    if status == "succeeded" and j["action"].startswith("review-"):
                        create(
                            s,
                            "proposal",
                            {
                                "title": j["action"],
                                "origin_job": i,
                                "summary": "Review "
                                + j["trigger_snapshot"].get("occurrence", i),
                                "rationale": "Scheduled notebook review",
                                "base_revisions": {
                                    w["id"]: w["revision"] for w in s.of("week")
                                },
                                "proposed_changes": [],
                            },
                        )
                    j["attempts"][-1].update(
                        ended_at=s.now, status=status, exit_code=code
                    )
                    event(s, j, status, "Worker " + status)
                    update_attempt(s, j, status, values, steps, code)
                    persist(s, env)
                    processed += 1
                    if status in ("failed", "interrupted"):
                        failures.append(i)
            if mode == "once":
                break
            deadline = time.monotonic() + f.get("poll-seconds", 5)
            while not stopping and time.monotonic() < deadline:
                time.sleep(0.1)
    if failures:
        raise Error(
            "JOB_FAILED",
            "Worker failures",
            processed=processed,
            failed=len(failures),
            job_ids=failures,
        )
    return {
        "mode": mode,
        "state": "idle" if mode == "once" else "stopped",
        "processed": processed,
        "failed": 0,
    }
