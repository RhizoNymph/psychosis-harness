import csv
import math
import signal
import time
import uuid
from zoneinfo import ZoneInfo

from .contract import Error, dt, dump, fingerprint, require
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
from .storage import Store, lock, pending, pin, replay, safe, write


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
    require(not s.drift(), "Unadopted changes", "INPUT_DRIFT")
    m = j["trigger_snapshot"]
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
    return values, steps, code


def persist(s, env):
    validate(s)
    s.prepare()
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
            r.update(status=status)
            if finished:
                r.update(
                    finished_at=s.now,
                    exit_code=code,
                    checks=[
                        {"name": k, "passed": status == "succeeded", "value": v}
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
                observations = {
                    k: {
                        "value": v,
                        "unit": "rows"
                        if k in ("row_count", "window_rows")
                        else "divisions per population per 50 steps",
                    }
                    for k, v in values.items()
                }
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


def service(root, f, env, clock):
    require(root.is_dir() and (root / "jobs").is_dir(), "No project", "NO_PROJECT")
    mode = "check" if f.get("check") else "once" if f.get("once") else "loop"
    lease = str(uuid.uuid4())
    processed = 0
    failures = []
    stopping = False

    def stop(*args):
        nonlocal stopping
        stopping = True

    def load():
        for stage in pending(root):
            require(mode != "check", "Pending transaction", "RECOVERY_REQUIRED")
            replay(root, stage)
        s = Store(root, clock(), f, "researchd")
        env.update(project_uuid=s.uuid)
        require(not s.drift(), "Notebook has manual changes", "INPUT_DRIFT")
        return s

    with lock(root):
        s = load()
        validate(s)
        if mode == "check":
            return {
                "mode": mode,
                "state": "paused" if daemon_state(s)["paused"] else "ready",
                "processed": 0,
                "failed": 0,
            }
        require(
            mode == "once" or s.project["daemon_enabled"],
            "Foreground loop disabled",
            "NOT_AUTHORIZED",
        )
    with lock(root / "jobs", lease=True):
        if mode == "loop":
            for sig in [signal.SIGTERM, signal.SIGINT]:
                signal.signal(sig, stop)
        while not stopping:
            with lock(root):
                s = load()
                write(
                    safe(root, "generated/heartbeat.toml"),
                    dump({"lease": lease, "heartbeat": s.now}).encode(),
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
                        event(s, j, "unknown", "Worker exited before completion")
                        update_attempt(s, j, "unknown", {}, [], 1)
                if not state["paused"]:
                    schedule(s)
                if s.changed():
                    persist(s, env)
                queue = [
                    j["id"]
                    for j in s.of("job")
                    if j["status"] == "queued" and j["scheduled_at"] <= s.now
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
                    event(s, j, "running", "Worker started")
                    update_attempt(s, j, "running", {}, [], 0)
                    persist(s, env)
                status = "succeeded"
                values = {}
                steps = []
                code = 0
                try:
                    if j["action"] in MAINTENANCE:
                        validate(s)
                        if j["action"] == "audit-artifacts":
                            for r in s.of("artifacts"):
                                for x in r.get("items", []):
                                    artifact(s, x)
                    else:
                        values, steps, code = measurements(s, j["trigger_snapshot"])
                except (
                    Error,
                    ValueError,
                    KeyError,
                    OSError,
                    TypeError,
                    IndexError,
                    UnboundLocalError,
                    csv.Error,
                ):
                    status = "failed"
                    code = 1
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
                    if status == "failed":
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
