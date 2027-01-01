from copy import deepcopy
from functools import cache
from pathlib import Path

from .contract import ALIASES, CLI, KINDS, SLUG, SPEC, digest, dt, re, require, tomllib

RECORDS = {v.get("kind", k): v for k, v in SPEC["records"].items()}
RECORDS["freeze"] = {
    "fields": "experiment!, protocol!, artifacts!, plan_digest!, manifest! {}, transaction!"
}
META = [
    "id",
    "kind",
    "schema_version",
    "created_by",
    "created_at",
    "updated_at",
    "revision",
]
COMMON = "title!, tags[], refs[], retrospective? bool, provenance[], missing_fields[], extensions{}"
PROTECTED = {
    "schema_version",
    "status",
    "classification",
    "enabled",
    "trust_state",
    "author",
    "reviewed_by",
    "reviewed_at",
    "decision_ref",
    "supersedes",
    "decided_at",
    "decided_by",
    "as_of_transaction",
    "review_refs",
    "approval_ref",
    "project_uuid",
    "workspace_root",
    "first_research_date",
    "week_policy",
    "inspections",
}
EXTRA = {
    "finding": "method?, agreement?, target_location?, target_claim?, assumptions[], comparison?, tolerance?, tolerance_reason?, deviations[], replay_instructions?",
    "source": "participants[], publisher?, timestamps[], units?, exclusions[], repository?",
    "results": "outcomes[]",
    "experiment": "concepts[]",
}
STATUS = {k: v["statuses"] for k, v in RECORDS.items() if "statuses" in v}
STATUS.update(
    replication=STATUS["run"],
    job=STATUS["run"] + ["claimed", "blocked", "retry-wait"],
    proposal=["pending", "accepted", "rejected", "stale", "superseded"],
    decision=["proposed", "accepted", "rejected", "superseded", "revisited"],
    finding=["draft", "supported", "contested", "refuted", "withdrawn", "superseded"],
)
EVENTS = [
    "question",
    "plan",
    "work",
    "observation",
    "anomaly",
    "interpretation",
    "decision",
    "failure",
    "correction",
    "summary",
    "next",
    "handoff",
]
CATEGORIES = dict(
    zip(
        ["literature", "articles", "talks", "interviews", "code", "datasets"],
        ["LIT", "ART", "TLK", "INT", "COD", "DAT"],
    )
)
PAYLOAD = {
    "campaign": "title!, experiment!, freeze_ref!, pairing!, conditions[]!, max_parallel! integer, max_attempts_per_cell! integer, budget! {}, units[{key!, seed! integer}]!",
    "campaign-plan": "schema_version! integer, source! {}, freeze_digest!, cells[{}]!, budget! {}, plan_digest!, tools[]!, dependencies[]!",
    "selection": "runs[], campaign?, analysis_runs[], exclusions[{run!, reason!}], coverage_policy?",
    "log": "event!, narrative!, date? date, occurred_at? instant, focus?, refs[], questions[], actions[], observations[], interpretation?, uncertainties[], changed_beliefs[], next_steps[], retrospective? bool, provenance[]",
    "merge": "source_day!, destination_day!, target_date! date, week_revisions! {}, entry_order[]!, decision_ref!",
    "summary": "summary!, refs[]",
    "source-check": "access_level!, reviewed_parts[]!, verified_parts[]!, limitations[]!, assessment!, accessed! date, reproduction_status?, refs[]",
    "run-input": "parameters{}, seed_refs[], input_artifacts[], limits{}, unit_key?, selection_key?",
    "external-report": "method!, performed_at? instant, performed_date? date, performer!, provenance[]!, step_results[{}]!, observations[{}]!, artifact_refs[]!, deviations[]!, limitations[]!, submitted_verdict?, independence_claim?",
    "replication-review": "replication_ref!, disposition!, independence!, independence_group?, rationale!, evidence[]!, limitations[]!, followups[]",
    "finding-review": "finding!, disposition!, rationale!, evidence[]!, limitations[]!, requested_classification?, novelty_search?, followups[]",
    "trigger": "inputs{}",
    "scope": "target!, target_revision! integer, scope!, policy_digest!, allowed_inputs[]!, parameter_bounds! {}, limits! {}, expires_at? instant, max_uses? integer, binding{}, member_digests[]",
    "resolution": "job_id!, expected_attempt! integer, disposition!, evidence[]!, rationale!, output_artifacts[]",
    "migration": "schema_version! integer, source_root!, base_transaction!, sources[{}]!, mappings[{}]!, unresolved_items[]!, warnings[]!, week_changes[]!, base_revisions! {}, reviewed_by?",
}


def fields(s):
    s = re.sub(r"\|\s+", "|", s.replace("\n", " "))
    out = {}
    depth = start = 0
    for i, ch in enumerate(s + ","):
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if depth or ch != ",":
            continue
        token = s[start:i].strip()
        start = i + 1
        m = re.match(r"(\w+)(.*)", token)
        if not m:
            continue
        key, rest = m.groups()
        typ = "string"
        if "[" in rest.split("{")[0]:
            typ = "array"
        elif "{" in rest:
            typ = "table"
        else:
            match = re.match(
                r"[!?]? (integer|bool|instant|date|number|local time)", rest
            )
            if match:
                typ = match[1]
        spec = {
            "type": typ,
            "required": "!" in rest.split("{")[0] or rest.endswith("!"),
            "description": token,
        }
        if re.match(r"[!?]? = ", rest):
            spec["enum"] = rest.split(" = ")[1].strip().split()[0].split("|")
        if "{" in rest and "}" in rest:
            spec["fields"] = fields(rest[rest.index("{") + 1 : rest.rindex("}")])
        out[key] = spec
    return out


def model(k):
    r = RECORDS[k]
    s = r.get("fields", ",".join(r.values()) if k == "synthesis" else "")
    d = fields(COMMON + "," + s + "," + EXTRA.get(k, ""))
    if k == "protocol":
        d.update(
            fields(
                "execution{}, population?, inclusion_rules[], missingness_policy?, contrasts[]"
            )
        )
    if k == "tool":
        d.update(fields("adapter{}"))
    if k == "run":
        d.update(
            fields(
                "manifest{}, observations[{}], outputs[{}], plan_digest?, receipt{}, phase?, unit_key?, campaign?, cell_key?"
            )
        )
    if k == "results":
        d["measurements"]["fields"].update(fields("unit_key?, condition?"))
        d["measurements"]["fields"]["value"]["type"] = "any"
        d.update(
            fields(
                "selection{}, selection_digest?, base_revision? integer, coverage{}, contributing_pins[]"
            )
        )
    if k == "week":
        d.pop("unique", None)
    if k == "proposal":
        d["proposed_changes"]["fields"]["value"]["type"] = "any"
    if k == "protocol":
        d["tolerance"]["type"] = "any"
    if k == "project":
        d.update(fields("daemon_enabled! bool, first_research_date? date"))
        d.pop("default", None)
        d["schema_version"] = fields("schema_version! integer")["schema_version"]
        d["week_policy"].pop("enum", None)
    if k == "synthesis":
        d["transitions"] = d.pop("Ordered")
        d["items"] = fields("items[{}]")["items"]
    if k == "protocol":
        d.update(fields("seed_plan?"))
    if k == "artifacts":
        d["items"]["fields"].update(fields("uri?"))
    if k == "finding":
        d["reproduction"]["fields"] = fields(r["reproduction"]["fields"])
        d["novelty_search"]["type"] = "any"
        d["reproduction"]["fields"].update(fields("unit_key?"))
    if k in STATUS and "status" in d:
        d["status"]["enum"] = STATUS[k]
    return d


MODELS = {k: model(k) for k in RECORDS}


def writable(k, create=False):
    d = {x: deepcopy(y) for x, y in MODELS[k].items() if x not in PROTECTED}
    if k == "proposal":
        d.pop("origin_job", None)
    if k == "decision":
        for x in ("replication_ref", "independence", "independence_group"):
            d.pop(x, None)
    if create:
        for name in ("status", "classification", "enabled"):
            if name in MODELS[k]:
                d[name] = dict(MODELS[k][name], required=name == "classification")
        if k not in ("experiment", "protocol", "artifacts"):
            d.update(fields("slug?"))
    if k in ("protocol", "artifacts", "results"):
        d["title"] = dict(d["title"], required=False)
    if k == "artifacts":
        d["items"]["fields"].pop("id", None)
    return d


@cache
def edit_schema(kind):
    # Shared by filtering and validation. Call writable for a mutable copy.
    return writable(kind)


def editable(r):
    keys = edit_schema(r["kind"])
    return {k: v for k, v in r.items() if k in keys}


def definitions():
    metadata = fields(
        "schema_version! integer, kind!, id!, created_by!, created_at! instant, updated_at! instant, revision! integer"
    )
    for k in KINDS:
        yield (
            "record/" + k,
            {**MODELS[k], **metadata},
        )
    for op in ("create", "edit"):
        for k in ALIASES[op]:
            d = writable(k, op == "create")
            if k == "experiment" and op == "create":
                d = {
                    x: {
                        "type": "table",
                        "required": x != "artifacts",
                        "fields": writable(x, True),
                    }
                    for x in ["experiment", "protocol", "artifacts"]
                }
            yield "payload/" + op + "/" + k, d
    for k, s in PAYLOAD.items():
        d = fields(s)
        if k == "log":
            d["event"]["enum"] = EVENTS
        if k == "finding-review":
            d["novelty_search"]["type"] = "table"
        if k == "external-report":
            d["observations"]["fields"] = fields(
                "metric!, unit!, value?, missing_reason?, locator?"
            )
            d["observations"]["fields"]["value"]["type"] = "any"
            d["step_results"]["fields"] = MODELS["replication"]["step_results"][
                "fields"
            ]
        yield "payload/" + k, d
    for k in ("direction", "decision", "proposal", "results", "tool"):
        yield "payload/" + k, writable(k, k != "results")
    yield "payload/artifact", writable("artifacts")["items"]["fields"]


SCHEMAS = dict(definitions())


def resolve(name, template):
    if "/" not in name:
        if not template and name in KINDS:
            name = "record/" + name
        else:
            name = next(
                (
                    p + name
                    for p in ["payload/create/", "payload/edit/", "payload/"]
                    if p + name in SCHEMAS
                ),
                name,
            )
    require(
        name in SCHEMAS and (not template or name.startswith("payload/")),
        "No such schema or template. See research schema list",
        "USAGE",
    )
    return name


def starter(d):
    result = {}
    for k, s in d.items():
        if s["required"]:
            result[k] = s.get(
                "enum",
                [
                    {
                        "array": [],
                        "table": starter(s.get("fields", {})),
                        "date": dt.date(2000, 1, 1),
                        "instant": dt.datetime(2000, 1, 1, tzinfo=dt.timezone.utc),
                        "integer": 1,
                        "bool": False,
                    }.get(s["type"], "Describe " + k.replace("_", " "))
                ],
            )[0]
    return result


def template(name):
    name = resolve(name, True)
    d = starter(SCHEMAS[name])
    k = name.split("/")[-1]
    if k == "selection":
        return {"runs": ["RUN-000001@3"]}
    if k == "campaign":
        return tomllib.loads(
            tomllib.loads(
                Path(__file__).with_name("EXECUTION-HANDOFF.toml").read_text()
            )["campaigns"]["paired_fixture"]
        )
    if k == "experiment":
        e = tomllib.loads(SPEC["examples"][-1]["body"])
        e["protocol"].pop("inputs")
        e["protocol"].pop("implementation_refs")
        return (
            e
            if "create" in name
            else {k: v for k, v in e["experiment"].items() if k != "status"}
        )
    if k == "source":
        d.update(url="https://example.org/", peer_review="unknown")
    if k == "log":
        d.update(event="question")
    if k == "project":
        d.update(timezone="America/Los_Angeles", daemon_enabled=False)
    if k == "scope":
        d.update(target="TOOL-verifier", policy_digest="0" * 64, max_uses=1)
    if k == "finding-review":
        d.update(
            finding="FND-000001@1",
            disposition="request-changes",
            evidence=["RUN-000001@3"],
        )
    if k == "replication-review":
        d.update(
            replication_ref="REP-000001@1",
            independence="unverified",
            disposition="insufficient",
            evidence=["RUN-000001@3"],
        )
    if k == "external-report":
        d.update(
            method="manual-inspection",
            performed_date=dt.date(2000, 1, 1),
            provenance=["Describe source"],
            step_results=[{"order": 1, "status": "succeeded"}],
            observations=[
                {
                    "metric": "row_count",
                    "unit": "rows",
                    "missing_reason": "No measurement yet",
                    "locator": "Table 1",
                }
            ],
        )
    if k == "resolution":
        d.update(job_id="JOB-000001", disposition="still-unknown")
    if k == "source-check":
        d.update(access_level="metadata")
    if k == "finding":
        if "create" in name:
            d.update(classification="unresolved")
        d.update(
            reproduction={
                "readiness": "incomplete",
                "method": "manual-inspection",
                "execution": "manual",
                "scope": "Describe verification",
                "gaps": ["Identify the evidence required."],
            }
        )
    if k == "decision":
        d.update(choices=[{"option": d["chosen"]}], revisit_if=["New evidence"])
    if k == "automation":
        a = tomllib.loads(SPEC["examples"][6]["body"])
        return {k: v for k, v in a.items() if k in SCHEMAS[name]}
    if k == "tool":
        d.update(
            executable="builtin:verifier",
            arguments=[],
            cwd=".",
            executable_sha256=digest(b"builtin:verifier"),
            input_schema="none",
            acceptable_exit_codes=[0],
            idempotent=True,
            resource_limits={"output_bytes": 65536, "wall_seconds": 30},
        )
    if k == "results":
        d.update(outcome="inconclusive", runs=["RUN-000001"])
    if k == "artifact":
        d.update(path="sample.csv", role="input")
    return d


def schema(name):
    name = resolve(name, False)
    k = name.split("/")[-1]
    return {
        "name": name,
        "schema_version": 1,
        "fields": SCHEMAS[name],
        "description": CLI["payload"].get(
            name.split("/")[1], RECORDS.get(k, {}).get("fields", k)
        ),
        "conditions": RECORDS.get(k, {}),
        "example": template(name) if name.startswith("payload/") else {},
    }


def check(d, s, path=""):
    require(isinstance(d, dict), "Expected table " + path)
    for k in d:
        require(k in s, "Unknown or protected field " + path + k, field=path + k)
    for k, f in s.items():
        p = path + k
        if k not in d:
            require(not f["required"], "Required field " + p, field=p)
            continue
        v = d[k]
        t = f["type"]
        require(
            t == "any"
            or type(v)
            in {
                "string": [str],
                "integer": [int],
                "array": [list],
                "table": [dict],
                "date": [dt.date],
                "instant": [dt.datetime],
                "bool": [bool],
                "number": [int, float],
                "local time": [dt.time],
            }.get(t, []),
            "Invalid type " + p,
            field=p,
        )
        if t == "instant":
            require(v.tzinfo, "Missing offset " + p)
        if t == "string":
            require(v.strip(), "Empty " + p)
        if "enum" in f:
            require(v in f["enum"], "Invalid " + p, field=p)
        if k == "slug":
            require(re.fullmatch(SLUG, v), "Invalid slug")
        if k == "extensions":
            require(
                all(isinstance(x, dict) for x in v.values()), "Namespace extensions"
            )
        if f.get("fields"):
            for x in v if t == "array" else [v]:
                check(x, f["fields"], p + ".")
        elif (
            t == "array"
            and "{}" not in f["description"]
            and k
            not in (
                "checks",
                "output_checks",
                "week_changes",
                "unresolved_items",
                "outcomes",
            )
        ):
            require(
                all(
                    type(x) is (int if k in ("seeds", "acceptable_exit_codes") else str)
                    for x in v
                ),
                "Invalid array " + p,
            )
