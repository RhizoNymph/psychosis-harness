import base64
import datetime as dt
import itertools
import sys
import time
import tomllib
from pathlib import Path

from .contract import (
    REG,
    VERSION,
    Error,
    dump,
    fingerprint,
    generated,
    help_for,
    parse,
    parse_doc,
    require,
)
from .domain import mutation, validate
from .journal import journal
from .queries import query
from .schema import SCHEMAS, check, schema, template
from .storage import Store, discover, lock, pending, replay, safe
from .storage import write as write_file


def clock():
    return dt.datetime.now(dt.UTC)


def cursor_info(f):
    if "cursor" not in f:
        return None, 0, ""
    try:
        snapshot, n, h = base64.urlsafe_b64decode(f["cursor"]).decode().split(":")
        require(n.isdecimal() and snapshot, "Invalid cursor", "INVALID_CURSOR")
        return snapshot, int(n), h
    except (ValueError, UnicodeError):
        raise Error("INVALID_CURSOR", "Malformed cursor")


def query_key(cmd, a, f, project, snapshot, n):
    return fingerprint(
        [
            cmd,
            a,
            {
                k: v
                for k, v in f.items()
                if k not in ("cursor", "quiet", "format", "root", "no-color", "limit")
            },
            project,
            snapshot,
            n,
        ]
    )


def page(env, items, a, f, snapshot):
    _, n, h = cursor_info(f)
    m = n + f.get("limit", 50)

    def key(offset):
        return query_key(
            env["command"], a, f, env.get("project_uuid", VERSION), snapshot, offset
        )

    require("cursor" not in f or h == key(n), "Cursor query changed", "INVALID_CURSOR")
    env.update(items=items[n:m], snapshot=snapshot)
    if m < len(items):
        env.update(
            next_cursor=base64.urlsafe_b64encode(
                f"{snapshot}:{m}:{key(m)}".encode()
            ).decode()
        )


def local(cmd, a, f):
    if cmd == "evidence verify":
        from .evidence import verify

        return verify(a["bundle"], f.get("expect-digest"))
    if cmd == "help":
        return help_for(a["path"])
    if cmd == "version":
        return {"cli_version": VERSION, "schema_version": 1, "build": "0.2.0"}
    if cmd == "commands":
        return [
            v
            for k, v in REG.items()
            if "prefix" not in a
            or k.split()[-1 if k == "researchd" else 1] == a["prefix"]
        ]
    if cmd == "schema list":
        return [
            {"name": k, "schema_version": 1, "description": k.replace("/", " ")}
            for k in sorted(SCHEMAS)
        ]
    key = "schema" if cmd == "schema show" else "body"
    value = schema(a["name"]) if key == "schema" else template(a["name"])
    return value if f.get("body-only") else {key: value}


def normalize_paths(s, c, a):
    def convert(value, t):
        if ".toml" not in value:
            return value
        path, _, rev = value.partition("@")
        matches = [i for i, p in s.paths.items() if path == p]
        require(matches, "Unknown record path", "NOT_FOUND")
        require(
            not rev or t.endswith(("ref", "pin")),
            "Unexpected revision",
            "INVALID_ARGUMENT",
        )
        if t.endswith("pin") and not rev:
            rev = str(s.resolve(matches[0])["revision"])
        return matches[0] + ("@" + rev if rev else "")

    for arg in c["args"]:
        k, t = arg.rstrip("?").split(":")
        if k in a and t not in (
            "kind",
            "text",
            "date",
            "posint",
            "class",
            "relation",
            "status",
        ):
            a[k] = convert(a[k], t)
    for k in ("tool", "decision", "approval", "compare"):
        if k in s.f:
            s.f[k] = convert(s.f[k], "ref" if k in ("tool", "decision") else "id")
    if "ref" in s.f:
        s.f["ref"] = list(dict.fromkeys(convert(v, "ref") for v in s.f["ref"]))


def resolve_args(s, c, a):
    for arg in c["args"]:
        k, t = arg.rstrip("?").split(":")
        if k not in a or t in (
            "kind",
            "text",
            "date",
            "posint",
            "class",
            "relation",
            "status",
        ):
            continue
        r = s.resolve(a[k])
        prefix = t.removesuffix("ref").removesuffix("pin")
        if prefix.isupper():
            require(
                (
                    r["kind"] == "source"
                    if prefix == "SRC"
                    else r["id"].startswith(prefix + "-") and "." not in r["id"]
                ),
                "Wrong record family",
                "INVALID_REFERENCE",
            )
        if "bound" in c and k == "target":
            require(r["kind"] == c["bound"], "Wrong record kind", "INVALID_REFERENCE")
    for k, kind in [
        ("since", "transaction"),
        ("approval", "approval"),
        ("decision", "decision"),
        ("tool", "tool"),
        ("compare", "replication"),
    ]:
        if k in s.f:
            s.resolve(s.f[k], kind)


def body(s, c, a, raw):
    b = parse_doc(raw) if raw is not None else {}
    if raw is None:
        return b
    name = c["body"]
    if name == "create":
        name += "/" + a["kind"]
    if name == "edit":
        name += "/" + s.resolve(a["target"])["kind"]
    require("payload/" + name in SCHEMAS, "Not writable", "ILLEGAL_TRANSITION")
    check(b, SCHEMAS["payload/" + name])
    return b


def execute(s, c, a, raw, env):
    cmd = s.cmd
    f = s.f
    dry = f.get("dry-run")
    mode = c["mode"]
    write = mode in ("queue", "control", "write") or f.get("adopt")
    if "input" in f and raw is None:
        if f["input"] == "-":
            raw = sys.stdin.buffer.read(16 * 1024**2 + 1)
        else:
            p = Path(f["input"])
            require(p.is_file(), "Expected regular input file", "IO_ERROR")
            with p.open("rb") as file:
                raw = file.read(16 * 1024**2 + 1)
    normalize_paths(s, c, a)
    b = body(s, c, a, raw)
    if "request-id" in f and not dry:
        key = f["request-id"]
        h = fingerprint(
            [
                cmd,
                a,
                b,
                {
                    k: v
                    for k, v in f.items()
                    if k
                    not in (
                        "format",
                        "quiet",
                        "no-color",
                        "root",
                        "input",
                        "request-id",
                    )
                },
            ]
        )
        operation_id = fingerprint([s.uuid, s.uid, key])
        receipt_path = safe(s.root, "history/operations/" + operation_id + ".toml")
        if receipt_path.exists():
            receipt = tomllib.loads(receipt_path.read_text())
            require(
                receipt["fingerprint"] == h,
                "Request ID already used",
                "REQUEST_CONFLICT",
            )
            env.update(replayed=True, operation_id=operation_id)
            return receipt["result"]
        for t in s.transactions.values():
            if t.get("request_id") == key and t["caller"] == s.uid:
                require(
                    t["fingerprint"] == h, "Request ID already used", "REQUEST_CONFLICT"
                )
                env.update(
                    replayed=True, transaction=t["id"], changed_paths=t["changed_paths"]
                )
                return t["result"]
        s.receipt = {"request_id": key, "fingerprint": h}
    resolve_args(s, c, a)
    if write and cmd not in ("scan", "init", "reindex") or mode == "service":
        require(
            not s.drift(),
            "Unadopted file changes",
            "INPUT_DRIFT",
            recovery="Run research scan.",
        )
    if cmd == "init":
        require(
            s.project["title"] == f["name"] and s.project["timezone"] == f["timezone"],
            "Different project settings",
            "REQUEST_CONFLICT",
        )
        result = {
            "project_uuid": s.uuid,
            "root": str(s.root),
            "created": not s.snapshot,
        }
    elif cmd == "results draft":
        from .drafts import draft

        result = draft(s, a["experiment"], b)
        if f.get("body-only"):
            return result["body"]
    elif cmd.startswith("campaign "):
        from .campaign import command

        result = command(s, a, b)
    elif cmd.startswith("log "):
        result = journal(s, a, b)
    elif cmd.startswith("migrate "):
        from .migration import migrate

        result = migrate(s, a, b, raw)
    elif (
        cmd.startswith(("daemon ", "job ", "automation "))
        and cmd != "automation explain"
        or cmd
        in ("status", "tool inspect", "approve", "revoke", "finding record-replication")
        or mode == "queue"
    ):
        from .jobs import operation

        result = operation(s, a, b)
    elif mode in ("live", "read") or cmd in ("scan", "reindex"):
        result = query(s, a, env)
    else:
        result = mutation(s, a, b)
        if (
            raw
            and cmd in ("edit", "create", "direction followup", "tool register")
            and "experiment" not in b
        ):
            s.raw[result["id"]] = raw
    if not write:
        return result
    validate(s)
    s.prepare()
    if "revision" in c["result"]:
        owner = result.get("manifest_id", result["id"])
        result["revision"] = s.records[owner]["revision"]
    if dry:
        s.preview.update(
            blocker_details=[
                {
                    "code": "APPROVAL_REQUIRED"
                    if "approval" in reason
                    else "LIMIT_UNSUPPORTED",
                    "message": reason,
                    "recovery": "Inspect tool capabilities and the reviewed policy.",
                }
                for reason in s.blockers
            ]
        )
        if f.get("scope-only"):
            require("scope" in s.preview, "No executable scope", "INCOMPLETE_PLAN")
            return s.preview["scope"]
        paths = []
        for i in s.changed():
            path = s.paths[i]
            for new in s.records.keys() - s.old.keys():
                if "-" in new and not new.startswith(("WEEK-", "TOOL-")):
                    base = new.split(".")[0]
                    path = path.replace(base, "<" + base.split("-")[0] + ">")
            paths.append(path)
        return dict(
            action=cmd,
            runnable=not s.blockers,
            paths=s.preview.pop("paths", sorted(set(paths))),
            effects=[c["rule"]],
            blockers=s.blockers,
            required_approvals=s.required,
            base_revisions={k: v["revision"] for k, v in s.old.items()},
            **s.preview,
        )
    if s.changed() or s.extra or s.txdata:
        env.update(s.commit(result))
    elif s.receipt:
        env.update(operation_id=operation_id)
        write_file(
            receipt_path,
            dump(
                dict(s.receipt, operation_id=operation_id, caller=s.uid, result=result)
            ).encode(),
        )
    if cmd in ("init", "reindex") and (env["changed"] or cmd == "reindex"):
        from .queries import index

        if cmd == "init":
            s.snapshot = s.tx
            index(s)
        else:
            env.update(changed=True)
    return result


def run(c, a, f, env):
    cmd = env["command"]
    now = clock()
    if c["mode"] == "local":
        result = local(cmd, a, f)
        if c["page"]:
            page(env, result, a, f, VERSION)
        else:
            env.update(result=result)
        return
    if cmd == "evidence export" and "root" in f:
        from .evidence import checked

        checked(f["root"])
    root = discover(f.get("root"), reject_links=cmd == "evidence export")
    if cmd == "researchd":
        from .worker import service

        env.update(result=service(root, f, env, clock))
        return
    if cmd == "init":
        require(
            not root.exists() or root.is_dir(),
            "Destination is a file",
            "REQUEST_CONFLICT",
        )
    if cmd != "init":
        require(root.is_dir(), "Notebook root missing", "NO_PROJECT")
    parent = root
    while not parent.is_dir():
        parent = parent.parent
    deadline = time.monotonic() + f.get("timeout-seconds", 60)
    while True:
        with lock(parent):
            stages = pending(root)
            if stages and cmd != "recover":
                if c["mode"] not in ("write", "queue", "control") or f.get("dry-run"):
                    raise Error(
                        "RECOVERY_REQUIRED",
                        "Pending transaction",
                        "Run research recover.",
                    )
                for stage in stages:
                    replay(root, stage)
            marker = safe(root, "project.toml")
            if marker.is_file():
                try:
                    project = tomllib.loads(marker.read_text())
                except ValueError:
                    project = {}
                if project.get("schema_version", 1) != 1:
                    raise Error("UNSUPPORTED_SCHEMA", "Unsupported notebook schema")
            snapshot = cursor_info(f)[0] or f.get("as-of")
            s = Store(root, now, f, cmd, snapshot)
            if s.snapshot or not f.get("dry-run"):
                env.update(project_uuid=s.uuid)
            if cmd == "recover":
                s.operator()
                dry = f.get("dry-run", False)
                for stage in stages:
                    replay(root, stage, dry)
                ids = [x.name for x in stages]
                env.update(
                    changed=bool(stages and not dry),
                    result={
                        "recovered": [] if dry else ids,
                        "pending": ids if dry else [],
                    },
                )
                if dry:
                    env["result"].update(
                        action=cmd,
                        runnable=not s.blockers,
                        paths=[],
                        effects=ids,
                        required_approvals=s.required,
                        blockers=s.blockers,
                        base_revisions={},
                    )
                return
            try:
                result = execute(s, c, a, None, env)
            except Error as e:
                if e.info["code"] != "WAIT_TIMEOUT" or time.monotonic() >= deadline:
                    raise
            else:
                env["warnings"] += s.warnings
                if c["page"]:
                    page(env, result, a, f, s.snapshot)
                else:
                    env.update(result=result)
                return
        time.sleep(0.1)


def main(service=False):
    argv = sys.argv[1:]
    env = {"ok": True, "command": "unknown", "changed": False, "warnings": []}
    status = 0
    f = {}
    machine = (
        "--body-only" in argv
        or "--scope-only" in argv
        or "--format=toml" in argv
        or any(x == "--format" and y == "toml" for x, y in itertools.pairwise(argv))
    )
    try:
        c, a, f = parse(argv, service)
        env.update(command=c["canonical"].removeprefix("research "))
        run(c, a, f, env)
    except (
        Error,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        AttributeError,
        OverflowError,
        RecursionError,
    ) as e:
        if not isinstance(e, Error):
            if isinstance(e, (OSError, tomllib.TOMLDecodeError)):
                e = Error("IO_ERROR", "Cannot read or persist notebook data")
            elif isinstance(e, UnicodeError):
                e = Error("INVALID_ARGUMENT", "Invalid UTF-8")
            else:
                e = Error("SCHEMA_VIOLATION", "Invalid or incomplete record")
        env.update(ok=False, errors=[e.info])
        status = e.status
    if machine:
        sys.stdout.write(
            generated(
                env["result"]
                if (f.get("body-only") or f.get("scope-only")) and not status
                else env
            )
        )
    elif status:
        error = env["errors"][0]
        print(error["code"], error["message"], error["recovery"], file=sys.stderr)
    elif not f.get("quiet"):
        if "items" in env:
            for item in env["items"]:
                print(
                    " ".join(
                        str(item[k])
                        for k in (
                            "id",
                            "revision",
                            "title",
                            "status",
                            "path",
                            "name",
                            "narrative",
                            "verdict",
                            "reason",
                        )
                        if k in item
                    )
                    or dump(item).strip()
                )
        else:
            result = env["result"]
            if env["command"] == "run diagnostics":
                print(dump(result).strip())
            else:
                print(result.get("usage") or dump(result).strip())
        for w in env["warnings"]:
            print(w, file=sys.stderr)
    return status


def daemon():
    return main(True)
