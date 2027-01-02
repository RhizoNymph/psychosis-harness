import fcntl
import os
import pwd
import re
import shutil
import time
import tomllib
import uuid
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from zoneinfo import ZoneInfo

from .contract import REF, SLUG, SPEC, Error, digest, dump, generated, require
from .schema import CATEGORIES, SCHEMAS, schema, template

PREFIX = {
    "campaign": "CMP",
    "direction": "DIR",
    "experiment": "EXP",
    "finding": "FND",
    "decision": "DEC",
    "concept": "CON",
    "proposal": "PRP",
    "job": "JOB",
    "replication": "REP",
    "approval": "APR",
    "automation": "AUT",
}
SYN = {
    "THEORY": "current-theory",
    "RIVALS": "competing-theories",
    "CONFLICTS": "contradictions",
    "UNKNOWNS": "unknowns",
}
DIRECTORIES = [
    "campaigns",
    "logs",
    "directions",
    "experiments",
    "findings/reproduced",
    "findings/novel",
    "findings/unresolved",
    "replications",
    "decisions",
    "concepts",
    "synthesis",
    "schemas",
    "templates",
    "tools",
    "automations",
    "approvals",
    "jobs",
    "proposals",
    "history/transactions",
    "imports",
    "generated",
    ".pending",
] + ["prior-art/" + k for k in CATEGORIES]


def discover(value, reject_links=False):
    if value:
        return Path(value).resolve()
    cwd = Path.cwd()
    for p in (cwd, *cwd.parents):
        for root in [p, p / "research"]:
            m = root / "project.toml"
            if reject_links:
                require(
                    not root.is_symlink() and not m.is_symlink(),
                    "Linked notebook discovery candidate",
                    "UNTRUSTED_PATH",
                )
            if m.is_file() and not m.is_symlink():
                try:
                    if tomllib.loads(m.read_text()).get("kind") == "project":
                        return root.resolve()
                except ValueError:
                    continue
    raise Error("NO_PROJECT", "No notebook found", "Pass --root or use research init.")


@contextmanager
def lock(root, exclusive=True, lease=False):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(
                    fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
                )
                break
            except BlockingIOError:
                if lease or time.monotonic() > deadline:
                    raise Error(
                        "LEASE_CONFLICT" if lease else "LOCK_TIMEOUT", "Notebook busy"
                    )
                time.sleep(0.02)
        yield
    finally:
        os.close(fd)


def sync(p):
    fd = os.open(p, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name("." + uuid.uuid4().hex + ".toml")
    with tmp.open("xb") as h:
        h.write(data)
        h.flush()
        os.fsync(h.fileno())
    os.replace(tmp, p)
    sync(p.parent)


def hashfile(p):
    return digest(p.read_bytes()) if p.is_file() else ""


def pin(r):
    return r["id"] + "@" + str(r["revision"])


def account():
    return pwd.getpwuid(os.getuid())


def trust_path():
    return Path(account().pw_dir) / ".config/research/trust.toml"


def local_policy(root, project):
    p = trust_path()
    if (
        not p.exists()
        or p.is_symlink()
        or p.stat().st_mode & 0o077
        or p.stat().st_uid != os.getuid()
        or p.resolve().is_relative_to(root)
    ):
        return {}
    policy = tomllib.loads(p.read_text())
    if policy.get("root") == str(root) and policy.get("project_uuid") == project:
        return policy
    return {}


@lru_cache(maxsize=2048)
def _path_parts(root, name):
    p = Path(name)
    require(
        not p.is_absolute() and ".." not in p.parts and p.suffix == ".toml",
        "Unsafe notebook path",
        "UNTRUSTED_PATH",
    )
    return root / p, p.parts


def safe(root, name):
    # Reuse only the lexical work. A symlink may appear between calls.
    path, parts = _path_parts(root, name)
    q = os.fspath(root)
    for part in parts:
        q = os.path.join(q, part)
        require(not os.path.islink(q), "Symlink in notebook", "UNTRUSTED_PATH")
    return path


def replay(root, stage, preview=False):
    intent = stage / "intent.toml"
    if not intent.is_file():
        if not preview:
            shutil.rmtree(stage)
        return
    rows = tomllib.loads(intent.read_text())["files"]
    for row in rows:
        dest = safe(root, row["path"])
        require(
            hashfile(dest) in (row["before"], row["after"]),
            "Unexpected bytes during recovery",
            "RECOVERY_CONFLICT",
            path=row["path"],
        )
        if row["after"]:
            require(
                hashfile(safe(stage, "data/" + row["path"])) == row["after"],
                "Damaged staging",
                "RECOVERY_CONFLICT",
            )
    if preview:
        return
    for row in rows:
        dest = safe(root, row["path"])
        if hashfile(dest) == row["after"]:
            continue
        if row["after"]:
            write(dest, (stage / "data" / row["path"]).read_bytes())
        else:
            dest.unlink()
            sync(dest.parent)
    shutil.rmtree(stage)
    sync(stage.parent)


def pending(root):
    if not root.is_dir():
        return []
    require(not (root / ".pending").is_symlink(), "Unsafe staging", "UNTRUSTED_PATH")
    stages = sorted((root / ".pending").glob("TXN-*"))
    for stage in stages:
        require(
            stage.is_dir()
            and not stage.is_symlink()
            and not (stage / "intent.toml").is_symlink(),
            "Unsafe staging directory",
            "UNTRUSTED_PATH",
        )
    return stages


def initial(name, zone):
    empty = "No research recorded yet."
    yield (
        "PROJECT",
        "project",
        {
            "title": name,
            "project_uuid": str(uuid.uuid4()),
            "workspace_root": "..",
            "timezone": zone,
            "week_policy": "seven-research-days",
            "daemon_enabled": False,
        },
    )
    yield (
        "OVERVIEW",
        "overview",
        {
            "title": "Overview",
            "mission": empty,
            "scope": empty,
            "navigation": [
                {"label": k, "target": k, "purpose": "Read " + k.lower()}
                for k in ("STATE", "PRINCIPLES", "THEORY")
            ],
            "getting_started": "Run research brief",
            "conventions": "Use stable IDs.",
            "replay_instructions": "Preview with research run replay --dry-run",
            "research_plan": [],
        },
    )
    yield (
        "STATE",
        "state",
        {
            "title": "Working brief",
            "objective": empty,
            "knowledge_summary": empty,
            "active_directions": [],
            "active_experiments": [],
            "important_findings": [],
            "uncertainties": [],
            "next_actions": [],
            "blockers": [],
            "entry_points": [],
        },
    )
    yield (
        "PRINCIPLES",
        "principles",
        {
            "title": "Principles",
            "rules": [
                {
                    "key": str(i),
                    "statement": s,
                    "rationale": "Preserve scientific integrity.",
                    "enforcement": "review",
                }
                for i, s in enumerate(SPEC["records"]["principles"]["defaults"], 1)
            ],
        },
    )
    for i, label in SYN.items():
        yield (
            i,
            "synthesis",
            {
                "title": label.replace("-", " ").title(),
                "summary": empty,
                "evidence": [],
                "limitations": [],
                "next_tests": [],
            },
        )


def nested(r):
    for day in r.get("days", []):
        yield day, "day"
        for x in day["entries"]:
            yield x, "log"
    if r["kind"] == "artifacts":
        for x in r.get("items", []):
            yield x, "artifact"


def edit_document(source, r):
    import tomlkit

    doc = tomlkit.parse(source.decode())
    original = doc.unwrap()
    for key in list(doc):
        if key not in r:
            del doc[key]
    for key, v in r.items():
        if key not in original or original[key] != v or type(original[key]) != type(v):
            doc[key] = v
    return dump(doc).encode()


def copy_toml(value):
    # Parsed TOML is a tree. Only tables and arrays are mutable.
    if type(value) is dict:
        result = value.copy()
        for k, v in value.items():
            if type(v) is dict or type(v) is list:
                result[k] = copy_toml(v)
        return result
    if type(value) is list:
        return [copy_toml(v) for v in value]
    return value


def snapshot_parser():
    # Scope reuse to one daemon invocation. Always reread the files and key by
    # full contents so replacements are visible even with identical metadata.
    small = lru_cache(maxsize=1024)(tomllib.loads)
    large = lru_cache(maxsize=32)(tomllib.loads)

    def parse(text):
        # Keep long journals and campaign manifests from displacing the
        # many small transaction records. Never retain arbitrary-size input.
        if len(text) > 128 * 1024:
            return tomllib.loads(text)
        cached = small if len(text) <= 8192 else large
        # Transactions and records can both be mutated by a Store.
        return copy_toml(cached(text))

    return parse


class Store:
    def __init__(self, root, now, f, cmd, snapshot=None, *, parse=None):
        parse = parse or tomllib.loads
        self.parse = parse
        self.root = root
        self.now = now
        self.f = f
        self.cmd = cmd
        self.actor = f.get("actor", account().pw_name)
        self.uid = os.getuid()
        self.records = {}
        self.paths = {}
        self.history = {}
        self.transactions = {}
        self.counts = {}
        self.extra = {}
        self.raw = {}
        self.warnings = []
        self.preview = {}
        self.blockers = []
        self.required = []
        self.receipt = {}
        self.adopt = {}
        safe(root, "history/transactions/marker.toml")
        checked_paths = set()
        for p in sorted(
            (root / "history/transactions").glob("TXN-*.toml"),
            key=lambda x: int(x.stem[4:]),
        ):
            t = parse(safe(root, "history/transactions/" + p.name).read_text())
            self.transactions[t["id"]] = t
            for row in t["changes"]:
                i = row["id"]
                self.history.setdefault(i, []).append(row)
                self.paths[i] = row["path"]
                if row["path"] not in checked_paths:
                    safe(root, row["path"])
                    checked_paths.add(row["path"])
            self.counts = t["counters"].copy()
            if snapshot == t["id"]:
                break
        self.snapshot = next(reversed(self.transactions), None)
        if snapshot:
            require(
                self.snapshot == snapshot,
                "Unknown snapshot",
                "SNAPSHOT_EXPIRED" if "cursor" in f else "NOT_FOUND",
            )
        self.tx = f"TXN-{len(self.transactions) + 1:06}"
        if self.snapshot:
            require(
                self.snapshot == f"TXN-{len(self.transactions):06}",
                "Missing transaction history",
                "RECOVERY_CONFLICT",
            )
        for i, rows in self.history.items():
            row = rows[-1]
            data = self.image(row)
            self.records[i] = parse(data.decode())
            require(
                self.records[i]["id"] == i
                and self.records[i]["revision"] == row["revision"],
                "History mismatch",
                "RECOVERY_CONFLICT",
            )
            require(
                self.records[i].get("schema_version") == 1,
                "Unsupported document schema",
                "UNSUPPORTED_SCHEMA",
            )
        if not self.records:
            require(cmd == "init", "Not a research notebook", "NO_PROJECT")
            require(
                not root.exists() or not any(root.iterdir()),
                "Destination occupied",
                "REQUEST_CONFLICT",
            )
            for i, k, b in initial(f["name"], f["timezone"]):
                self.add(
                    k,
                    b,
                    i,
                    i.lower() + ".toml"
                    if i not in SYN
                    else "synthesis/" + SYN[i] + ".toml",
                )
        self.project = self.records["PROJECT"]
        self.uuid = self.project["project_uuid"]
        self.actor = f.get("actor", self.project.get("default_actor", self.actor))
        self.policy = {} if cmd == "evidence export" else local_policy(root, self.uuid)
        self.zone = ZoneInfo(self.project["timezone"])
        self.today = (
            (self.transactions[snapshot]["committed_at"] if snapshot else now)
            .astimezone(self.zone)
            .date()
        )
        self.old = copy_toml(self.records) if self.snapshot else {}
        self.txdata = {}

    def operator(self):
        if self.policy.get("operator") is not True:
            if self.f.get("dry-run"):
                self.blockers.append("Operator review required")
                self.required.append(self.cmd)
            else:
                raise Error(
                    "NOT_AUTHORIZED",
                    "Local operator review required",
                    "Configure the external trust file as described in operator.toml.",
                )

    def image(self, row):
        data = safe(
            self.root, f"history/{row['id']}/{row['revision']}.toml"
        ).read_bytes()
        require(
            digest(data) == row["sha256"], "Committed history changed", "INPUT_DRIFT"
        )
        return data

    def alloc(self, p):
        self.counts[p] = self.counts.get(p, 0) + 1
        return f"{p}-{self.counts[p]:06}"

    def add(self, k, b, i=None, path=None, slug=None):
        if not i:
            i = self.alloc(CATEGORIES[b["category"]] if k == "source" else PREFIX[k])
        require(i not in self.records, "Duplicate " + i, "REQUEST_CONFLICT")
        if path is None:
            folder = {
                "source": "prior-art/" + b.get("category", ""),
                "finding": "findings/"
                + (
                    "novel"
                    if b.get("classification") == "candidate-novel"
                    else b.get("classification", "")
                ),
            }.get(k, k + "s")
            slug = (
                slug
                or re.sub("[^a-z0-9]+", "-", b["title"].lower())
                .strip("-")[:64]
                .strip("-")
                or k
            )
            require(re.fullmatch(SLUG, slug), "Invalid slug")
            path = (
                f"{folder}/{i}-{slug}.toml"
                if k not in ("job", "approval", "campaign")
                else f"{folder}/{i}.toml"
            )
        r = {
            "schema_version": 1,
            "kind": k,
            "id": i,
            "revision": 1,
            "created_at": self.now,
            "updated_at": self.now,
            "created_by": self.actor,
        }
        r.update(b)
        self.records[i] = r
        self.paths[i] = path
        return r

    def of(self, k):
        return [v for v in self.records.values() if v["kind"] == k]

    def resolve(self, ref, kind=None):
        require(
            isinstance(ref, str) and re.fullmatch(REF, ref),
            "Malformed reference",
            "INVALID_REFERENCE",
        )
        i, _, rev = ref.partition("@")
        if i in self.transactions:
            require(
                kind in ("transaction", None) and not rev,
                "Invalid transaction reference",
                "INVALID_REFERENCE",
            )
            return self.transactions[i]
        r = self.records.get(i)
        if r is None and i.startswith(("AST-", "DAY-", "LOG-")):
            for parent in self.of("artifacts" if i.startswith("AST-") else "week"):
                if not any(
                    item["id"] == i or i in item.get("aliases", [])
                    for item, k in nested(parent)
                ):
                    continue
                if rev:
                    parent = self.resolve(parent["id"] + "@" + rev)
                for item, k in nested(parent):
                    if item["id"] == i or i in item.get("aliases", []):
                        r = dict(
                            item,
                            kind=k,
                            revision=parent["revision"],
                            owner_id=parent["id"],
                            title=item.get("description", item.get("narrative", i)),
                        )
                        break
                if not r:
                    raise Error("REVISION_NOT_FOUND", "Missing nested revision")
                break
        require(r, "Missing " + i, "NOT_FOUND", id=i)
        if rev and int(rev) != r["revision"]:
            row = next(
                (x for x in self.history.get(i, []) if x["revision"] == int(rev)), None
            )
            require(row, "Missing revision " + ref, "REVISION_NOT_FOUND")
            r = self.parse(self.image(row).decode())
        require(
            not kind or r["kind"] == kind,
            "Expected " + str(kind) + " for " + ref,
            "INVALID_REFERENCE",
        )
        return r

    def expect(self, r):
        n = self.f["expect-revision"]
        m = r["revision"]
        i = r["id"]
        if n != m:
            raise Error(
                "REVISION_CONFLICT",
                "Record changed",
                f"Run research diff {i}@{n} {i}@{m}",
                id=i,
                field="revision",
                expected=n,
                actual=m,
            )

    def changed(self):
        return sorted(
            i
            for i, r in self.records.items()
            if self.old.get(i) != r or i in self.adopt
        )

    def drift(self):
        out = {}
        for i, rows in self.history.items():
            p = safe(self.root, self.paths[i])
            h = hashfile(p)
            if h != rows[-1]["sha256"]:
                out[i] = h
        return out

    def prepare(self):
        for i in self.changed():
            if i in self.old:
                self.records[i].update(
                    revision=self.old[i]["revision"] + 1, updated_at=self.now
                )

    def commit(self, result):
        changes = []
        files = self.extra.copy()
        paths = set()
        if not self.snapshot:
            self.root.mkdir(parents=True, exist_ok=True)
            for d in DIRECTORIES:
                (self.root / d).mkdir(parents=True, exist_ok=True)
            rules = tomllib.loads(
                Path(__file__).with_name("automations.toml").read_text()
            )
            for rule in rules["automation"]:
                files[
                    "templates/automations/"
                    + rule["title"].lower().replace(" ", "-")
                    + ".toml"
                ] = dump(rule).encode()
            for k in SCHEMAS:
                if k.startswith("record/"):
                    files["schemas/" + k.split("/")[-1] + ".toml"] = dump(
                        schema(k)
                    ).encode()
                else:
                    files["templates/" + k[8:] + ".toml"] = dump(template(k)).encode()
        for i in self.changed():
            r = self.records[i]
            path = self.paths[i]
            old = self.history.get(i, [])
            source = self.adopt.get(i) or (
                self.image(old[-1]) if old else self.raw.get(i, b"")
            )
            # A byte match proves there is no user formatting to preserve.
            if not source or (
                i in self.old and source == generated(self.old[i]).encode()
            ):
                data = generated(r).encode()
            else:
                data = edit_document(source, r)
            require(
                self.parse(data.decode()) == r, "Serialization mismatch", "IO_ERROR"
            )
            row = {
                "id": i,
                "path": path,
                "revision": r["revision"],
                "sha256": digest(data),
                "transaction": self.tx,
                "actor": self.actor,
                "operation": self.cmd,
            }
            if old:
                prev = old[-1]
                row.update(
                    before_path=prev["path"],
                    before_revision=prev["revision"],
                    before_sha256=prev["sha256"],
                )
                if path != prev["path"]:
                    files[prev["path"]] = b""
                    paths.add(prev["path"])
            if self.f.get("reason"):
                row["reason"] = self.f["reason"]
            changes.append(row)
            paths.add(path)
            files[path] = data
            files[f"history/{i}/{r['revision']}.toml"] = data
        tx = dict(
            id=self.tx,
            kind="transaction",
            schema_version=1,
            committed_at=self.now,
            actor=self.actor,
            caller=self.uid,
            operation=self.cmd,
            changes=changes,
            ids=self.changed(),
            counters=self.counts,
            changed_paths=sorted(paths),
            **self.txdata,
        )
        if "reason" in self.f:
            tx.update(reason=self.f["reason"])
        if "expect-revision" in self.f:
            tx.update(expected_revision=self.f["expect-revision"])
        if self.receipt:
            tx.update(self.receipt, result=result)
        files["history/transactions/" + self.tx + ".toml"] = generated(tx).encode()
        stage = self.root / ".pending" / self.tx
        stage.mkdir(parents=True)
        rows = []
        for name, data in files.items():
            dest = safe(self.root, name)
            if dest.exists() and name not in {
                rows[-1]["path"] for rows in self.history.values()
            }:
                raise Error(
                    "RECOVERY_CONFLICT", "Would overwrite unmanaged file", path=name
                )
            if data:
                write(safe(stage, "data/" + name), data)
            rows.append(
                {
                    "path": name,
                    "before": hashfile(dest),
                    "after": digest(data) if data else "",
                }
            )
        for p, dirs, names in os.walk(stage, topdown=False):
            sync(p)
        sync(stage.parent)
        write(
            stage / "intent.toml",
            generated({"files": rows, "transaction": tx}).encode(),
        )
        replay(self.root, stage)
        return {"transaction": self.tx, "changed_paths": sorted(paths), "changed": True}
