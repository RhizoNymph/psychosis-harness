"""Portable evidence. Rebuild the same index from history or from inert blobs."""

import hashlib
import os
import re
import stat
import tomllib
from contextlib import contextmanager
from pathlib import Path

from .contract import REF, digest, fingerprint, generated, require
from .graph import links
from .storage import pin

ROOTS = {
    "finding",
    "experiment",
    "protocol",
    "artifacts",
    "freeze",
    "results",
    "run",
    "campaign",
    "replication",
}
KINDS = ROOTS | {"tool", "source"}
MAX_DOC = 64 * 1024**2


def check(test, message="Evidence mismatch"):
    require(test, message, "INPUT_DRIFT")


def safe(test):
    require(test, "Unsafe evidence path", "UNTRUSTED_PATH")


def checked(name):
    path = Path(name)
    safe(name and ".." not in path.parts and "\\" not in str(name))
    path = path.absolute()
    safe(not any(p.is_symlink() for p in (*reversed(path.parents), path)))
    return path


def relative(name):
    p = Path(name)
    safe(
        name
        and not p.is_absolute()
        and str(p) == name
        and ".." not in p.parts
        and "\\" not in name
        and p.parts
    )
    return p


@contextmanager
def directory(path):
    fd = os.open("/", os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def reader(fd, name):
    stream = os.fdopen(
        os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb"
    )
    try:
        info = os.fstat(stream.fileno())
        safe(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        return stream
    except Exception:
        stream.close()
        raise


def read(stream):
    data = stream.read(MAX_DOC + 1)
    check(len(data) <= MAX_DOC, "Evidence document too large")
    return data


def transfer(stream, sha, size=None, target=None):
    h = hashlib.sha256()
    total = 0
    while data := stream.read(1024**2):
        total += len(data)
        h.update(data)
        if target:
            target.write(data)
    check(h.hexdigest() == sha and size in (None, total), "Evidence bytes changed")
    return total


class Bundle:
    def __init__(self, fd):
        self.fd = fd
        self.names = set()

    def create(self, name):
        file = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=self.fd,
        )
        self.names.add(name)
        return os.fdopen(file, "wb")

    def write(self, name, data):
        if name not in self.names:
            with self.create(name) as f:
                f.write(data)

    def load(self, name):
        self.names.add(name)
        with reader(self.fd, name) as f:
            return read(f)


class Export(Bundle):
    def __init__(self, fd, s):
        super().__init__(fd)
        self.store = s
        self.copied = {}

    def record(self, ref):
        ident, rev = ref.split("@")
        row = self.store.history[ident][int(rev) - 1]
        check(row["id"] == ident and row["revision"] == int(rev))
        with (
            directory(checked(self.store.root / "history" / ident)) as fd,
            reader(fd, rev + ".toml") as stream,
        ):
            raw = read(stream)
        check(digest(raw) == row["sha256"], "Committed history changed")
        self.write(row["sha256"], raw)
        return raw

    def payload(self, row, path, receipt):
        src = self.store.root.parent / path
        safe(not src.is_relative_to(self.store.root))
        sha = row.get("sha256")
        if (path, sha) in self.copied:
            return self.copied[path, sha]
        checked(src)
        try:
            with directory(src.parent) as fd:
                f = reader(fd, src.name)
        except FileNotFoundError:
            return None
        with f:
            if receipt is not None:
                data = read(f)
                check(
                    fingerprint(tomllib.loads(data.decode())) == fingerprint(receipt),
                    "Receipt changed",
                )
                sha = digest(data)
                self.write(sha, data)
                return sha, len(data)
            if sha in self.names:
                size = transfer(f, sha, row.get("bytes"))
            else:
                with self.create(sha) as out:
                    size = transfer(f, sha, row.get("bytes"), out)
            self.copied[path, sha] = (sha, size)
            return sha, size


class Offline(Bundle):
    def __init__(self, fd):
        super().__init__(fd)
        data = self.load("manifest.toml")
        self.sha = digest(data)
        check(
            self.load("manifest.sha256") == (self.sha + "\n").encode(),
            "Manifest checksum mismatch",
        )
        self.manifest = tomllib.loads(data.decode())
        self.records = {x["ref"]: x["sha256"] for x in self.manifest["records"]}
        self.files = {x["ref"]: x for x in self.manifest["files"]}
        self.sizes = {}

    def record(self, ref):
        sha = self.records[ref]
        check(re.fullmatch("[0-9a-f]{64}", sha))
        data = self.load(sha)
        check(digest(data) == sha, "Record changed")
        return data

    def payload(self, row, path, receipt):
        stored = self.files[row["ref"]]
        if stored["status"] == "missing":
            return None
        sha = stored["sha256"]
        check(re.fullmatch("[0-9a-f]{64}", sha) and row.get("sha256", sha) == sha)
        if receipt is not None:
            raw = self.load(sha)
            check(
                digest(raw) == sha
                and fingerprint(tomllib.loads(raw.decode())) == fingerprint(receipt)
            )
            return sha, len(raw)
        if sha not in self.sizes:
            self.names.add(sha)
            with reader(self.fd, sha) as f:
                self.sizes[sha] = transfer(f, sha)
        return sha, self.sizes[sha]


class Trace:
    """Walk heads and their pinned dependencies once, including cycles.

    Load heads before following references to index artifact ownership. Only
    fetch historical payloads when a pin selects them. The offline pass uses
    the same walk, with no workspace paths opened and no manifest links trusted.
    """

    def __init__(self, bundle, project, snapshot, heads):
        self.bundle = bundle
        self.heads = heads
        self.project = project
        self.snapshot = snapshot
        self.docs = {}
        self.hashes = {}
        self.queue = []
        self.owners = {}
        self.items = {}
        self.edges = []
        self.files = []
        self.gaps = []

    def doc(self, ref):
        if ref not in self.docs:
            check(re.fullmatch(REF, ref) and "@" in ref)
            raw = self.bundle.record(ref)
            r = tomllib.loads(raw.decode())
            check(pin(r) == ref and r["kind"] in KINDS and r["schema_version"] == 1)
            if r["kind"] in ROOTS:
                check(r["revision"] <= int(self.heads[r["id"]].split("@")[1]))
            self.docs[ref] = r
            self.hashes[ref] = digest(raw)
            self.queue.append(ref)
            if r["kind"] == "artifacts":
                for x in r.get("items", []):
                    key = x["id"] + "@" + str(r["revision"])
                    check(key not in self.items)
                    self.items[key] = x
                    if self.heads[r["id"]] == ref:
                        check(x["id"] not in self.owners)
                        self.owners[x["id"]] = r["id"]
        return self.docs[ref]

    def edge(self, src, relation, target):
        self.edges.append({"source": src, "relation": relation, "target": target})

    def follow(self, src, relation, target, expected=None):
        ident, _, rev = target.partition("@")
        if ident.startswith("AST-"):
            owner = self.owners[ident]
            table = owner + "@" + rev if rev else self.heads[owner]
            self.doc(table)
            ref = ident + "@" + table.split("@")[1]
            item = self.items[ref]
            if ref not in self.hashes:
                self.hashes[ref] = item.get("sha256", "")
                self.edge(ref, "registered_in", table)
                self.artifact(ref, item)
            r = item
        else:
            ref = target if rev else self.heads[ident]
            r = self.doc(ref)
        self.edge(src, relation, ref)
        if expected is not None:
            check(rev and self.hashes[ref] == expected, "Frozen dependency changed")
        return r

    def file(self, ref, role, status=None, receipt=None, **kwargs):
        row = dict(ref=ref, role=role, **kwargs)
        if status is None:
            path = relative(row["path"])
            if receipt is None:
                check(re.fullmatch("[0-9a-f]{64}", row["sha256"]))
            found = self.bundle.payload(row, path, receipt)
            if found:
                sha, size = found
                check(row.get("bytes", size) == size)
                row.update(sha256=sha, bytes=size)
                status = "included"
            else:
                status = "missing"
        if status != "included":
            self.gaps.append({"ref": ref, "reason": status})
        self.files.append(dict(row, status=status))

    def artifact(self, ref, x):
        status = None
        if "path" not in x:
            status = "external" if "uri" in x else "missing"
        else:
            p = relative(x["path"])
            parts = [s.lower() for s in p.parts]
            if parts[0] == ".research-outputs":
                safe(
                    len(parts) >= 6
                    and p.parts[1] == self.project
                    and x.get("producer_run")
                )
            elif any(s.startswith(".") for s in parts):
                status = "excluded"
            if x["role"] in ("config", "environment") or any(
                s
                in {
                    "config",
                    "trust",
                    "runner",
                    "credentials",
                    "secrets",
                    "operator.toml",
                    "grants.toml",
                    "policy.toml",
                    "id_rsa",
                    "id_ed25519",
                }
                or s.startswith(("config.", "trust.", "credentials.", "secrets."))
                for s in parts
            ):
                status = "excluded"
            if not x.get("sha256"):
                status = "unhashed"
        self.file(
            ref,
            x["role"],
            status,
            **{k: x[k] for k in ("path", "sha256", "bytes") if k in x},
        )
        if "producer_run" in x:
            producer = self.follow(ref, "producer_run", x["producer_run"])
            if x.get("path", "").startswith(".research-outputs/"):
                check(
                    any(
                        y.get("artifact_ref", "").partition("@")[0] == x["id"]
                        and all(y[k] == x[k] for k in ("path", "sha256", "bytes"))
                        for y in producer.get("outputs", [])
                    ),
                    "Unlinked sealed artifact",
                )

    def sealed(self, ref, r):
        receipt = r.get("receipt")
        if not receipt:
            self.gaps.append({"ref": ref, "reason": "no_receipt"})
            return
        m = r["manifest"]
        check(
            receipt["job"] == r["job_id"] and receipt["plan_digest"] == r["plan_digest"]
        )
        for part in (self.project, receipt["job"], receipt["lease"]):
            safe(relative(part).name == part)
        base = f".research-outputs/{self.project}/{receipt['job']}/{receipt['lease']}"
        self.file(
            ref + "/receipt", "receipt", receipt=receipt, path=base + "/receipt.toml"
        )
        self.edge(ref, "receipt", ref + "/receipt")
        outputs = []
        observations = []
        for plan, step in zip(m["steps"], receipt["steps"], strict=True):
            name = step["step"]
            safe(relative(name).name == name)
            check(plan["name"] == name)
            folder = base + "/" + name + "/"
            key = ref + "/receipt/" + name
            self.edge(ref + "/receipt", "step", key)
            self.file(
                key, "result", path=folder + "result.toml", sha256=step["result_sha256"]
            )
            pins = {}
            for product in step["outputs"]:
                path = folder + str(relative(product["path"]))
                if r["kind"] == "run":
                    ast = r["output_artifacts"][len(outputs)]
                    pins[product["name"]] = ast
                    item = self.follow(key, "product", ast)
                    check(
                        item["producer_run"] == r["id"]
                        and all(
                            item[k] == v
                            for k, v in {
                                "path": path,
                                "bytes": product["bytes"],
                                "sha256": product["sha256"],
                            }.items()
                        )
                    )
                    outputs.append(dict(product, path=path, artifact_ref=ast))
                else:
                    label = key + "/" + product["name"]
                    self.edge(key, "product", label)
                    self.file(
                        label,
                        "output",
                        path=path,
                        sha256=product["sha256"],
                        bytes=product["bytes"],
                    )
                    outputs.append(dict(product, path=path))
            for obs in step["observations"]:
                observations.append(
                    dict(obs, artifact_ref=pins[obs["artifact"]]) if pins else obs
                )
        if r["kind"] == "replication":
            observations = {x["metric"]: x for x in observations}
        else:
            check(len(outputs) == len(r["output_artifacts"]))
        check(
            fingerprint(outputs) == fingerprint(r["outputs"])
            and fingerprint(observations) == fingerprint(r["observations"]),
            "Publication mismatch",
        )

    def external(self, ref, r):
        """External reports have no worker receipt or native execution plan."""
        m = r["manifest"]
        check(
            "job_id" not in r
            and "receipt" not in r
            and r["execution_status"] == "succeeded"
            and m.get("finding") == r["finding"]
            and re.fullmatch(r"FND-[0-9]{6,}@[1-9][0-9]*", r["finding"])
        )
        if "version" not in m:
            # jobs.record binds this exact projection of the pinned finding.
            f = self.doc(r["finding"])
            check(fingerprint(m) == r["plan_digest"], "Plan digest mismatch")
            expected = {
                "finding": r["finding"],
                "recipe": f["reproduction"],
                "claim": f["claim"],
                "evidence": f.get("evidence", []),
            }
            check(
                fingerprint(expected) == r["plan_digest"],
                "External report does not match pinned finding",
            )
            reason = "external"
        else:
            # Imported v1 reports use a distinct plan format. The original
            # digest scheme is unknown. Validate all available input anchors
            # and keep the report explicitly outside verified coverage.
            check(
                type(m["version"]) is int
                and m["version"] == 1
                and set(m)
                == {
                    "version",
                    "finding",
                    "method",
                    "environment",
                    "limits",
                    "inputs",
                    "document_sha256",
                    "experiment_sha256",
                }
                and all(
                    isinstance(m[k], str) and m[k].strip()
                    for k in ("method", "environment", "limits")
                )
                and all(
                    isinstance(h, str) and re.fullmatch("[0-9a-f]{64}", h)
                    for h in (
                        r["plan_digest"],
                        m["document_sha256"],
                        m["experiment_sha256"],
                    )
                )
                and isinstance(m["inputs"], list)
                and m["inputs"],
                "Malformed legacy external report",
            )
            for item in m["inputs"]:
                check(
                    isinstance(item, dict)
                    and set(item) == {"ref", "sha256"}
                    and isinstance(item["ref"], str)
                    and re.fullmatch(r"AST-[0-9]{6,}@[1-9][0-9]*", item["ref"])
                    and isinstance(item["sha256"], str)
                    and re.fullmatch("[0-9a-f]{64}", item["sha256"]),
                    "Malformed external input",
                )
                self.follow(ref, "inputs", item["ref"], item["sha256"])
            reason = "unverified_legacy_external_plan"
        self.gaps.append({"ref": ref, "reason": reason})

    def visit(self, ref):
        r = self.docs[ref]
        kind = r["kind"]
        if kind == "artifacts":
            if self.heads[r["id"]] == ref:
                for item in r.get("items", []):
                    self.follow(ref, "items", item["id"])
            return
        for edge, _, target in links(r, r):
            if target.startswith(("AST-", "EXP-", "RUN-", "CMP-", "REP-", "FND-")) or (
                target.startswith("TOOL-") and "@" in target
            ):
                self.follow(ref, re.sub(r"\[\d+\]", "", edge["source_field"]), target)
        if kind == "experiment":
            # Snapshot context is distinct from the finding's own citations
            # and from the original documents pinned at freeze time.
            for field in ("results", "artifacts"):
                self.follow(ref, "snapshot." + field, r["id"] + "." + field)
            if r["id"] + ".freeze" in self.heads:
                self.follow(ref, "freeze", r["id"] + ".freeze")
        if kind == "replication" and r.get("origin") == "external":
            self.external(ref, r)
            return
        if "manifest" in r and kind in ("freeze", "run", "replication"):
            m = r["manifest"]
            check(fingerprint(m) == r["plan_digest"], "Plan digest mismatch")
            if m.get("version") == 1 and kind == "replication":
                self.sealed(ref, r)
                return
            for target, sha in m["documents"].items():
                self.follow(ref, "documents", target, sha)
            if kind == "freeze":
                for target in ("experiment", "protocol", "artifacts"):
                    check(r[target] in m["documents"])
                    self.follow(ref, target, r[target])
                for field, values in [
                    ("inputs", m["inputs"]),
                    ("pins", m.get("graph", {}).get("pins", {})),
                ]:
                    for target, sha in values.items():
                        self.follow(ref, field, target, sha)
            elif kind == "run":
                fr = self.doc(r["freeze_ref"])
                check(
                    m["freeze_ref"] == r["freeze_ref"]
                    and m["experiment"] == r["experiment"]
                    and m["freeze_digest"] == fr["plan_digest"]
                    and fr["id"] == r["experiment"] + ".freeze"
                    and m["documents"] == fr["manifest"]["graph"]["pins"]
                    and m["steps"] == fr["manifest"]["graph"]["execution"]["steps"]
                    and m["inputs"] == r["input_artifacts"]
                    and r["tool_ref"] == m["tools"][0]
                )
        if kind in ("run", "replication"):
            self.sealed(ref, r)

    def build(self):
        check(re.fullmatch("TXN-[0-9]{6,}", self.snapshot))
        for ident, ref in sorted(self.heads.items()):
            r = self.doc(ref)
            check(r["id"] == ident and r["kind"] in ROOTS)
        for ref in self.queue:
            self.visit(ref)
        records = [
            {"ref": k, "kind": v["kind"], "sha256": self.hashes[k]}
            for k, v in self.docs.items()
        ]
        return {
            "version": 1,
            "project_uuid": self.project,
            "snapshot": self.snapshot,
            "heads": self.heads,
            "records": records,
            "links": self.edges,
            "files": self.files,
            "gaps": self.gaps,
            "complete": not self.gaps,
        }


def report(m, sha):
    return {
        "manifest_sha256": sha,
        "snapshot": m["snapshot"],
        "complete": m["complete"],
        "gaps": m["gaps"],
    }


def export(s, name):
    path = checked(name)
    safe(
        not path.is_relative_to(s.root)
        and not {".research-outputs", ".config", ".git", ".ssh"}.intersection(
            path.parts
        )
    )
    heads = {k: pin(v) for k, v in sorted(s.records.items()) if v["kind"] in ROOTS}
    with directory(path.parent) as parent:
        require(not path.exists(), "Bundle destination exists", "REQUEST_CONFLICT")
        os.mkdir(path.name, 0o700, dir_fd=parent)
        with directory(path) as fd:
            b = Export(fd, s)
            try:
                m = Trace(b, s.uuid, s.snapshot, heads).build()
                data = generated(m).encode()
                check(len(data) <= MAX_DOC, "Manifest too large")
                b.write("manifest.toml", data)
                sha = digest(data)
                b.write("manifest.sha256", (sha + "\n").encode())
                return report(m, sha)
            except Exception:
                for entry in b.names:
                    os.unlink(entry, dir_fd=fd)
                os.rmdir(path.name, dir_fd=parent)
                raise


def verify(name, expected):
    with directory(checked(name)) as fd:
        b = Offline(fd)
        check(expected in (None, b.sha), "Unexpected manifest digest")
        m = b.manifest
        rebuilt = Trace(b, m["project_uuid"], m["snapshot"], m["heads"]).build()
        check(fingerprint(rebuilt) == fingerprint(m), "Evidence index mismatch")
        check(set(os.listdir(fd)) == b.names, "Unexpected bundle entries")
        return dict(report(m, b.sha), integrity=True, verified=m["complete"])
