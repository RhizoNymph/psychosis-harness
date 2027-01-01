import re
import tomllib
from pathlib import Path

from .contract import digest, dump, require
from .domain import create, edit
from .journal import append
from .schema import check, editable, writable
from .storage import safe


def inventory(root, notebook):
    require(
        root.is_dir() and not root.is_relative_to(notebook),
        "Select a source directory",
        "UNTRUSTED_PATH",
    )
    sources = []
    sections = []
    for p in sorted(root.rglob("*.md")):
        if p.is_relative_to(notebook) or any(
            x.startswith(".") or x in ("node_modules", "vendor", "target", "papers")
            for x in p.relative_to(root).parts
        ):
            continue
        require(p.resolve() == p and p.is_file(), "Unsafe source", "UNTRUSTED_PATH")
        raw = p.read_bytes()
        name = p.relative_to(root).as_posix()
        sources.append({"path": name, "sha256": digest(raw)})
        for n, part in enumerate(re.split(r"(?m)(?=^#{1,6} )", raw.decode())):
            if part.strip():
                sections.append(
                    {
                        "source": name,
                        "section": str(n) + " " + part.splitlines()[0][:100],
                        "reason": "Map manually. Dates and interpretation require review.",
                    }
                )
    return sources, sections


def migrate(s, a, b, raw):
    if s.cmd == "migrate plan":
        root = Path(s.f["from"]).resolve()
        sources, sections = inventory(root, s.root)
        plan = {
            "schema_version": 1,
            "source_root": str(root),
            "base_transaction": s.snapshot,
            "sources": sources,
            "mappings": [],
            "unresolved_items": sections,
            "warnings": [],
            "week_changes": [],
            "base_revisions": {},
        }
        return (
            plan
            if s.f.get("body-only")
            else {"plan": plan, "digest": digest(dump(plan).encode())}
        )
    if s.cmd == "migrate rollback":
        s.operator()
        batch = a["batch"]
        require(
            re.fullmatch("IMPORT-[0-9a-f]{64}", batch),
            "Invalid batch",
            "INVALID_ARGUMENT",
        )
        path = safe(s.root, "imports/" + batch + ".toml")
        require(path.exists(), "Unknown batch", "NOT_FOUND")
        record = tomllib.loads(path.read_text())
        require(
            record["digest"] == s.f["expect-digest"], "Batch mismatch", "PLAN_CHANGED"
        )
        restored = []
        for i, n in record["revisions"].items():
            r = s.resolve(i)
            require(r["revision"] == n, "Edited after import", "REVISION_CONFLICT")
            if n == 1:
                r.setdefault("extensions", {})["migration"] = {
                    "withdrawn": True,
                    "batch": batch,
                }
            else:
                edit(s, r, editable(s.resolve(i + "@" + str(n - 1))), True)
            restored.append(i)
        if restored:
            append(
                s, {"event": "correction", "narrative": s.f["reason"], "refs": restored}
            )
        return {"batch_id": batch, "restored_ids": restored, "conflicts": []}
    h = digest(raw)
    batch = "IMPORT-" + h
    path = "imports/" + batch + ".toml"
    if s.cmd == "migrate apply":
        require(h == s.f["expect-digest"], "Reviewed bytes changed", "PLAN_CHANGED")
        s.operator()
        if safe(s.root, path).exists():
            return tomllib.loads((s.root / path).read_text())["receipt"]
    require(b["schema_version"] == 1, "Unsupported import schema", "UNSUPPORTED_SCHEMA")
    sources, sections = inventory(Path(b["source_root"]).resolve(), s.root)
    require(sources == b["sources"], "Source changed", "INPUT_DRIFT")
    require(
        b["base_transaction"] in s.transactions, "Missing base", "REVISION_CONFLICT"
    )
    for i, n in b["base_revisions"].items():
        require(s.resolve(i)["revision"] == n, "Stale base", "REVISION_CONFLICT")

    def keys(items):
        return {(x["source"], x["section"]) for x in items}

    require(
        keys(b["unresolved_items"]) | keys(b["mappings"]) == keys(sections),
        "Incomplete section coverage",
    )
    require(all(x.get("reason") for x in b["unresolved_items"]), "Explain deferrals")
    for m in b["mappings"]:
        k = m["target_kind"]
        i = m["target_key"]
        require(
            k
            in (
                "source",
                "direction",
                "concept",
                "finding",
                "state",
                "overview",
                "synthesis",
            )
            and m["provenance"],
            "Unsupported target or missing provenance",
        )
        if i in s.records:
            require(
                i in b["base_revisions"] and s.records[i]["kind"] == k,
                "Missing target base",
            )
        check(m["fields"], writable(k, i not in s.records))
    if s.cmd == "migrate check":
        return {
            "digest": h,
            "report": {
                "passed": True,
                "issues": [],
                "checks": [
                    {
                        "name": "sources",
                        "outcome": "pass",
                        "detail": "Fingerprints match",
                    }
                ],
            },
        }
    require(b.get("reviewed_by"), "Reviewer required")
    created = []
    updated = []
    for m in b["mappings"]:
        body = m["fields"]
        i = m["target_key"]
        body.update(retrospective=True, provenance=m["provenance"])
        if i in s.records:
            edit(s, s.resolve(i), body, True)
            updated.append(i)
        else:
            created.append(create(s, m["target_kind"], body)["id"])
    receipt = {
        "batch_id": batch,
        "created_ids": created,
        "updated_ids": updated,
        "unresolved_count": len(b["unresolved_items"]),
    }
    s.extra[path] = dump(
        {
            "plan": b,
            "receipt": receipt,
            "digest": h,
            "revisions": {
                i: s.records[i]["revision"] + int(i in updated)
                for i in created + updated
            },
        }
    ).encode()
    if created + updated:
        append(
            s,
            {
                "event": "work",
                "narrative": "Reviewed import " + batch,
                "refs": created + updated,
            },
        )
    return receipt
