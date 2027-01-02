"""Black-box contract assertions with isolated notebook snapshots."""

import datetime as dt
import shutil
import tomllib
import unittest
from pathlib import Path

from demo import BASE, Scratch, dump

CLI = tomllib.loads((BASE / "notebook_cli/CLI-SPEC.toml").read_text())
SPEC = tomllib.loads((BASE / "notebook_cli/RESEARCH-SPEC.toml").read_text())


def files(root):
    return {
        str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()
    }


def interface(t):
    commands = {c["path"]: c for c in CLI["command"]}
    assert len(commands) == len(CLI["command"])
    assert SPEC["handoff"]["version"] == CLI["contract"]["version"]
    for action in ["list", "show", "create", "edit", "transition"]:
        for noun in CLI["aliases"][
            "list_show" if action in ["list", "show"] else action
        ]:
            commands.setdefault(
                "research " + noun + " " + action, commands["research " + action]
            )
    actual = t.call("commands --limit 500")["items"]
    assert [x["path"] for x in actual] == sorted(commands)
    rows = []
    for item in actual:
        path = item["path"]
        c = commands[path]
        assert item["canonical"] == c["path"]
        opts = set(c["options"])
        for mode in [c["mode"]] + [k for k in ["page", "export"] if c.get(k)]:
            opts.update(CLI["registry"]["inherit"][mode])
        assert set(item["options"]) == {k for k in opts if k + "!" not in opts}
        assert set(item["result"]) == set(c["result"])
        assert t.call(path + " --help")["result"]["usage"]
        assert (
            t.call(path + " --unsupported", 2)["errors"][0]["code"] == "INVALID_OPTION"
        )
        if any(not x.endswith("?") for x in item["args"]) or any(
            x.endswith("!") for x in item["options"]
        ):
            t.call(path, 2)
        rows.append(
            {
                "path": path,
                "canonical": item["canonical"],
                "help": True,
                "registry": True,
                "unknown_flag": True,
            }
        )
    return rows


def cases(t):
    walkthrough = t.walkthrough()
    t.now += dt.timedelta(days=3)
    # Keep a copy of the fixture namespace and give each vector its own copy.
    shutil.copytree(t.root, "base")
    Path("edit.toml").write_text(dump(t.call("show DIR-000001 --body-only")))
    shutil.copy("fixtures/results.toml", "results.toml")
    results = []
    for case in CLI["case"]:
        name = case["name"]
        print(name, flush=True)
        shutil.rmtree(t.root)
        shutil.copytree("base", t.root)
        t.digests = []
        t.operator()
        if name == "conflicting-key":
            t.call(
                "log add --input - --request-id note-7", stdin=CLI["example"][2]["body"]
            )
        if name == "future":
            p = t.root / "project.toml"
            p.write_text(
                p.read_text().replace("schema_version = 1", "schema_version = 2")
            )
        if name == "recovery":
            stage = t.root / ".pending/TXN-999999"
            stage.mkdir()
            (stage / "intent.toml").write_text(
                dump(
                    {
                        "files": [
                            {
                                "path": "state.toml",
                                "before": "a" * 64,
                                "after": "b" * 64,
                            }
                        ]
                    }
                )
            )
        if name in ("timeout", "wrong-owner"):
            # Restore the snapshot before the result write or worker completion.
            txs = sorted((t.root / "history/transactions").glob("*.toml"))
            for file in reversed(txs):
                tx = tomllib.loads(file.read_text())
                if any(
                    x["id"] == "JOB-000001"
                    and x["revision"] == (2 if name == "timeout" else 3)
                    for x in tx["changes"]
                ):
                    break
                for row in tx["changes"]:
                    p = t.root / row["path"]
                    if "before_revision" in row:
                        shutil.copyfile(
                            t.root
                            / "history"
                            / row["id"]
                            / (str(row["before_revision"]) + ".toml"),
                            p,
                        )
                    else:
                        p.unlink(missing_ok=True)
                file.unlink()
        if name == "manual-plan":
            body = t.call("show FND-000001 --body-only")
            body["reproduction"]["execution"] = "manual"
            t.call("edit FND-000001 --expect-revision 1 --input -", stdin=dump(body))
        args = case["argv"]
        if name == "pinned-export":
            old = t.call("show DIR-000001@2 --body-only")
            current = t.call("show DIR-000001 --body-only")
            current["question"] = "Which evidence survives?"
            t.call("edit DIR-000001 --input - --expect-revision 3", stdin=dump(current))
        before = files(t.root)
        doc = t.call(args, case["exit"], stdin=CLI["example"][2]["body"])
        if "code" in case:
            assert doc["errors"][0]["code"] == case["code"], doc
        if case["exit"] or "--dry-run" in args or "--check" in args:
            assert files(t.root) == before
        if name in ("claim-preview", "replay-preview"):
            assert (
                not doc["result"]["runnable"]
                and doc["result"]["scope"]["policy_digest"]
                == doc["result"]["policy_digest"]
            )
        if name == "wrong-owner":
            assert doc["errors"][0]["actual"] == 1
        if name == "correction":
            assert t.call("show LOG-000001")["result"]["corrections"] == [
                doc["result"]["id"]
            ]
        if name == "alias":
            assert doc["command"] == "list" and len(doc["items"]) == 1
        if name == "stdin":
            replay = t.call(args, stdin=CLI["example"][2]["body"])
            assert replay["replayed"] and replay["transaction"] == doc["transaction"]
        if name == "pinned-export":
            assert (
                doc == old
                and doc["question"] != current["question"]
                and not {"id", "revision", "status", "ok"} & doc.keys()
            )
        if name == "qualified-template":
            assert set(doc) == {"experiment", "protocol"}
        results.append({"name": name, "exit": case["exit"], "passed": True})
    return results, walkthrough


if __name__ == "__main__":
    with Scratch() as t:
        rows = interface(t)
        vectors, walkthrough = cases(t)
        suite = unittest.defaultTestLoader.discover(
            str(BASE / "tests"), pattern="test_*.py"
        )
        from execution_demo import demo
        from test_runtime import supported

        from notebook_cli.contract import fingerprint

        def names(group):
            for x in group:
                if isinstance(x, unittest.TestSuite):
                    yield from names(x)
                else:
                    yield x.id()

        ids = list(names(suite))
        vector = SPEC["execution"]
        assert fingerprint(vector["vector_input"]) == vector["vector_sha256"]
        run = unittest.TextTestRunner().run(suite)
        if not run.wasSuccessful():
            raise SystemExit(1)
        coverage = [
            "Walkthrough TOML audit, generated types, malformed inputs and spec cache integrity",
            "Seven-day calendar, midnight and DST",
            "Backfill preview, reflow and corrections",
            "Direction cycle, finding movement and backlinks",
            "Inconclusive measurement and synthetic claim",
            "Artifact drift, freeze, replay and nonzero exit",
            "Concurrent CLI writers, retries and adoption",
            "Interrupted replacement, recovery, conflicting bytes, snapshot isolation and cache limits",
            "Interval scheduling, pause and duplicate occurrence",
            "Revocation, clone, failed invariant and trust denial",
            "Historical reads, correction, reviewed classification and bounded restart summaries",
            "Source drift, exact plan digest, replay and rollback",
            "Scratch walkthrough, contract vectors and error classes",
            "Generated 72 and 97 row example, ordering, diagnostics and drift. Archived CSV unavailable",
            "Matched, disagreed, invalid units and tolerance boundary",
            "Independence groups, external reports and scheduled checks",
            "Every path checked for registry and help. Success fixtures are selective",
            "Editable field filtering, pinned edits, conflict, pagination, migration checks and disagreement",
        ]
        ready = supported()
        checks = demo() if ready else []
        extra = [
            "Registry and help for all paths. Selective success and failure fixtures.",
            "Repeated unapproved plan, byte snapshot, scope export and dependency drift.",
            "Compiled summary and line count with independent declarations, CSV shape and metric units.",
            "Unavailable launcher, clone, revocation, wider limits, changed input including same-size drift, symlink recheck. Expiry matrix incomplete.",
            "File, memory, CPU, wall, diagnostics, cancellation, wrong units and syscall denials.",
            "Launch intent interruption, interrupted sealed publication, transaction recovery and duplicate requests. Some crash points untested.",
            "External agreement, disagreement, explicit missingness, ambiguous measurement rejection and legacy process failure. Null matrix incomplete.",
            "Restart coverage, four members, partial pairs, retry limit, duplicate submission, pause, resume and cancellation.",
            "Reviewed pinned draft, stale edit, replay, original output and freeze byte checks. Offline bundle verification for campaigns, replications and sealed products.",
            "Existing migration and historical reads. Combined legacy fixture not verified.",
            "Baseline occurrence deduplication and redacted diagnostics. Disclosure audit incomplete.",
            "Disposable installed launchers, parsed responses, output hash, strict validation, reindex and provenance.",
        ]
        report = {
            "baseline_tests": [x for x in ids if not x.startswith("test_runtime.")],
            "execution_tests": [x for x in ids if x.startswith("test_runtime.")],
            "unit_skipped": [t.id() for t, _ in run.skipped],
            "digest_vector_verified": True,
            "execution_demo": "passed" if checks else "skipped",
            "subprocess_check": checks,
            "execution_acceptance": [
                {
                    "id": f"E{i:02}",
                    "status": (
                        "skipped"
                        if not ready
                        else "tested"
                        if i in (3, 12)
                        else "partial"
                    ),
                    "coverage": x,
                }
                for i, x in enumerate(extra, 1)
            ],
            "command": rows,
            "case": vectors,
            "unit_tests": run.testsRun,
            "unit_failures": len(run.failures),
            "walkthrough": [
                {
                    "argv": step,
                    "changed": result["changed"],
                    "ok": result["ok"],
                    "command": result["command"],
                    "exit": 0,
                }
                for step, result in zip(
                    SPEC["walkthrough"]["steps"], walkthrough, strict=True
                )
            ],
            "acceptance": [
                {
                    "id": x["id"],
                    "name": x["name"],
                    "status": "partial",
                    "coverage": coverage[int(x["id"][1:]) - 1],
                }
                for x in SPEC["acceptance"]
            ],
        }
        (BASE / "test-report.toml").write_text(dump(report))
        print(len(rows), "paths and", len(vectors), "vectors")
