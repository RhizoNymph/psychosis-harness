import datetime as dt
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from contract import files
from demo import BASE, Scratch, dump, storage

from notebook_cli import contract, schema
from notebook_cli.science import evaluate


class SnapshotTests(unittest.TestCase):
    def test_parse_reuse_and_isolation(self):
        with patch.object(tomllib, "loads", wraps=tomllib.loads) as loads:
            parse = storage.snapshot_parser()
            text = '[[changes]]\nid = "A"'
            parse(text)["changes"][0]["id"] = "B"
            self.assertEqual(parse(text)["changes"][0]["id"], "A")
            self.assertEqual(loads.call_count, 1)
            self.assertEqual(parse(text.replace("A", "C"))["changes"][0]["id"], "C")
            self.assertEqual(loads.call_count, 2)

    def test_large_parser_entries_are_bounded(self):
        with patch.object(tomllib, "loads", wraps=tomllib.loads) as loads:
            parse = storage.snapshot_parser()
            for length in (9000, 150000):
                text = 'data = "' + "a" * length + '"'
                self.assertEqual(parse(text), parse(text))
            self.assertEqual(loads.call_count, 3)

    def test_spec_cache(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "__pycache__").mkdir()
        src = root / "TEST-SPEC.toml"
        src.write_text("n = 1")
        pin = contract.digest(src.read_bytes() + b'\0{"n":1}')
        cache = root / "__pycache__" / ("TEST-" + pin + ".json")
        with (
            patch.object(contract, "__file__", str(root / "contract.py")),
            patch.object(contract.sys, "dont_write_bytecode", False),
        ):
            self.assertEqual(contract.load("TEST", pin), {"n": 1})
            with patch.object(tomllib, "loads", side_effect=AssertionError):
                self.assertEqual(contract.load("TEST", pin), {"n": 1})
            cache.write_text('{"n":2}')
            self.assertEqual(contract.load("TEST", pin), {"n": 1})
            cache.write_text('{"n":1}')
            src.write_text("n = 3")
            self.assertEqual(contract.load("TEST", pin), {"n": 3})

    def test_generated_values(self):
        stamp = dt.datetime(2026, 1, 1, 2, 3, 4, 5, dt.UTC)
        record = {
            "instant": stamp,
            "nested": [{"when": stamp.astimezone(dt.timezone(dt.timedelta(hours=2)))}],
            "date": stamp.date(),
            "values": [False, 1, 1.5, 'quoted "\n# λ', {"empty": []}],
        }
        text = contract.generated(record)
        self.assertIn("2026-01-01T02:03:04.000005Z", text)
        self.assertIn("04:03:04.000005+02:00", text)
        self.assertEqual(tomllib.loads(text), record)

    def test_recheck_symlink_on_cached_path(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = storage.safe(root, "jobs/test.toml")
        path.parent.symlink_to(root, target_is_directory=True)
        with self.assertRaises(contract.Error) as exc:
            storage.safe(root, "jobs/test.toml")
        self.assertEqual(exc.exception.info["code"], "UNTRUSTED_PATH")

    def test_editable_keys_match_schema(self):
        for kind, model in schema.MODELS.items():
            record = dict.fromkeys(model)
            record.update(kind=kind, revision=1)
            self.assertEqual(set(schema.editable(record)), set(schema.writable(kind)))


class Notebook(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(Scratch())
        self.call = self.t.call
        self.call("init --name Scratch --root research --timezone America/Los_Angeles")

    def direction(self, title="Test"):
        return self.call(
            "direction create --input -",
            stdin=dump(
                {
                    "title": title,
                    "question": "What changes?",
                    "hypothesis": "A working hypothesis.",
                }
            ),
        )

    def test_calendar(self):
        for date in (
            "2026-12-30",
            "2026-12-30",
            "2026-12-31",
            "2027-01-02",
            "2027-01-05",
            "2027-01-09",
            "2027-01-11",
            "2027-01-20",
            "2027-02-03",
            "2027-01-09",
        ):
            self.call("log add --event work --text Recorded --date " + date)
        self.assertEqual(
            len(self.call("log list --from 2027-01-09 --to 2027-01-20")["items"]), 3
        )
        self.assertEqual(
            self.call("log week 1")["result"]["record"]["end_date"],
            dt.date(2027, 1, 20),
        )
        cmd = "log add --event question --text Earlier --date 2027-01-01"
        original = files(self.t.root)
        self.call(cmd, 5)
        self.assertFalse(self.call(cmd + " --dry-run")["result"]["runnable"])
        self.assertEqual(original, files(self.t.root))
        self.call(cmd + " --reflow")
        self.assertEqual(
            self.call("log week 2")["result"]["record"]["start_date"],
            dt.date(2027, 1, 20),
        )
        self.assertEqual(len({x["id"] for x in self.call("log timeline")["items"]}), 11)
        self.t.now = dt.datetime(2027, 2, 4, 18, tzinfo=dt.UTC)
        self.call("log correct LOG-000001 --reason typo --text New")
        self.assertEqual(
            self.call("show LOG-000001")["result"]["corrections"], ["LOG-000012"]
        )

    def test_dst(self):
        for instant, expected in [
            ("2026-03-08T07:59:59Z", "2026-03-07"),
            ("2026-03-08T10:00:00Z", "2026-03-08"),
            ("2026-11-01T01:15:00-07:00", "2026-11-01"),
            ("2026-11-01T01:15:00-08:00", "2026-11-01"),
        ]:
            doc = self.call("log add --event work --text Test --occurred-at " + instant)
            self.assertEqual(str(doc["result"]["date"]), expected)

    def test_concurrency(self):
        cmd = [
            str(BASE / "research"),
            "log",
            "add",
            "--event",
            "work",
            "--text",
            "Race",
            "--format",
            "toml",
        ]
        for keyed in (False, True):
            procs = [
                subprocess.Popen(
                    cmd + (["--request-id", "same"] if keyed else []),
                    stdout=subprocess.PIPE,
                )
                for _ in range(4)
            ]
            docs = [tomllib.loads(p.communicate()[0].decode()) for p in procs]
            self.assertTrue(all(d["ok"] for d in docs))
            self.assertEqual(len({d["transaction"] for d in docs}), 1 if keyed else 4)
        self.assertEqual(self.call("log list")["items"][0]["entry_count"], 5)

    def test_roundtrip(self):
        self.direction()
        self.direction("Other")
        page = self.call("direction list --limit 1")
        doc = self.call("direction show DIR-000001@1 --body-only")
        doc["question"] = "Revised?"
        data = dump(doc)
        args = "DIR-000001 --input - --request-id change --expect-revision 1"
        change = self.call("direction edit " + args, stdin=data)
        self.assertEqual(
            change["transaction"], self.call("edit " + args, stdin=data)["transaction"]
        )
        self.call("edit DIR-000001 --input - --expect-revision 1", 5, stdin=data)
        self.direction("Late")
        next_page = self.call("list direction --cursor " + page["next_cursor"])
        self.assertEqual(next_page["snapshot"], page["snapshot"])
        self.assertEqual(len(next_page["items"]), 1)
        self.assertEqual(
            self.call("show DIR-000001 --as-of " + page["snapshot"])["result"][
                "record"
            ]["question"],
            "What changes?",
        )
        self.call("list experiment --cursor " + page["next_cursor"], 2)

    def test_adoption(self):
        result = self.direction()["result"]
        path = self.t.root / result["path"]
        path.write_text(
            "# Comment\n" + path.read_text().replace("What changes?", "Modified?")
        )
        digest = self.call("scan")["result"]["digest"]
        self.call("scan --adopt --reason Reviewed --expect-digest " + digest)
        body = self.call("show DIR-000001 --body-only")
        self.assertEqual(body["question"], "Modified?")
        self.call(
            "edit DIR-000001 --input - --expect-revision 2",
            stdin=dump(dict(body, title="Changed")),
        )
        self.assertTrue(path.read_text().startswith("# Comment"))
        path.write_text("bad = [")
        self.call("validate --strict", 4)
        self.assertEqual(path.read_text(), "bad = [")

    def test_crash(self):
        self.t.operator()
        before = storage.write

        def fail(p, data):
            before(p, data)
            if p.parent.name == "directions" and ".pending" not in p.parts:
                raise OSError("interrupted")

        with patch.object(storage, "write", fail):
            self.call(
                "direction create --input -",
                7,
                stdin=dump({"title": "Test", "question": "Why?", "hypothesis": "Test"}),
            )
        self.call("direction list", 7)
        old = files(self.t.root)
        self.call("recover --dry-run")
        self.assertEqual(old, files(self.t.root))
        self.call("recover")
        self.assertEqual(len(self.call("direction list")["items"]), 1)
        self.assertEqual(len(self.call("log timeline")["items"]), 1)

    def test_migration(self):
        self.t.operator()
        folder = Path("legacy")
        folder.mkdir()
        p = folder / "scope.md"
        p.write_text("# Scope\nSome facts")
        plan = self.call("migrate plan --from legacy --body-only")
        entry = plan["unresolved_items"].pop()
        plan.update(
            reviewed_by="operator",
            mappings=[
                {
                    "source": entry["source"],
                    "section": entry["section"],
                    "target_kind": "direction",
                    "target_key": "scope",
                    "fields": {
                        "title": "Scope",
                        "question": "What?",
                        "hypothesis": "Unknown",
                    },
                    "provenance": ["scope.md"],
                }
            ],
        )
        data = dump(plan)
        h = self.call("migrate check --input -", stdin=data)["result"]["digest"]
        cmd = "migrate apply --input - --expect-digest " + h
        self.call(cmd, 5, stdin=data + "\n")
        p.write_text("Drift")
        self.call(cmd, 4, stdin=data)
        p.write_text("# Scope\nSome facts")
        result = self.call(cmd, stdin=data)
        self.assertFalse(self.call(cmd, stdin=data)["changed"])
        self.call(
            "migrate rollback "
            + result["result"]["batch_id"]
            + " --expect-digest "
            + h
            + " --reason test"
        )

    def test_automation(self):
        self.t.operator()
        p = self.call("project show PROJECT --body-only")
        p["daemon_enabled"] = True
        self.call("project edit PROJECT --expect-revision 1 --input -", stdin=dump(p))
        b = self.call("template automation --body-only")
        b.update(
            action="validate",
            trigger={"kind": "interval", "seconds": 60, "anchor": self.t.now},
        )
        self.call("automation create --input -", stdin=dump(b))
        self.call("automation enable AUT-000001 --reason Approved --expect-revision 1")
        self.t.now += dt.timedelta(minutes=1)
        self.call("daemon pause --reason Maintenance")
        cmd = "researchd --once --root research"
        self.assertEqual(self.call(cmd)["result"]["processed"], 0)
        self.call("daemon resume --reason Done")
        self.assertEqual(self.call(cmd)["result"]["processed"], 1)
        self.assertEqual(self.call(cmd)["result"]["processed"], 0)

    def test_artifact(self):
        self.direction()
        self.call("experiment create --input fixtures/experiment.toml")
        path = Path("sample.csv")
        path.write_text("x\n1\n")
        body = self.call("template artifact --body-only")
        cmd = "artifact register EXP-000001 --input - --expect-revision 1"
        self.call(cmd, 6, stdin=dump(dict(body, path="../other.csv")))
        self.call(cmd, stdin=dump(body))
        self.call("artifact verify AST-000001")
        self.call("experiment freeze EXP-000001 --expect-revision 1")
        self.call(
            "protocol edit EXP-000001.protocol --expect-revision 1 --input -",
            4,
            stdin=dump(self.call("show EXP-000001.protocol --body-only")),
        )
        path.write_text("x\n2\n")
        self.call("artifact verify AST-000001", 4)
        self.call("validate --strict --artifacts", 4)

    def test_disagreement(self):
        check = {
            "metric": "m",
            "unit": "rows",
            "role": "claim",
            "key": "test",
            "comparison": "absolute",
            "absolute_tolerance": 1,
            "value": 4,
        }
        p = {"expected": [check]}
        for x, want in [
            (3, "matched"),
            (5, "matched"),
            (6, "disagreed"),
            (None, "inconclusive"),
        ]:
            self.assertEqual(evaluate(p, {"m": {"value": x, "unit": "rows"}})[0], want)
        self.assertEqual(
            evaluate(p, {"m": {"value": 4, "unit": "ms"}})[0], "inconclusive"
        )

    def test_invalid(self):
        for data, code in [
            ("id=1", 4),
            ("a=nan", 4),
            ('title="a"\ntitle="b"', 2),
            ("question=[1]", 4),
        ]:
            self.call("direction create --input -", code, stdin=data)
        self.call("direction create --input fixtures/invalid.toml", 4)
        self.call("log add --date 2026-02-31 --text x --event question", 2)
        self.call("log add --text x --event invalid", 2)
        self.assertEqual(self.call("log list")["items"], [])


if __name__ == "__main__":
    unittest.main()
