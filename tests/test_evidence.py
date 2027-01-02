import tomllib
import unittest
from contextlib import chdir
from pathlib import Path
from unittest.mock import patch

from contract import files
from demo import Scratch, dump, storage

from notebook_cli.contract import digest, generated


class Evidence(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(Scratch())
        self.call = self.t.call
        self.call("init --root research --name Portable --timezone UTC")
        self.call("source create --input fixtures/source.toml")
        self.call("direction create --input fixtures/direction.toml")
        self.call("experiment create --input fixtures/experiment.toml")
        Path("analysis.py").write_text('open("EXECUTED", "w")')
        self.register(path="analysis.py", role="code")

    def register(self, **kw):
        rev = self.call("show EXP-000001.artifacts")["result"]["record"]["revision"]
        return self.call(
            f"artifact register EXP-000001 --expect-revision {rev} --input -",
            stdin=dump({"description": "Report", "access": "local", **kw}),
        )["result"]

    def test_history_and_trust_free_verification(self):
        self.call("experiment freeze EXP-000001 --expect-revision 1")
        Path("late.txt").write_text("post freeze")
        self.register(path="late.txt", role="report")
        body = self.call("template finding --body-only")
        body["evidence"] = [
            {
                "key": "analysis",
                "relation": "qualifies",
                "experiment": "EXP-000001@1",
                "artifacts": ["AST-000001@2"],
                "locator": "all",
                "observation": "sample",
            }
        ]
        snap = self.call("finding create --input -", stdin=dump(body))["transaction"]
        self.call("log add --event next --text unrelated")
        before = files(self.t.root)
        with (
            patch.object(storage, "local_policy", side_effect=AssertionError),
            patch.object(storage, "trust_path", side_effect=AssertionError),
        ):
            cmd = f"evidence export first --as-of {snap}"
            result = self.call(cmd)["result"]
            self.assertTrue(result["complete"])
            self.assertEqual(files(self.t.root), before)
            self.call(cmd.replace("first", "second"))
            self.assertEqual(files(Path("first")), files(Path("second")))
            m = tomllib.loads(Path("first/manifest.toml").read_text())
            self.assertEqual(m["snapshot"], snap)
            self.assertIn(
                {
                    "source": "FND-000001@1",
                    "relation": "evidence.artifacts",
                    "target": "AST-000001@2",
                },
                m["links"],
            )
            self.assertIn("EXP-000001.freeze@1", [r["ref"] for r in m["records"]])
            self.assertEqual(
                {x["ref"] for x in m["files"]},
                {"AST-000001@2", "AST-000001@3", "AST-000002@3"},
            )
            self.t.root.rename("detached")
            Path("analysis.py").unlink()
            self.assertTrue(
                self.call(
                    "evidence verify first --expect-digest " + result["manifest_sha256"]
                )["result"]["verified"]
            )
        self.assertFalse(Path("EXECUTED").exists())

    def test_partial(self):
        self.register(uri="https://invalid.example/material", version="v1", role="data")
        Path("analysis.py").unlink()
        r = self.call("evidence export partial")["result"]
        self.assertFalse(r["complete"])
        self.assertEqual({x["reason"] for x in r["gaps"]}, {"missing", "external"})
        check = self.call("evidence verify partial")["result"]
        self.assertFalse(check["complete"])
        self.assertFalse(check["verified"])
        self.assertTrue(check["integrity"])

    def test_tamper(self):
        self.call("evidence export out")
        self.call("evidence verify out --expect-digest " + "0" * 64, 4)
        root = Path("out")
        manifest = root / "manifest.toml"
        m = tomllib.loads(manifest.read_text())
        for entry in (m["files"][0], m["records"][0]):
            blob = root / entry["sha256"]
            raw = blob.read_bytes()
            blob.write_bytes(b"tamper")
            self.call("evidence verify out", 4)
            blob.unlink()
            self.call("evidence verify out", 7)
            blob.symlink_to("../analysis.py")
            self.call("evidence verify out", 7)
            blob.unlink()
            blob.write_bytes(raw)
        (root / "extra").touch()
        self.call("evidence verify out", 4)
        (root / "extra").unlink()
        m["links"][0]["target"] = "AST-000099@1"
        manifest.write_text(generated(m))
        self.call("evidence verify out", 4)
        (root / "manifest.sha256").write_text(digest(manifest.read_bytes()) + "\n")
        self.call("evidence verify out", 4)

    def test_unsafe(self):
        Path("alias").symlink_to(".")
        self.call("evidence export alias/export", 6)
        self.call("evidence export research/export", 6)
        self.call("evidence export export --root alias/research", 6)
        self.call("evidence export alias/../export", 6)
        self.call("evidence export fixtures", 5)
        p = Path("analysis.py")
        p.write_text("drift")
        self.call("evidence export export", 4)
        self.assertFalse(Path("export").exists())
        p.unlink()
        p.symlink_to("fixtures/source.toml")
        self.call("evidence export export", 6)
        self.assertFalse(Path("export").exists())

    def test_excluded(self):
        Path("settings").write_text("private")
        self.register(path="settings", role="config")
        self.assertFalse(self.call("evidence export out")["result"]["complete"])
        self.assertNotIn(b"private", files(Path("out")).values())
        self.assertEqual(
            self.call("evidence verify out")["result"]["gaps"][0]["reason"], "excluded"
        )

    def test_rehashed_protocol_breaks_freeze(self):
        self.call("experiment freeze EXP-000001 --expect-revision 1")
        self.call("evidence export out")
        manifest = Path("out/manifest.toml")
        m = tomllib.loads(manifest.read_text())
        rec = next(x for x in m["records"] if x["kind"] == "protocol")
        blob = manifest.parent / rec["sha256"]
        changed = blob.read_bytes() + b"\n# altered\n"
        blob.unlink()
        rec["sha256"] = digest(changed)
        (manifest.parent / rec["sha256"]).write_bytes(changed)
        manifest.write_text(generated(m))
        Path("out/manifest.sha256").write_text(digest(manifest.read_bytes()) + "\n")
        self.assertEqual(
            self.call("evidence verify out", 4)["errors"][0]["message"],
            "Frozen dependency changed",
        )

    def test_linked_discovery_never_falls_back_to_ancestor(self):
        Path("nested").mkdir()
        with chdir("nested"):
            root = Path("research")
            root.symlink_to("../research")
            self.call("evidence export bundle", 6)
            self.assertFalse(Path("bundle").exists())
            root.unlink()
            root.mkdir()
            (root / "project.toml").symlink_to("../../research/project.toml")
            self.call("evidence export bundle", 6)
            self.assertFalse(Path("bundle").exists())
            self.call("status")
