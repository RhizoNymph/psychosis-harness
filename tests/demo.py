"""Run the handoff walkthrough in an isolated workspace with a synthetic operator."""

import contextlib
import datetime as dt
import io
import os
import shlex
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
from notebook_cli import main, storage
from notebook_cli.contract import SPEC, dump


class Scratch:
    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cwd = Path.cwd()
        self.base = Path(self.tmp.name)
        os.chdir(self.base)
        self.root = self.base / "research"
        self.trust = self.base / "operator.toml"
        self.digests = []
        shutil.copytree(BASE / "fixtures", "fixtures")
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(
            patch.object(storage, "trust_path", lambda: self.trust)
        )
        self.now = dt.datetime(2026, 12, 29, 18, tzinfo=dt.UTC)
        self.stack.enter_context(patch.object(main, "clock", lambda: self.now))
        return self

    def __exit__(self, *args):
        self.stack.close()
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def call(self, argv, expected=0, stdin=""):
        args = shlex.split(argv) if isinstance(argv, str) else argv.copy()
        if args[0] == "research":
            args.pop(0)
        service = args[0] == "researchd"
        if service:
            args.pop(0)
        if "--format" not in args and "--body-only" not in args:
            args += ["--format", "toml"]
        out = io.StringIO()
        with (
            patch.object(sys, "argv", ["research", *args]),
            patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin.encode()))),
            contextlib.redirect_stdout(out),
        ):
            status = main.main(service)
        result = tomllib.loads(out.getvalue())
        assert status == expected, (args, status, result)
        if "project_uuid" in result:
            self.uuid = result["project_uuid"]
        return result

    def operator(self, scope=None):
        if scope:
            self.digests.append(scope["policy_digest"])
        self.trust.write_text(
            dump(
                {
                    "root": str(self.root),
                    "project_uuid": self.uuid,
                    "operator": True,
                    "policy_digests": self.digests,
                }
            )
        )
        self.trust.chmod(0o600)

    def walkthrough(self, verbose=False):
        results = []
        for step in SPEC["walkthrough"]["steps"]:
            if verbose:
                print(step, flush=True)
            if " approve " in step:
                scope = results[-1]["result"]["scope"]
                self.operator(scope)
                Path(shlex.split(step)[4]).write_text(dump(scope))
            doc = self.call(step)
            results.append(doc)
            if " approve " in step:
                data = tomllib.loads(self.trust.read_text())
                data["operator"] = False
                self.trust.write_text(dump(data))
        assert results[-4]["result"]["record"]["verdict"] == "matched"
        assert results[-1]["result"]["report"]["passed"]
        for path in self.root.rglob("*"):
            if path.is_file():
                assert path.suffix == ".toml" and not path.is_symlink()
                tomllib.loads(path.read_text())
        return results


if __name__ == "__main__":
    with Scratch() as demo:
        demo.walkthrough(True)
        print("Both jobs succeeded. Fixture verdict matched. Strict validation passed.")
