"""Offline subprocess demo. Install the launchers unchanged into a disposable venv."""

import hashlib
import shlex
import shutil
import subprocess
import tempfile
import tomllib
import venv
from pathlib import Path

import tomli_w
import tomlkit

BASE = Path(__file__).resolve().parents[1]


def install(root):
    app = root / "app"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(app / ".venv")
    site = next((app / ".venv/lib").glob("python*/site-packages"))
    for package in (tomlkit, tomli_w):
        shutil.copytree(
            Path(package.__file__).parent,
            site / package.__name__,
            ignore=shutil.ignore_patterns("__pycache__"),
        )
    shutil.copytree(
        BASE / "notebook_cli",
        app / "notebook_cli",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    for name in ("research", "researchd"):
        shutil.copy2(BASE / name, app / name)
    # Test-only account directory, scoped to the temporary interpreter. Production
    # never consults a user-provided environment variable to select trust.
    account = root / "test-account"
    (site / "test_account.py").write_text(
        "import pwd,types\n_original=pwd.getpwuid\npwd.getpwuid=lambda uid: types.SimpleNamespace(pw_dir="
        + repr(str(account))
        + ",pw_name=_original(uid).pw_name)\n"
    )
    (site / "test-account.pth").write_text("import test_account\n")
    policy = account / ".config/research"
    policy.mkdir(parents=True)
    launcher = policy / "research-runner"
    subprocess.run(
        [
            "gcc",
            "-O2",
            "-static",
            BASE / "runtime/runner.c",
            "-lseccomp",
            "-o",
            launcher,
        ],
        check=True,
    )
    launcher.chmod(0o500)
    return app, policy


def demo(verbose=False):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        app, policy = install(root)
        work = root / "workspace"
        work.mkdir()
        calls = []

        def command(line, body=None, expect=0):
            argv = shlex.split(line)
            binary = argv.pop(0) if argv[0] in ("research", "researchd") else "research"
            if verbose:
                print(binary, *argv, flush=True)
            if body is not None:
                argv += ["--input", "-"]
            proc = subprocess.run(
                [app / binary, *argv, "--format", "toml"],
                cwd=work,
                input=tomlkit.dumps(body) if body is not None else "",
                text=True,
                capture_output=True,
                timeout=30,
                check=False,
            )
            data = tomllib.loads(proc.stdout)
            assert proc.returncode == expect and not proc.stderr, (
                line,
                proc.returncode,
                data,
                proc.stderr,
            )
            calls.append({"command": line, "exit": proc.returncode, "parsed": True})
            return data.get("result", data)

        init = command("init --root research --name Scratch --timezone UTC")
        info = command("tool capabilities")
        assert (
            info["default_profile"]
            == hashlib.sha256((policy / "research-runner").read_bytes()).hexdigest()
        )
        direction = command(
            "direction create", command("template direction --body-only")
        )
        bundle = command("template experiment --body-only")
        bundle["experiment"]["directions"] = [direction["id"]]
        owner = command("experiment create", bundle)["id"]
        h = tomllib.loads((BASE / "notebook_cli/EXECUTION-HANDOFF.toml").read_text())
        (work / "sample.csv").write_text(h["tool_io"]["input_csv"])
        subprocess.run(
            [
                "gcc",
                "-O2",
                "-static",
                BASE / "fixtures/execution/summary.c",
                "-o",
                work / "summary",
            ],
            check=True,
        )
        refs = []
        for path, role, media in [
            ("sample.csv", "input", "text/csv"),
            ("summary", "code", "application/octet-stream"),
        ]:
            revision = command("show " + owner + ".artifacts")["record"]["revision"]
            item = command(
                f"artifact register {owner} --expect-revision {revision}",
                {
                    "path": path,
                    "description": role,
                    "role": role,
                    "access": "local",
                    "media_type": media,
                },
            )
            refs.append(item["id"] + "@" + str(item["revision"]))
        tool = tomllib.loads((BASE / "fixtures/summary-tool.toml").read_text())
        tool.update(
            executable_sha256=hashlib.sha256(
                (work / "summary").read_bytes()
            ).hexdigest(),
            code_artifacts=refs[1:],
        )
        tool["adapter"].update(
            code_entry=refs[1], profile_digest=info["default_profile"]
        )
        target = command("tool register --slug fixture-summary", tool)["id"]
        command("tool inspect " + target)
        e = tomllib.loads((BASE / "fixtures/summary-experiment.toml").read_text())
        e["experiment"]["directions"] = [direction["id"]]
        e["protocol"]["inputs"] = refs[:1]
        e["protocol"]["execution"]["steps"][0].update(
            inputs=refs[:1], input_bindings={"sample": refs[0]}, tool_ref=target + "@1"
        )
        exp = command("experiment create", e)
        freeze = f"experiment freeze {exp['id']} --expect-revision {exp['revision']}"
        command(freeze + " --dry-run")
        command(freeze + " --reason Reviewed")
        cmd = f"run enqueue {exp['id']} --tool {target}"
        preview = command(cmd + " --dry-run")
        assert not preview["runnable"] and preview["tools"] == [target + "@1"]
        scope = command(cmd + " --dry-run --scope-only")
        assert scope == preview["scope"]
        command(cmd, expect=6)

        def write_policy(operator):
            trust = policy / "trust.toml"
            trust.write_text(
                tomlkit.dumps(
                    {
                        "root": str(work / "research"),
                        "project_uuid": init["project_uuid"],
                        "operator": operator,
                        "profiles": [info["default_profile"]],
                        "policy_digests": [scope["policy_digest"]],
                    }
                )
            )
            trust.chmod(0o600)

        write_policy(True)
        grant = command(f"approve {target} --reason Reviewed", scope)
        write_policy(False)
        job = command(cmd + " --approval " + grant["id"] + " --request-id summary-test")
        command("researchd --root research --once")
        command("job wait " + job["job_id"] + " --timeout-seconds 0")
        summary = command("restart")
        assert summary["jobs"]["by_status"]["succeeded"] == 1
        assert summary["unresolved"]["pending_results"]["count"] == 2
        assert summary["pending_reviews"]["count"] == 0
        assert summary["recent_log"]["count"] == 0
        run = command("run show " + job["run_id"])["record"]
        assert run["observations"][0]["value"] == 4.0
        out = command("run outputs " + run["id"])["items"][0]
        data = (work / out["path"]).read_bytes()
        assert (
            data == h["tool_io"]["output_csv"].encode()
            and hashlib.sha256(data).hexdigest() == out["sha256"]
        )
        command("run diagnostics " + run["id"])
        selection = {"runs": [run["id"] + "@" + str(run["revision"])]}
        draft = "results draft " + exp["id"]
        assert command(draft, selection)["coverage"]["independent_units"] == 1
        reviewed = command(draft + " --body-only", selection)
        rev = command("show " + exp["id"] + ".results")["record"]["revision"]
        reviewed.update(
            outcome="supported",
            interpretation="The three synthetic inputs produced their expected mean.",
        )
        command(
            f"results record {exp['id']} --expect-revision {rev} --reason Reviewed",
            reviewed,
        )
        command("validate --strict --artifacts")
        command("reindex")
        assert (
            command("show " + out["artifact_ref"])["record"]["producer_run"]
            == run["id"]
        )
        assert command("path " + run["id"] + " " + refs[0])["found"]
        return calls


if __name__ == "__main__":
    print(len(demo(True)), "subprocess checks passed")
