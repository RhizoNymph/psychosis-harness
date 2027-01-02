import csv
import shutil
import subprocess
import tomllib
import unittest
from pathlib import Path

from demo import BASE, Scratch, dump

from notebook_cli import backend
from notebook_cli.contract import Error, digest


class ProductTests(unittest.TestCase):
    def test_csv_shape(self):
        spec = {"media_type": "text/csv", "columns": ["value"]}
        for data in (
            b"value",
            b"value\n4",
            b"value\n2\n" + b"3\n" * 100000,
            b'value\r\n"a,b"\r\n',
            b'value\n"line\nbreak"\n',
            b"value\n" + b"x" * csv.field_size_limit(),
        ):
            backend.shape(data, spec)
        for data in (
            b"",
            b"\n",
            b"wrong\n4",
            b"value\n\n",
            b"value\n4,5",
            b'value\n"unclosed',
            b"value\n\xff",
            b"value\n" + b"x" * (csv.field_size_limit() + 1),
        ):
            with self.assertRaises((Error, csv.Error, UnicodeDecodeError)):
                backend.shape(data, spec)


def supported():
    import platform

    from notebook_cli.execution import capabilities

    if (
        platform.machine() != "x86_64"
        or not shutil.which("gcc")
        or not Path("/usr/include/seccomp.h").exists()
    ):
        return False
    if set(capabilities()["missing_controls"]) - {"operator-installed static launcher"}:
        return False
    return all(
        Path(
            subprocess.check_output(
                ["gcc", "-print-file-name=" + lib], text=True
            ).strip()
        ).is_file()
        for lib in ("libc.a", "libseccomp.a")
    )


@unittest.skipUnless(
    supported(),
    "Requires Linux x86-64, pidfd, seccomp, Landlock and static build dependencies",
)
class Runtime(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(Scratch())
        self.call = self.t.call
        self.runfile = self.t.trust.with_name("research-runner")
        subprocess.run(
            [
                "gcc",
                "-static",
                "-O2",
                BASE / "runtime/runner.c",
                "-lseccomp",
                "-o",
                self.runfile,
            ],
            check=True,
        )
        self.runfile.chmod(0o500)
        self.profile = digest(self.runfile.read_bytes())
        self.call("init --root research --name Execution --timezone UTC")
        self.call("source create --input fixtures/source.toml")
        self.call("direction create --input fixtures/direction.toml")
        self.call("experiment create --input fixtures/experiment.toml")
        self.assertEqual(
            self.call("tool capabilities")["result"]["default_profile"], self.profile
        )

    def policy(self, scope=None, operator=True):
        if scope:
            self.t.digests.append(scope["policy_digest"])
        self.t.trust.write_text(
            dump(
                {
                    "operator": operator,
                    "root": str(self.t.root),
                    "project_uuid": self.t.uuid,
                    "profiles": [self.profile],
                    "policy_digests": self.t.digests,
                }
            )
        )
        self.t.trust.chmod(0o600)

    def setup_design(self, name="summary", variant=None, sample="value\n2\n4\n6\n"):
        src = Path("fixtures/execution/" + name + ".c")
        if variant:
            src.write_text(variant(src.read_text()))
        subprocess.run(["gcc", "-static", "-O2", src, "-o", "code"], check=True)
        Path("sample.csv").write_text(sample)
        refs = []
        for rev, (path, role, media) in enumerate(
            [
                ("sample.csv", "input", "text/csv"),
                ("code", "code", "application/octet-stream"),
            ],
            1,
        ):
            r = self.call(
                f"artifact register EXP-000001 --input - --expect-revision {rev}",
                stdin=dump(
                    {
                        "path": path,
                        "role": role,
                        "access": "local",
                        "media_type": media,
                        "description": path,
                    }
                ),
            )["result"]
            refs.append(r["id"] + "@" + str(r["revision"]))
        tool = tomllib.loads(Path(f"fixtures/{name}-tool.toml").read_text())
        tool.update(
            code_artifacts=[refs[1]],
            executable_sha256=digest(Path("code").read_bytes()),
        )
        tool["adapter"].update(profile_digest=self.profile, code_entry=refs[1])
        self.tool = self.call(
            f"tool register --slug fixture-{name} --input -", stdin=dump(tool)
        )["result"]["id"]
        self.call("tool inspect " + self.tool)
        body = tomllib.loads(Path(f"fixtures/{name}-experiment.toml").read_text())
        x = body["protocol"]["execution"]
        if name == "paired":
            self.spec = x["campaign"]
            self.spec.update(experiment="EXP-000002", freeze_ref="EXP-000002.freeze@1")
        self.exp = self.call("experiment create --input -", stdin=dump(body))["result"][
            "id"
        ]
        cmd = f"experiment freeze {self.exp} --expect-revision 1"
        self.call(cmd + " --dry-run")
        self.call(cmd)
        self.cmd = f"run enqueue {self.exp} --tool {self.tool}"

    def approve(self, cmd, target):
        scope = self.call(cmd + " --dry-run --scope-only")
        self.policy(scope)
        apr = self.call(
            "approve " + target + " --input - --reason Reviewed", stdin=dump(scope)
        )["result"]["id"]
        self.policy(operator=False)
        return apr

    def execute(self):
        self.apr = self.approve(self.cmd, self.tool)
        return self.call(self.cmd + " --approval " + self.apr + " --request-id job1")[
            "result"
        ]

    def test_evidence_snapshot_context(self):
        self.setup_design()
        job = self.execute()
        self.call("researchd --root research --once")

        def record(ref):
            return self.call("show " + ref)["result"]["record"]

        def pin(ref):
            return ref + "@" + str(record(ref)["revision"])

        run = pin(job["run_id"])
        product = record(run)["output_artifacts"][0]
        draft = self.call(
            "results draft " + self.exp + " --input - --body-only",
            stdin=dump({"runs": [run]}),
        )
        draft.update(outcome="supported", interpretation="Summary")
        self.call(
            "results record " + self.exp + " --input - --expect-revision 1",
            stdin=dump(draft),
        )

        def register(name):
            Path(name).write_text("raise RuntimeError('never execute')")
            rev = record(self.exp + ".artifacts")["revision"]
            artifact = self.call(
                f"artifact register {self.exp} --expect-revision {rev} --input -",
                stdin=dump(
                    {
                        "path": name,
                        "role": "report",
                        "access": "local",
                        "description": "Analysis",
                    }
                ),
            )["result"]
            return artifact["id"] + "@" + str(artifact["revision"])

        analysis = register("analysis.py")
        body = self.call("template finding --body-only")
        body["evidence"] = [
            {
                "key": "context",
                "relation": "qualifies",
                "experiment": pin(self.exp),
                "observation": "sample",
                "locator": "all",
            }
        ]
        snapshot = self.call("finding create --input -", stdin=dump(body))[
            "transaction"
        ]
        late = register("late.py")
        self.call("evidence export bundle --as-of " + snapshot)
        self.assertTrue(self.call("evidence verify bundle")["result"]["verified"])
        index = tomllib.loads(Path("bundle/manifest.toml").read_text())
        heads = index["heads"]
        reached = {heads["FND-000001"]}
        while True:
            targets = {
                edge["target"] for edge in index["links"] if edge["source"] in reached
            }
            if targets <= reached:
                break
            reached.update(targets)
        self.assertTrue(
            {
                heads[self.exp + ".results"],
                heads[self.exp + ".artifacts"],
                run,
                run + "/receipt",
                product,
                analysis,
            }
            <= reached
        )
        self.assertIn(
            {"source": heads[self.exp + ".results"], "relation": "runs", "target": run},
            index["links"],
        )
        self.assertNotIn(late, {x["ref"] for x in index["files"]})

    def test_summary(self):
        self.setup_design()

        def snapshot():
            return {p: p.read_bytes() for p in self.t.root.rglob("*") if p.is_file()}

        prior = snapshot()
        p = self.call(self.cmd + " --dry-run")["result"]
        self.assertFalse(p["runnable"])
        self.assertEqual(p, self.call(self.cmd + " --dry-run")["result"])
        self.call(self.cmd + " --dry-run --scope-only")
        self.assertEqual(prior, snapshot())
        job = self.execute()
        self.call("researchd --root research --once")
        self.call("job wait " + job["job_id"] + " --timeout-seconds 0")
        run = self.call("show " + job["run_id"])["result"]["record"]
        obs = run["observations"][0]
        self.assertEqual((obs["value"], obs["n"], obs["unit"]), (4.0, 3, "points"))
        out = self.call("run outputs " + run["id"])["items"][0]
        self.assertEqual(Path(out["path"]).read_bytes(), b"mean\n4.0\n")
        select = dump({"runs": [run["id"] + "@" + str(run["revision"])]})
        draft = self.call(
            "results draft " + self.exp + " --input - --body-only", stdin=select
        )
        draft.update(outcome="supported", interpretation="Fixture matched.")
        self.call(
            "results record " + self.exp + " --input - --expect-revision 1",
            stdin=dump(draft),
        )
        bundle = self.call("evidence export sealed")["result"]
        self.assertTrue(bundle["complete"], bundle)
        self.assertTrue(self.call("evidence verify sealed")["result"]["verified"])
        index = tomllib.loads(Path("sealed/manifest.toml").read_text())
        self.assertTrue(
            {"receipt", "result", "output"} <= {x["role"] for x in index["files"]}
        )
        for row in index["files"]:
            if row["role"] in {"receipt", "result", "output"}:
                blob = Path("sealed") / row["sha256"]
                data = blob.read_bytes()
                blob.write_bytes(b"tampered")
                self.call("evidence verify sealed", 4)
                blob.write_bytes(data)

        self.call("validate --strict --artifacts")
        self.call("reindex")
        self.call(
            "results record " + self.exp + " --input - --expect-revision 1",
            5,
            stdin=dump(draft),
        )
        cmd = "run replay " + run["id"]
        frozen = self.t.root / "experiments" / self.exp / "freeze.toml"
        before = frozen.read_bytes()
        apr = self.approve(cmd, self.tool)
        replay = self.call(cmd + " --approval " + apr)["result"]
        self.call("researchd --root research --once")
        compare = self.call("run compare " + run["id"] + " " + replay["run_id"])[
            "result"
        ]["comparison"]
        self.assertTrue(compare["byte_equal"] and compare["metric_agreement"])
        self.assertEqual(before, frozen.read_bytes())
        self.assertEqual(Path(out["path"]).read_bytes(), b"mean\n4.0\n")

    def test_count(self):
        self.setup_design("count")
        self.execute()
        self.call("researchd --root research --once")
        self.assertEqual(
            self.call("show RUN-000001")["result"]["record"]["observations"][0][
                "value"
            ],
            4,
        )

    def submit_campaign(self):
        self.setup_design("paired")
        plan = self.call("campaign plan --input - --body-only", stdin=dump(self.spec))
        Path("plan.toml").write_text(dump(plan))
        cmd = (
            "campaign submit --input plan.toml --request-id paired --expect-digest "
            + plan["plan_digest"]
        )
        apr = self.approve(cmd, self.exp + ".freeze")
        result = self.call(cmd + " --approval " + apr)["result"]
        self.assertEqual(result["cell_count"], 4)
        self.assertTrue(self.call(cmd + " --approval " + apr)["replayed"])
        cmp = result["campaign_id"]
        return cmp

    def test_campaign(self):
        cmp = self.submit_campaign()
        self.call("campaign pause " + cmp + " --expect-revision 1 --reason pause")
        self.assertEqual(
            self.call("researchd --root research --once")["result"]["processed"], 0
        )
        self.call("campaign resume " + cmp + " --expect-revision 2 --reason resume")
        self.assertEqual(
            self.call("researchd --root research --once")["result"]["processed"], 4
        )
        show = self.call("campaign show " + cmp)["result"]
        self.assertEqual(show["coverage"]["complete_pairs"], 2)
        restart = self.call("restart")["result"]
        row = restart["campaigns"]["items"][0]
        self.assertEqual(row["coverage"], show["coverage"])
        self.assertEqual(row["status"], "completed")
        self.assertEqual(row["outcome"], "pending")
        self.assertEqual(restart["jobs"]["by_status"]["succeeded"], 4)
        self.assertEqual(restart["pending_reviews"]["count"], 0)
        self.assertEqual(restart["recent_log"]["count"], 0)
        self.call(f"campaign members {row['ref']} --as-of {restart['snapshot']}")
        self.call(f"show {row['results']} --as-of {restart['snapshot']}")
        self.call("evidence export bundle")
        self.assertTrue(self.call("evidence verify bundle")["result"]["verified"])
        self.assertEqual(len(self.call("campaign members " + cmp)["items"]), 4)
        self.assertEqual(len(self.call("run list --campaign " + cmp)["items"]), 4)
        self.call(
            "results draft " + self.exp + " --input -",
            stdin=dump({"campaign": cmp + "@" + str(show["record"]["revision"])}),
        )

    def test_claim(self):
        self.check_claim("disagreed", 5.0)

    def test_matched_claim(self):
        self.check_claim("matched", 4.0)

    def test_missing_claim(self):
        self.check_claim(
            "inconclusive",
            4.0,
            lambda code: code.replace(
                "value=%.1f", "missing_reason='unavailable'"
            ).replace('",sum/n,n);', '",n);'),
        )

    def test_ambiguous_measurement(self):
        self.setup_design(
            variant=lambda code: code.replace(
                "value=%.1f", "value=%.1f\\nmissing_reason='unavailable'"
            )
        )
        self.execute()
        self.call("researchd --root research --once", 8)
        self.assertEqual(self.call("run outputs RUN-000001")["items"], [])

    def check_claim(self, verdict, value, variant=None):
        self.setup_design(variant=variant)
        body = tomllib.loads(Path("fixtures/finding.toml").read_text())
        body["evidence"][0].update(
            experiment=self.exp + "@2", runs=[], artifacts=["AST-000001@2"]
        )
        recipe = body["reproduction"]
        recipe.update(
            experiments=[self.exp + "@2"],
            unit_key="fixture-01",
            required_tools=[self.tool + "@1"],
            required_artifacts=["AST-000001@2"],
            source_runs=[],
            limits=tomllib.loads(Path("fixtures/summary-tool.toml").read_text())[
                "resource_limits"
            ],
        )
        recipe["steps"][0].update(
            inputs=["AST-000001@2"],
            outputs=["summary", "sample_mean"],
            parameters={"column": "value"},
            tool_ref=self.tool + "@1",
        )
        recipe["expected"][0].update(metric="sample_mean", unit="points", value=value)
        finding = self.call("finding create --input -", stdin=dump(body))["result"][
            "id"
        ]
        cmd = "finding reproduce " + finding + "@1"
        apr = self.approve(cmd, finding)
        rep = self.call(cmd + " --approval " + apr)["result"]["replication_id"]
        self.call("researchd --root research --once")
        r = self.call("show " + rep)["result"]["record"]
        self.assertEqual((r["verdict"], r["execution_status"]), (verdict, "succeeded"))
        self.call("evidence export bundle")
        self.assertTrue(self.call("evidence verify bundle")["result"]["verified"])
        self.assertEqual(self.call("run list")["items"], [])

    def test_wrong_units(self):
        self.setup_design(
            variant=lambda code: code.replace("unit='points'", "unit='seconds'")
        )
        self.execute()
        self.call("researchd --root research --once", 8)
        self.assertEqual(self.call("run outputs RUN-000001")["items"], [])

    def test_drift(self):
        self.setup_design()
        self.execute()
        Path("sample.csv").write_text("changed")
        self.assertEqual(
            self.call("researchd --root research --once")["result"]["processed"], 0
        )
        self.assertEqual(
            self.call("job show JOB-000001")["result"]["record"]["status"], "blocked"
        )

    def test_same_size_input_drift(self):
        self.setup_design()
        self.execute()
        path = Path("sample.csv")
        path.write_text(path.read_text().replace("2", "3"))
        self.assertEqual(
            self.call("researchd --root research --once")["result"]["processed"], 0
        )
        self.assertEqual(
            self.call("job show JOB-000001")["result"]["record"]["status"], "blocked"
        )

    def test_reconciliation(self):
        from unittest.mock import patch

        from notebook_cli import backend

        self.setup_design()
        self.execute()
        with (
            patch.object(backend, "reconcile", side_effect=SystemExit(9)),
            self.assertRaises(SystemExit),
        ):
            self.call("researchd --root research --once")
        self.assertEqual(
            self.call("researchd --root research --once")["result"]["processed"], 0
        )
        self.assertEqual(len(self.call("run outputs RUN-000001")["items"]), 1)
        self.assertEqual(len(self.call("job list")["items"]), 1)

    def test_campaign_cancel(self):
        cmp = self.submit_campaign()
        self.call("campaign cancel " + cmp + " --expect-revision 1 --reason Withdrawn")
        self.assertEqual(
            self.call("researchd --root research --once")["result"]["processed"], 0
        )
        self.assertEqual(
            self.call("campaign show " + cmp)["result"]["coverage"]["cancelled"], 4
        )

    def test_interrupted_pair(self):
        from unittest.mock import patch

        from notebook_cli import backend

        cmp = self.submit_campaign()
        original = backend.start

        def start(work, *args):
            request = tomllib.loads((work / "request.toml").read_text())
            if request["unit_key"] == "u2" and request["condition"] == "variant":
                raise BlockingIOError()
            return original(work, *args)

        with patch.object(backend, "start", start):
            self.call("researchd --root research --once", 8)
        show = self.call("campaign show " + cmp)["result"]
        self.assertEqual(show["coverage"]["complete_pairs"], 1)
        restart = self.call("restart")["result"]
        self.assertEqual(restart["campaigns"]["totals"]["interrupted"], 1)
        self.assertEqual(restart["jobs"]["by_status"]["interrupted"], 1)
        job = show["record"]["cells"][-1]["attempts"][0]
        cmd = "job retry " + job + " --reason transient"
        self.call(cmd)
        self.call(cmd, 4)
        self.call("researchd --root research --once")
        coverage = self.call("campaign show " + cmp)["result"]["coverage"]
        self.assertEqual(
            (
                coverage["complete_pairs"],
                coverage["retried"],
                coverage["independent_units"],
            ),
            (2, 1, 2),
        )

    def test_blockers(self):
        self.setup_design()
        scope = self.call(self.cmd + " --dry-run --scope-only")
        self.call(self.cmd, 6)
        self.call(self.cmd + " --scope-only", 2)
        self.call(self.cmd + " --input - --dry-run", 4, stdin='seed_refs=["extra"]')
        self.policy(scope)
        scope["limits"]["cpu_seconds"] += 1
        self.call(
            "approve " + self.tool + " --reason Broader --input -", 5, stdin=dump(scope)
        )
        self.assertEqual(self.call("job list")["items"], [])

    def test_restricted_io(self):
        self.setup_design(
            variant=lambda code: (
                "#include <unistd.h>\n#include <sys/socket.h>\n"
                + code.replace(
                    "int main(void) {",
                    """int main(void) {
    if (fopen("/etc/passwd","r") || fopen("outputs/other.txt","w") ||
        fopen("inputs/sample.csv","w") || !symlink("program","outputs/link") ||
        socket(AF_INET,SOCK_STREAM,0)>=0 || fork()>=0) return 1;
    for(int n=0;n<6000;n++)fputc('x',stderr);
    fprintf(stderr,"private-diagnostic");""",
                )
            )
        )
        self.execute()
        self.call("researchd --root research --once")
        info = self.call("run diagnostics RUN-000001")["result"]
        self.assertTrue(info["truncated"])
        self.assertNotIn("private-diagnostic", dump(info))

    def test_excess_output(self):
        self.setup_design(
            variant=lambda code: code.replace(
                "if(!f)return 6;",
                """if(!f)return 6;
    for(int i=0;i<100000;i++)fputc('A',f);""",
            )
        )
        self.execute()
        self.call("researchd --root research --once", 8)
        self.assertEqual(self.call("run outputs RUN-000001")["items"], [])

    def test_running_cancel(self):
        from unittest.mock import patch

        from notebook_cli import backend

        self.setup_design(
            variant=lambda s: s.replace("int main(void) {", "int main(void) {for(;;){}")
        )
        self.execute()
        original = backend.start
        children = []

        def start(*args):
            proc = original(*args)
            children.append(proc)
            self.call("job cancel JOB-000001 --reason Stop")
            return proc

        with patch.object(backend, "start", start):
            self.call("researchd --root research --once")
        self.assertIsNotNone(children[0].poll())
        self.assertEqual(
            self.call("job show JOB-000001")["result"]["record"]["status"], "cancelled"
        )
        self.assertEqual(self.call("run outputs RUN-000001")["items"], [])

    def check_limit(self, key, old):
        for suffix in ["tool", "experiment"]:
            path = Path("fixtures/summary-" + suffix + ".toml")
            path.write_text(path.read_text().replace(key + " = " + old, key + " = 1"))
        self.setup_design(
            variant=lambda s: s.replace("int main(void) {", "int main(void) {for(;;){}")
        )
        self.execute()
        self.call("researchd --root research --once", 8)
        self.assertEqual(self.call("run outputs RUN-000001")["items"], [])

    def test_wall_limit(self):
        self.check_limit("wall_seconds", "10")

    def test_cpu_limit(self):
        self.check_limit("cpu_seconds", "5")

    def test_memory_limit(self):
        self.setup_design(
            variant=lambda s: (
                "#include <stdlib.h>\n"
                + s.replace(
                    "int main(void) {",
                    "int main(void) { void *volatile p=malloc(268435456); return p?99:42;",
                )
            )
        )
        self.execute()
        self.call("researchd --root research --once", 8)
        self.assertEqual(
            self.call("run diagnostics RUN-000001")["result"]["diagnostics"][0][
                "exit_code"
            ],
            42,
        )

    def test_unavailable_backend(self):
        self.setup_design()
        self.execute()
        self.runfile.chmod(0o400)
        self.assertNotIn("default_profile", self.call("tool capabilities")["result"])
        self.assertFalse(self.call("tool inspect " + self.tool)["result"]["trusted"])
        self.assertEqual(
            self.call("researchd --root research --once")["result"]["processed"], 0
        )
        self.assertEqual(
            self.call("job show JOB-000001")["result"]["record"]["status"], "blocked"
        )

    def test_lost_launch(self):
        from unittest.mock import patch

        from notebook_cli import backend

        self.setup_design()
        self.execute()
        with (
            patch.object(backend, "start", side_effect=SystemExit(2)),
            self.assertRaises(SystemExit),
        ):
            self.call("researchd --root research --once")
        self.assertEqual(
            self.call("researchd --root research --once")["result"]["processed"], 0
        )
        job = self.call("job show JOB-000001")["result"]["record"]
        self.assertEqual(job["status"], "unknown")
        restart = self.call("restart")["result"]
        self.assertEqual(restart["jobs"]["by_status"]["unknown"], 1)
        self.assertEqual(
            restart["jobs"]["recent_refs"]["unknown"], [f"JOB-000001@{job['revision']}"]
        )
        self.call(f"job events JOB-000001 --as-of {restart['snapshot']}")
        self.assertEqual(self.call("run outputs RUN-000001")["items"], [])
