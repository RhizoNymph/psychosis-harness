"""Single-process Linux execution and receipt publication. No shell or fallback."""

import csv
import io
import os
import selectors
import signal
import stat
import subprocess
import tempfile
import threading
import time
import tomllib
from pathlib import Path

from .contract import digest, dump, fingerprint, generated, parse_doc, require
from .execution import (
    TYPES,
    exact,
    file_budget,
    file_limit_diagnostic,
    runner,
    verified_bytes,
    verified_input,
)
from .storage import sync, write


def directory(s, j, create=False):
    root = s.root.parent
    for part in (".research-outputs", s.uuid, j["id"]):
        require(
            Path(part).name == part and part not in ("..", "."),
            "Invalid output key",
            "UNTRUSTED_PATH",
        )
        root = root / part
        require(
            not root.is_symlink() and not root.is_relative_to(s.root),
            "Unsafe output store",
            "UNTRUSTED_PATH",
        )
        if create:
            root.mkdir(mode=0o700, exist_ok=True)
            sync(root.parent)
    lease = j["lease_owner"]
    require(str(__import__("uuid").UUID(lease)) == lease, "Invalid lease")
    return root / lease


def read_regular(p, cap):
    require(not p.is_symlink() and p.is_file(), "Missing result file", "JOB_FAILED")
    with p.open("rb") as f:
        st = os.fstat(f.fileno())
        require(
            stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= cap,
            "Product limit or unexpected link",
            "JOB_FAILED",
        )
        data = f.read(cap + 1)
    require(len(data) <= cap, "Oversized product", "JOB_FAILED")
    return data


def shape(data, spec):
    media = spec["media_type"]
    if media == "text/csv":
        text = data.decode()
        # Simple one-column files need no per-row Python objects. A newline
        # in every full half-limit block guarantees no field exceeds the CSV
        # limit. Delegate long fields and all CSV syntax to the strict reader.
        block = csv.field_size_limit() // 2
        if (
            text
            and block > 0
            and not text.startswith("\n")
            and not any(c in text for c in (",", '"', "\r", "\n\n"))
            and all(
                text.find("\n", i, i + block) >= 0
                for i in range(0, len(text) - block + 1, block)
            )
        ):
            end = text.find("\n")
            header = [text if end < 0 else text[:end]]
            require(
                header == spec.get("columns", header),
                "CSV shape mismatch",
                "JOB_FAILED",
            )
            return
        rows = csv.reader(io.StringIO(text), strict=True)
        header = next(rows, [])
        require(
            header
            and len(set(header)) == len(header)
            and header == spec.get("columns", header)
            and all(len(r) == len(header) for r in rows),
            "CSV shape mismatch",
            "JOB_FAILED",
        )
    elif media == "text/plain":
        data.decode()
    elif media == "application/toml":
        parse_doc(data)


def prepare(s, m, step, work, products):
    t = s.resolve(step["tool_ref"])
    a = t["adapter"]
    for name in ["inputs", "outputs", "scratch"]:
        (work / name).mkdir(mode=0o700)
    program = work / "program"
    program.write_bytes(verified_bytes(s, a["code_entry"]))
    program.chmod(0o500)
    inputs = []
    for spec in a["inputs"]:
        ref = step["input_bindings"][spec["name"]]
        if ref in products:
            data = products[ref]
            sha256 = digest(data)
        else:
            data, sha256 = verified_input(s, ref)
        shape(data, spec)
        path = "inputs/" + spec["path"]
        (work / path).write_bytes(data)
        inputs.append(
            {
                "name": spec["name"],
                "path": path,
                "media_type": spec["media_type"],
                "sha256": sha256,
                "bytes": len(data),
            }
        )
    req = {
        "interface_version": 1,
        "step": step["name"],
        "unit_key": m["unit_key"],
        "inputs": inputs,
        "parameters": step["parameters"],
        "outputs": [
            {k: v[k] for k in ("name", "path", "media_type")} for v in a["outputs"]
        ],
    }
    if "cell" in m:
        req["condition"] = m["cell"]["condition"]
        if a["seed_mode"] == "explicit":
            req["seed"] = m["cell"]["seed"]
    # Keep the existing wire format for pinned executables.
    (work / "request.toml").write_text(dump(req))
    files = ["outputs/result.toml"] + ["outputs/" + x["path"] for x in a["outputs"]]
    for path in [*files, "scratch/data"]:
        (work / path).touch(mode=0o600, exist_ok=False)
    return t, files


class LaunchUnavailable(OSError):
    """The operating system declined process creation before any step ran."""


def start(work, tool, files, limits, cpu):
    # Landlock grants writes to precisely these pre-created inodes. File caps
    # partition the aggregate budget even for sparse files and concurrent opens.
    cap = file_budget(limits, len(files))["per_file_bytes"]
    require(cap > 0, "Insufficient output allowance", "LIMIT_UNSUPPORTED")
    with runner().open("rb") as f:
        require(
            digest(f.read()) == tool["adapter"]["profile_digest"],
            "Launcher changed",
            "INPUT_DRIFT",
        )
        argv = [
            f"/proc/self/fd/{f.fileno()}",
            str(os.getpid()),
            str(cpu),
            str(limits["memory_bytes"]),
            str(cap),
            str(len(files)),
            *files,
            *tool["arguments"],
        ]
        return subprocess.Popen(
            argv,
            pass_fds=(f.fileno(),),
            cwd=work,
            env={"LANG": "C", "TZ": "UTC"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )


def cancel(proc):
    # Only this unreaped child can own the process group. Fork and clone are denied.
    if proc.returncode is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()


def poll(proc, deadline, control, log_limit):
    counts = {"stdout": 0, "stderr": 0}
    next_check = 0
    try:
        with selectors.DefaultSelector() as sel:
            for key in counts:
                sel.register(getattr(proc, key), selectors.EVENT_READ, key)
            while True:
                now = time.monotonic()
                require(now < deadline, "wall_seconds", "JOB_FAILED")
                if now >= next_check:
                    control("launched" if not next_check else None)
                    next_check = now + 0.25
                for key, _ in sel.select(0.02):
                    data = os.read(key.fd, 65536)
                    counts[key.data] += len(data)
                    if not data:
                        sel.unregister(key.fd)
                if proc.returncode is None:
                    pid, rc, usage = os.wait4(proc.pid, os.WNOHANG)
                    if pid:
                        proc.returncode = os.waitstatus_to_exitcode(rc)
                if proc.returncode is not None and not sel.get_map():
                    break
        return {
            "exit_code": proc.returncode,
            "peak_bytes": usage.ru_maxrss * 1024,
            "cpu_seconds": usage.ru_utime + usage.ru_stime,
            "log_bytes": counts,
            "truncated": any(n > log_limit for n in counts.values()),
        }
    finally:
        cancel(proc)
        proc.stdout.close()
        proc.stderr.close()


def collect(folder, a, unit, step, limit):
    raw = read_regular(folder / "result.toml", min(limit, 1024**2))
    result = parse_doc(raw)
    exact(result, "interface_version artifacts observations")
    require(
        type(result["interface_version"]) == int and result["interface_version"] == 1,
        "Unknown result contract",
    )
    require(
        {p.name for p in folder.iterdir()}
        == {"result.toml", *(x["path"] for x in a["outputs"])},
        "Unexpected file",
    )
    files = {}
    rows = []
    observations = []
    require(
        len(result["artifacts"]) == len(a["outputs"])
        and len(result["observations"]) == len(a["observations"]),
        "Missing or extra measurements",
    )
    for row, spec in zip(result["artifacts"], a["outputs"], strict=True):
        exact(row, "name path media_type")
        require(all(row[k] == spec[k] for k in row), "Undeclared product")
        data = read_regular(folder / row["path"], limit)
        shape(data, spec)
        files[row["name"]] = data
        rows.append(dict(row, sha256=digest(data), bytes=len(data), step=step))
    for obs, spec in zip(result["observations"], a["observations"], strict=True):
        exact(obs, "metric unit unit_key n artifact locator", "value missing_reason")
        require(
            obs["metric"] == spec["metric"]
            and obs["unit"] == spec["unit"]
            and obs["unit_key"] == unit
            and type(obs["n"]) == int
            and obs["n"] > 0
            and obs["artifact"] in files
            and isinstance(obs["locator"], str)
            and obs["locator"].strip(),
            "Invalid measurement identity",
        )
        require(("value" in obs) != ("missing_reason" in obs), "Ambiguous measurement")
        if "value" in obs:
            require(
                type(obs["value"]) == TYPES[spec["type"]], "Incorrect measurement type"
            )
        else:
            require(
                isinstance(obs["missing_reason"], str)
                and obs["missing_reason"].strip(),
                "Explain missing value",
            )
        observations.append(obs)
    return files, {
        "step": step,
        "outputs": rows,
        "observations": observations,
        "result_sha256": digest(raw),
    }


def execute(s, j, control, progress):
    m = j["trigger_snapshot"]
    limits = m["limits"]
    start_time = time.monotonic()
    dest = directory(s, j, True)
    require(not dest.exists(), "Attempt already sealed", "RECOVERY_CONFLICT")
    temp = Path(tempfile.mkdtemp(dir=dest.parent, prefix=".incomplete-"))
    products = {}
    steps = []
    used = 0
    cpu = 0
    for step in m["steps"]:
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            t, files = prepare(s, m, step, work, products)
            control()
            require(
                cpu < limits["cpu_seconds"] and used < limits["output_bytes"],
                "Budget exhausted",
                "JOB_FAILED",
            )
            remaining = dict(limits, output_bytes=limits["output_bytes"] - used)
            deadline = start_time + limits["wall_seconds"]
            require(
                time.monotonic() < deadline and limits["cpu_seconds"] - cpu >= 1,
                "Insufficient remaining budget",
                "JOB_FAILED",
            )
            try:
                proc = start(
                    work, t, files, remaining, int(limits["cpu_seconds"] - cpu)
                )
            except BlockingIOError as exc:
                if not progress:
                    raise LaunchUnavailable() from exc
                raise
            # pidfd keeps a delayed timeout from ever signalling a reused numeric PID.
            try:
                fd = os.pidfd_open(proc.pid)
            except OSError:
                cancel(proc)
                raise

            def timeout(pidfd=fd):
                try:
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass

            timer = threading.Timer(max(0, deadline - time.monotonic()), timeout)
            timer.start()
            try:
                stats = poll(proc, deadline, control, limits["log_bytes"])
            finally:
                timer.cancel()
                timer.join()
                os.close(fd)
            stats = file_limit_diagnostic(stats, remaining, len(files))
            progress.append(stats)
            control("collecting")
            require(
                stats["exit_code"] in t["acceptable_exit_codes"],
                "Unexpected process exit",
                "JOB_FAILED",
            )
            cpu += stats["cpu_seconds"]
            require(cpu <= limits["cpu_seconds"], "CPU budget exhausted", "JOB_FAILED")
            folder = temp / step["name"]
            folder.mkdir()
            for path in files:
                data = read_regular(work / path, remaining["output_bytes"])
                used += len(data)
                require(used <= limits["output_bytes"], "Output limit", "JOB_FAILED")
                write(folder / Path(path).name, data)
            fresh, receipt = collect(
                folder,
                t["adapter"],
                m["unit_key"],
                step["name"],
                limits["output_bytes"],
            )
            products.update(fresh)
            steps.append(dict(receipt, usage=stats))
    control()
    receipt = {
        "version": 1,
        "job": j["id"],
        "lease": j["lease_owner"],
        "plan_digest": j["execution_digest"],
        "steps": steps,
        "usage": {
            "wall_seconds": time.monotonic() - start_time,
            "cpu_seconds": cpu,
            "output_bytes": used,
            "peak_bytes": max(x["peak_bytes"] for x in progress),
        },
    }
    write(temp / "receipt.toml", generated(receipt).encode())
    for p in temp.rglob("*"):
        if p.is_file():
            p.chmod(0o400)
    sync(temp)
    temp.rename(dest)
    sync(dest.parent)
    return receipt


def reconcile(s, j):
    dest = directory(s, j)
    if not dest.exists():
        return None
    require(not dest.is_symlink(), "Unexpected receipt link", "INPUT_DRIFT")
    r = tomllib.loads(read_regular(dest / "receipt.toml", 4 * 1024**2).decode())
    m = j["trigger_snapshot"]
    require(
        r["version"] == 1
        and r["job"] == j["id"]
        and r["lease"] == j["lease_owner"]
        and r["plan_digest"] == fingerprint(m) == j["execution_digest"],
        "Receipt mismatch",
        "INPUT_DRIFT",
    )
    for step, row in zip(m["steps"], r["steps"], strict=True):
        t = s.resolve(step["tool_ref"])
        folder = dest / step["name"]
        require(
            not folder.is_symlink()
            and row["usage"]["exit_code"] in t["acceptable_exit_codes"],
            "Invalid completion",
            "INPUT_DRIFT",
        )
        _, actual = collect(
            folder,
            t["adapter"],
            m["unit_key"],
            step["name"],
            m["limits"]["output_bytes"],
        )
        require(
            all(actual[k] == row[k] for k in actual),
            "Sealed output changed",
            "INPUT_DRIFT",
        )
    return r


def publish(s, j, receipt):
    dest = directory(s, j)
    ref = (j["run_refs"] or j["replication_refs"])[0]
    run = s.resolve(ref)
    manifest = s.resolve(run["experiment"] + ".artifacts") if j["run_refs"] else None
    outputs = []
    values = []
    for step in receipt["steps"]:
        pins = {}
        for row in step["outputs"]:
            path = str((dest / step["step"] / row["path"]).relative_to(s.root.parent))
            item = dict(row, path=path)
            if manifest:
                i = s.alloc("AST")
                manifest.setdefault("items", []).append(
                    {
                        "id": i,
                        "role": "output",
                        "access": "local",
                        "description": row["name"],
                        "path": path,
                        "sha256": row["sha256"],
                        "bytes": row["bytes"],
                        "media_type": row["media_type"],
                        "producer_run": ref,
                    }
                )
                item["artifact_ref"] = pins[row["name"]] = (
                    f"{i}@{manifest['revision'] + 1}"
                )
            outputs.append(item)
        for obs in step["observations"]:
            values.append(
                dict(
                    obs, **({"artifact_ref": pins[obs["artifact"]]} if manifest else {})
                )
            )
    run.update(
        outputs=outputs,
        observations=values,
        output_artifacts=[x["artifact_ref"] for x in outputs if "artifact_ref" in x],
        receipt=receipt,
        usage=receipt["usage"],
        phase="published",
    )
    j.update(
        receipt_digest=fingerprint(receipt),
        phase="published",
        usage=receipt["usage"],
        truncated=any(x["usage"]["truncated"] for x in receipt["steps"]),
    )
    return values
