"""Resolve versioned execution graphs without launching or changing the notebook."""

import ctypes
import os
import platform
import re
import signal
import struct

from . import storage
from .contract import CLI, digest, fingerprint, require
from .science import artifact_path
from .storage import pin

BACKEND = "linux-static-v1"
LIMITS = (
    "wall_seconds",
    "cpu_seconds",
    "memory_bytes",
    "processes",
    "scratch_bytes",
    "output_bytes",
    "log_bytes",
)
TYPES = {"float": float, "integer": int, "string": str, "bool": bool}
NAME = r"[A-Za-z][A-Za-z0-9_-]{0,79}"
FILE = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,120}"


def runner():
    return storage.trust_path().with_name("research-runner")


def capabilities():
    missing = []
    path = runner()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        missing.append("Linux x86-64")
    else:
        libc = ctypes.CDLL(None)
        if libc.syscall(444, 0, 0, 1) < 3:
            missing.append("Landlock ABI 3")
        if libc.prctl(21, 0, 0, 0, 0) < 0:
            missing.append("seccomp")
        try:
            fd = os.pidfd_open(os.getpid())
            os.close(fd)
        except (OSError, AttributeError):
            missing.append("pidfd")
    if (
        not path.is_file()
        or path.is_symlink()
        or not os.access(path, os.X_OK)
        or path.stat().st_mode & 0o022
        or path.stat().st_uid not in (0, os.getuid())
    ):
        missing.append("operator-installed static launcher")
    info = {
        "name": BACKEND,
        "available": not missing,
        "processes": 1,
        "network": False,
        "missing_controls": missing,
        "unsupported": CLI["execution"]["unsupported"]
        + ["arbitrary scratch filenames"],
    }
    if not missing:
        info["profile_digest"] = digest(path.read_bytes())
    return dict(
        backends=[{"name": "builtin", "available": True}, info],
        supported_limits=list(LIMITS) if not missing else [],
        missing_controls=missing,
        **({"default_profile": info["profile_digest"]} if not missing else {}),
    )


def exact(d, required, optional=""):
    required = set(required.split())
    require(
        isinstance(d, dict)
        and required <= d.keys()
        and d.keys() <= required | set(optional.split()),
        "Unexpected or missing execution fields",
    )


def table(rows, key):
    require(isinstance(rows, list), "Expected ordered declarations")
    names = {}
    for row in rows:
        name = row[key]
        require(
            re.fullmatch(NAME, name) and name not in names,
            "Invalid or duplicate " + key,
        )
        names[name] = row
    return names


def static_elf(data):
    require(
        data[:7] == b"\x7fELF\x02\x01\x01"
        and len(data) >= 64
        and struct.unpack_from("<HH", data, 16) == (2, 62),
        "Expected a static x86-64 ELF executable",
    )
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    require(
        size == 56 and 0 < count <= 128 and offset + count * size <= len(data),
        "Invalid ELF headers",
    )
    require(
        all(
            struct.unpack_from("<I", data, offset + n * size)[0] not in (2, 3)
            for n in range(count)
        ),
        "Dynamic loaders and dependency lookup unsupported",
    )


def verified_input(s, ref):
    item = s.resolve(ref, "artifact")
    require(
        "@" in ref and 0 <= item.get("bytes", 0) <= 64 * 1024**2 and item.get("path"),
        "Use a pinned local artifact up to 64 MiB",
    )
    # Verify the exact buffer used by the caller, even if the file changed
    # size after registration. Do not pre-hash it in a separate pass.
    with artifact_path(s, item).open("rb") as stream:
        data = stream.read(item["bytes"] + 1)
    require(
        len(data) == item["bytes"] and digest(data) == item["sha256"],
        "Staging integrity mismatch",
        "INPUT_DRIFT",
        id=ref,
    )
    return data, item["sha256"]


def verified_bytes(s, ref):
    return verified_input(s, ref)[0]


def descriptor(s, t, verify=True):
    a = t["adapter"]
    exact(
        a,
        "interface_version backend profile_digest code_entry parameter_schema inputs outputs observations deterministic seed_mode",
    )
    require(
        type(a["interface_version"]) == int
        and a["interface_version"] == 1
        and a["backend"] == BACKEND,
        "Unsupported adapter",
        "UNSUPPORTED_SCHEMA",
    )
    require(
        all(
            re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}", arg)
            for arg in t["arguments"]
        ),
        "Only fixed public argument tokens are allowed",
    )
    require(
        t["executable"] == "program"
        and t["cwd"] == "."
        and not t["network"]
        and not any(
            t.get(k)
            for k in (
                "environment_keys",
                "allowed_reads",
                "allowed_writes",
                "output_checks",
            )
        ),
        "Use the closed static file interface",
    )
    require(
        t["code_artifacts"] == [a["code_entry"]]
        and "@" in a["code_entry"]
        and re.fullmatch("[a-f0-9]{64}", a["profile_digest"]),
        "Invalid adapter pins",
    )
    require(
        type(a["deterministic"]) == bool
        and a["seed_mode"] == ("none" if a["deterministic"] else "explicit"),
        "Explicit seeds required for stochastic code",
    )
    require(
        t.get("acceptable_exit_codes")
        and all(type(x) == int and 0 <= x < 125 for x in t["acceptable_exit_codes"]),
        "Invalid success exit codes",
    )
    require(
        all(type(x) == int and x > 0 for x in t.get("resource_limits", {}).values()),
        "Invalid resource limits",
    )
    for k, v in a["parameter_schema"].items():
        exact(v, "type required", "min max allowed")
        require(
            re.fullmatch(NAME, k)
            and v["type"] in TYPES
            and type(v["required"]) == bool,
            "Invalid parameter declaration",
        )
        if v["type"] in ("integer", "float"):
            require(
                "allowed" in v or "min" in v and "max" in v and v["min"] <= v["max"],
                "Bound numeric parameters",
            )
        if v["type"] == "string":
            require(v.get("allowed"), "Enumerate permitted strings")
    for group in ("inputs", "outputs", "observations"):
        for x in table(
            a[group], "metric" if group == "observations" else "name"
        ).values():
            if group == "observations":
                exact(x, "metric unit type required")
                require(
                    x["type"] in TYPES and x["unit"].strip(),
                    "Invalid measurement schema",
                )
            else:
                exact(x, "name path media_type required", "columns")
                require(
                    re.fullmatch(FILE, x["path"])
                    and x["path"] != "result.toml"
                    and x["media_type"]
                    in (
                        "text/csv",
                        "text/plain",
                        "application/octet-stream",
                        "application/toml",
                    ),
                    "Unsupported file declaration",
                )
            require(x["required"] is True, "Only required products supported")
        if group != "observations":
            require(
                len({x["path"] for x in a[group]}) == len(a[group]),
                "Duplicate product path",
            )
    if verify:
        item = s.resolve(a["code_entry"], "artifact")
        require(
            item["role"] == "code" and item["sha256"] == t["executable_sha256"],
            "Code identity changed",
            "INPUT_DRIFT",
        )
        static_elf(verified_bytes(s, a["code_entry"]))
    return a


def bindings(s, x, limits):
    exact(
        x,
        "interface_version unit_key steps products observations",
        "campaign coverage_policy",
    )
    require(
        type(x["interface_version"]) == int and x["interface_version"] == 1,
        "Unknown execution interface",
        "UNSUPPORTED_SCHEMA",
    )
    require(
        re.fullmatch(NAME, x["unit_key"]) and 1 <= len(x["steps"]) <= 16,
        "Invalid unit or step count",
    )
    require(
        x.get("coverage_policy", "complete") == "complete",
        "Only complete coverage is supported",
    )
    products = table(x["products"], "name")
    metrics = table(x["observations"], "metric")
    require(
        not products.keys() & metrics.keys() and metrics,
        "Disjoint products and observations required",
    )
    tools = []
    pins = {}
    prior = {}
    outputs = set()
    profiles = []
    effective = dict(limits)
    table(x["steps"], "name")
    for n, step in enumerate(x["steps"], 1):
        exact(
            step,
            "order name operation tool_ref inputs outputs parameters input_bindings",
            "after",
        )
        require(
            step["order"] == n
            and all(type(k) == int and 0 < k < n for k in step.get("after", [])),
            "Invalid execution order",
        )
        t = s.resolve(step["tool_ref"], "tool")
        a = descriptor(s, t)
        require(pin(t) == step["tool_ref"], "Tool revision required")
        if a["seed_mode"] == "explicit":
            require("campaign" in x, "Use a frozen explicit seed assignment")
        require(
            step["operation"]
            in ("analyze", "inspect", "evaluate", "simulate", "run", "render"),
            "Unsupported execution operation",
        )
        tools.append(pin(t))
        profiles.append(a["profile_digest"])
        pins[pin(t)] = s.history[t["id"]][t["revision"] - 1]["sha256"]
        pins[a["code_entry"]] = t["executable_sha256"]
        for k, v in t.get("resource_limits", {}).items():
            effective[k] = min(v, effective.get(k, v))
        params = step["parameters"]
        schema = a["parameter_schema"]
        require(params.keys() <= schema.keys(), "Undeclared parameters")
        for k, spec in schema.items():
            if k not in params:
                require(not spec["required"], "Required parameter missing")
                continue
            value = params[k]
            require(
                type(value) == TYPES[spec["type"]]
                and spec.get("min", value) <= value <= spec.get("max", value)
                and value in spec.get("allowed", [value]),
                "Parameter outside bounds",
            )
        mapping = step["input_bindings"]
        require(
            set(mapping) == set(table(a["inputs"], "name"))
            and list(step["inputs"]) == [mapping[i["name"]] for i in a["inputs"]],
            "Input binding mismatch",
        )
        for spec in a["inputs"]:
            ref = mapping[spec["name"]]
            if ref in prior:
                require(
                    prior[ref]["media_type"] == spec["media_type"]
                    and prior[ref].get("columns") == spec.get("columns"),
                    "Predecessor type mismatch",
                )
            else:
                item = s.resolve(ref, "artifact")
                require(
                    item.get("media_type") == spec["media_type"]
                    and item["role"] != "code",
                    "Data type mismatch",
                )
                verified_bytes(s, ref)
                pins[ref] = item["sha256"]
        expected = []
        for spec in a["outputs"]:
            key = spec["name"]
            require(products.get(key) == spec, "Product declaration mismatch")
            prior[key] = spec
            expected.append(key)
        for spec in a["observations"]:
            key = spec["metric"]
            require(metrics.get(key) == spec, "Observation declaration mismatch")
            expected.append(key)
        require(
            len(expected) == len(set(expected))
            and not outputs.intersection(expected)
            and expected == step["outputs"],
            "Inconsistent step products",
        )
        outputs.update(expected)
    require(outputs == products.keys() | metrics.keys(), "Unbound outputs")
    require(
        set(effective) <= set(LIMITS) | {"max_runs"}
        and all(
            type(effective.get(k)) == int and 0 < effective[k] <= 2**50 for k in LIMITS
        ),
        "Declare seven positive limits",
        "INCOMPLETE_PLAN",
    )
    require(
        effective["cpu_seconds"] >= len(tools),
        "Provide at least one CPU second per step",
        "LIMIT_UNSUPPORTED",
    )
    effective["processes"] = 1
    return {
        "execution": x,
        "tools": tools,
        "profiles": profiles,
        "pins": pins,
        "limits": effective,
    }


def blockers(s, graph):
    caps = capabilities()
    reasons = list(caps["missing_controls"])
    for profile in set(graph["profiles"]):
        if profile != caps.get("default_profile"):
            reasons.append("Install the pinned launcher")
        if profile not in s.policy.get("profiles", []):
            reasons.append("Review the backend profile outside the notebook")
    return reasons


def file_budget(limits, output_files):
    """RLIMIT_FSIZE applies to every writable file, including scratch/data."""
    scratch = limits["scratch_bytes"]
    remaining = limits["output_bytes"]
    share = remaining // output_files
    return {
        "output_files": output_files,
        "remaining_output_bytes": remaining,
        "output_share_bytes": share,
        "scratch_bytes": scratch,
        "per_file_bytes": min(scratch, share),
    }


def file_budgets(s, steps, limits, *, design=False):
    rows = []
    for i, step in enumerate(steps):
        # Step outputs also name observations. Only products plus result.toml
        # are staged as files. Prior steps' actual sizes are unknown at preview.
        adapter = s.resolve(step["tool_ref"], "tool")["adapter"]
        budget = file_budget(limits, 1 + len(adapter["outputs"]))
        rows.append(
            dict(
                step=step["name"],
                basis="design" if design else "effective",
                upper_bound=design or i > 0,
                **budget,
            )
        )
    return rows


def file_limit_diagnostic(row, limits=None, output_files=None):
    """Decode historical signals too, without inferring unrecorded limits."""
    if row.get("exit_code") != -signal.SIGXFSZ or "signal" in row:
        return row
    result = dict(row, signal="SIGXFSZ", message="File size limit exceeded (SIGXFSZ).")
    if limits is not None:
        budget = file_budget(limits, output_files)
        result["file_budget"] = budget
        result["message"] += (
            f" The per-file cap was {budget['per_file_bytes']} bytes for each output, "
            "result.toml and scratch/data."
        )
    return result


def scope(s, target, manifest, binding, description, member_digests=None):
    # Campaign expansion previews one representative member first. Its
    # aggregate scope has a different budget, which is never a launch limit.
    if not member_digests and (s.f.get("dry-run") or s.cmd == "campaign plan"):
        s.preview["file_budgets"] = file_budgets(
            s, manifest["steps"], manifest["limits"]
        )
    pd = fingerprint(manifest)
    obj = {
        "target": target["id"],
        "target_revision": target["revision"],
        "scope": description,
        "allowed_inputs": manifest["inputs"],
        "limits": manifest["limits"],
        "parameter_bounds": manifest.get("parameters", {}),
        "max_uses": 1,
        "binding": binding,
    }
    if member_digests:
        obj.update(member_digests=member_digests)
    obj["policy_digest"] = fingerprint([str(s.root), s.uuid, pd, obj])
    s.preview.update(
        plan_digest=pd,
        policy_digest=obj["policy_digest"],
        scope=obj,
        steps=manifest["steps"],
        inputs=manifest["inputs"],
        outputs=manifest["outputs"],
        tools=manifest["tools"],
        limits=manifest["limits"],
        manifest=manifest,
    )
    return obj


def resolve(s, t, experiment, settings, replay_of=None, cell=None):
    fr = s.resolve(experiment + ".freeze")
    frozen = fr["manifest"]
    g = frozen["graph"]
    x = g["execution"]
    require(
        fingerprint(bindings(s, x, frozen["limits"])) == fingerprint(g),
        "Frozen dependency changed",
        "INPUT_DRIFT",
    )
    require(pin(t) == g["tools"][0], "Use the frozen entry tool", "PLAN_CHANGED")
    require(
        "campaign" not in x or cell, "Submit the frozen campaign", "INVALID_ARGUMENT"
    )
    params = x["steps"][0]["parameters"]
    require(
        fingerprint(settings.get("parameters", params)) == fingerprint(params)
        and settings.get("unit_key", x["unit_key"]) == x["unit_key"]
        and not settings.get("seed_refs")
        and not settings.get("selection_key"),
        "Unfrozen selection",
    )
    inputs = [i for i in g["pins"] if i.startswith("AST-")]
    require(settings.get("input_artifacts", inputs) == inputs, "Input set changed")
    limits = dict(g["limits"])
    for k, v in settings.get("limits", {}).items():
        require(
            k in LIMITS and type(v) == int and 0 < v <= limits[k],
            "Invalid limit override",
        )
        limits[k] = v
    for k, v in s.policy.get("limits", {}).items():
        require(k in LIMITS and type(v) == int and v > 0, "Invalid operator limit")
        limits[k] = min(limits[k], v)
    m = {
        "version": 2,
        "experiment": experiment,
        "freeze_ref": pin(fr),
        "freeze_digest": fr["plan_digest"],
        "settings": settings,
        "parameters": params,
        "unit_key": x["unit_key"],
        "steps": x["steps"],
        "tools": g["tools"],
        "inputs": inputs,
        "profiles": g["profiles"],
        "documents": g["pins"],
        "limits": limits,
        "outputs": [k for step in x["steps"] for k in step["outputs"]],
    }
    binding = {"experiment": experiment, "settings": settings}
    if replay_of:
        binding["replay_of"] = m["replay_of"] = replay_of
    if cell:
        m.update(cell=cell, unit_key=cell["unit_key"])
    reasons = blockers(s, g)
    s.blockers.extend(reasons)
    s.preview.update(
        missing_controls=reasons, design_digest=fr["plan_digest"], reservation=limits
    )
    scope(s, t, m, binding, t["purpose"])
    return m


def resolve_claim(s, target):
    """Compile only the reviewed recipe steps, without rerunning upstream studies."""
    p = target["reproduction"]
    steps = []
    products = []
    metrics = []
    for row in p["steps"]:
        t = s.resolve(row["tool_ref"], "tool")
        require("adapter" in t, "Do not mix legacy and external steps")
        a = t["adapter"]
        inputs = row.get("inputs", [])
        require(len(inputs) == len(a["inputs"]), "Match recipe input aliases")
        mapping = {spec["name"]: x for spec, x in zip(a["inputs"], inputs, strict=True)}
        steps.append(
            {
                "name": row.get("name", "step-" + str(row["order"])),
                "order": row["order"],
                "tool_ref": pin(t),
                "inputs": inputs,
                "input_bindings": row.get("input_bindings", mapping),
                "outputs": row["outputs"],
                "parameters": row.get("parameters", {}),
                "operation": row["operation"],
                "after": row.get("after", []),
            }
        )
        products.extend(a["outputs"])
        metrics.extend(a["observations"])
    x = {
        "interface_version": 1,
        "unit_key": p["unit_key"],
        "steps": steps,
        "products": products,
        "observations": metrics,
    }
    g = bindings(s, x, p["limits"])
    require(set(g["tools"]) == set(p["required_tools"]), "Recipe tool list changed")
    units = {i["metric"]: i["unit"] for i in metrics}
    for check in p["expected"]:
        require(units.get(check["metric"]) == check["unit"], "Incompatible claim units")
    for ref in [pin(target), *p.get("experiments", []), *p.get("source_runs", [])]:
        r = s.resolve(ref)
        g["pins"][ref] = s.history[r["id"]][r["revision"] - 1]["sha256"]
    reasons = blockers(s, g)
    s.blockers.extend(reasons)
    limits = g["limits"]
    for k, v in s.policy.get("limits", {}).items():
        require(k in LIMITS and type(v) == int and v > 0, "Invalid operator limit")
        limits[k] = min(limits[k], v)
    m = {
        "version": 2,
        "finding": pin(target),
        "recipe": p,
        "claim": target["claim"],
        "evidence": target["evidence"],
        "steps": steps,
        "unit_key": x["unit_key"],
        "inputs": [ref for ref in g["pins"] if ref.startswith("AST-")],
        "outputs": [out for row in steps for out in row["outputs"]],
        "profiles": g["profiles"],
        "documents": g["pins"],
        "tools": g["tools"],
        "limits": limits,
    }
    scope(s, target, m, {"finding": pin(target)}, p["scope"])
    return m
