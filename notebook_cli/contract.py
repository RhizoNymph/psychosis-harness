import datetime as dt
import hashlib
import json
import math
import re
import sys
import tomllib
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import tomli_w


def load(name, expected):
    # Only accept an encoding pinned together with the exact specification.
    # An edited spec, stale cache, or read-only install always works from TOML.
    raw = Path(__file__).with_name(name + "-SPEC.toml").read_bytes()
    cache = Path(__file__).parent / "__pycache__" / (name + "-" + expected + ".json")
    try:
        if cache.is_file() and not cache.is_symlink():
            with cache.open("rb") as stream:
                data = stream.read(1024 * 1024)
            if hashlib.sha256(raw + b"\0" + data).hexdigest() == expected:
                return json.loads(data)
    except OSError:
        pass
    spec = tomllib.loads(raw.decode())
    if not sys.dont_write_bytecode:
        try:
            data = json.dumps(spec, separators=(",", ":")).encode()
            if hashlib.sha256(raw + b"\0" + data).hexdigest() == expected:
                with cache.open("xb") as stream:
                    stream.write(data)
        except (OSError, TypeError):
            pass
    return spec


CLI = load("CLI", "5771576743f148a316aa778ccc6316d6bd361729bd0b1c495d6a6c64a5d89f28")
SPEC = load(
    "RESEARCH", "4c00126737d1f58b152fcfbbb80ceb2d676f52c541a854ddacc431eac1bfc7bb"
)
VERSION = CLI["contract"]["version"]
assert VERSION == SPEC["handoff"]["version"]
ALIASES = CLI["aliases"]
KINDS = ALIASES["list_show"]
SLUG = r"[a-z0-9]+(?:-[a-z0-9]+)*"
IDENT = rf"(?:PROJECT|STATE|OVERVIEW|PRINCIPLES|THEORY|RIVALS|CONFLICTS|UNKNOWNS|WEEK-[0-9]{{4,}}|TOOL-{SLUG}|(?:EXP|DIR|FND|RUN|LOG|DAY|AST|LIT|ART|TLK|INT|COD|DAT|REP|DEC|CON|AUT|PRP|APR|JOB|CMP|TXN)-[0-9]{{6,}}|EXP-[0-9]{{6,}}\.(?:protocol|results|artifacts|freeze))"
REF = IDENT + r"(?:@[1-9][0-9]*)?"


def digest(b):
    return hashlib.sha256(b).hexdigest()


def fingerprint(obj):
    def part(b):
        return len(b).to_bytes(8, "big") + b

    def encode(v):
        if isinstance(v, dict):
            return b"d" + part(b"".join(encode(k) + encode(v[k]) for k in sorted(v)))
        if isinstance(v, list):
            return b"l" + part(b"".join(map(encode, v)))
        return part((type(v).__name__ + ":" + str(v)).encode())

    return digest(b"v1" + encode(obj))


class Error(Exception):
    def __init__(
        self, code, message, recovery="Check research help and retry.", **fields
    ):
        self.status = next(
            int(n)
            for n, s in CLI["exit"].items()
            if code in s.split(".")[0].split(", ")
        )
        self.info = dict(code=code, message=message, recovery=recovery, **fields)
        super().__init__(message)


def require(test, message, code="SCHEMA_VIOLATION", **fields):
    if not test:
        raise Error(code, message, **fields)


def valid(v):
    if isinstance(v, dict):
        return all(valid(i) for i in v.values())
    if isinstance(v, list):
        return all(map(valid, v))
    return not isinstance(v, float) or math.isfinite(v)


def parse_doc(raw):
    require(len(raw) <= 16 * 1024**2, "Document too large")
    try:
        d = tomllib.loads(raw.decode())
    except (UnicodeError, ValueError) as e:
        raise Error(
            "TOML_SYNTAX",
            "Invalid UTF-8 TOML",
            line=getattr(e, "lineno", 1),
            column=getattr(e, "colno", 1),
        ) from e
    require(valid(d), "Nonfinite number")
    return d


class _Instant(dt.datetime):
    def __str__(self):
        text = self.isoformat()
        return text[:-6] + "Z" if text.endswith("+00:00") else text


def _timestamps(value):
    # Tomli-W calls str(datetime). Keep the notebook's ISO UTC spelling.
    if isinstance(value, dt.datetime):
        return _Instant.fromisoformat(value.isoformat())
    if isinstance(value, dict):
        return {k: _timestamps(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_timestamps(v) for v in value]
    return value


def generated(d):
    return tomli_w.dumps(_timestamps(d))


def dump(d):
    import tomlkit

    return tomlkit.dumps(d).rstrip() + "\n"


def registry():
    paths = {c["path"]: c for c in CLI["command"]}
    for path, c in list(paths.items()):
        action = path.split()[-1]
        if len(path.split()) != 2:
            continue
        for kind in ALIASES.get(
            "list_show" if action in ("list", "show") else action, []
        ):
            alias = f"research {kind} {action}"
            if alias not in paths:
                paths[alias] = dict(
                    c,
                    bound=kind,
                    args=[a for a in c["args"] if not a.startswith("kind:")],
                )
    for path, c in sorted(paths.items()):
        opts = {}
        for group in [c["mode"]] + [g for g in ["page", "export"] if c.get(g)]:
            opts.update(dict.fromkeys(CLI["registry"]["inherit"][group], False))
        for flag in c["options"]:
            opts[flag.rstrip("!")] = flag.endswith("!")
        defaults = {
            "format": "human",
            "limit": 50,
            "direction": "both",
            "order": "recorded",
            "timeout-seconds": 60,
            "tail-bytes": 4096,
            "poll-seconds": 5,
            "depth": 32 if path.endswith(" tree") else 2,
        }
        example = path.split() + [
            "<" + a.split(":")[0] + ">" for a in c["args"] if not a.endswith("?")
        ]
        for k, v in opts.items():
            if v:
                example.append("--" + k)
                if not CLI["flags"][k].startswith("switch"):
                    example.append("<" + k + ">")
        yield (
            path,
            dict(
                c,
                path=path,
                canonical=c["path"],
                options=[k + "!" * v for k, v in opts.items()],
                export=c.get("export", False),
                defaults={k: v for k, v in defaults.items() if k in opts},
                examples=[example],
            ),
        )


REG = dict(registry())


def help_for(path):
    items = [c for k, c in REG.items() if k == path or k.startswith(path + " ")]
    require(items, "Unknown help path " + path, "USAGE")
    c = REG.get(path)
    usage = path + " <command> [options]"
    if c:
        usage = " ".join(
            [
                path,
                *c["args"],
                *(
                    ("--" + x[:-1]) if x.endswith("!") else "[--" + x + "]"
                    for x in c["options"]
                ),
            ]
        )
        usage += (
            f"\n{c['mode']} · {c['rule']}\nCanonical {c['canonical']} · Body {c['body']} · Returns "
            + ", ".join(c["result"])
            + "\nExample "
            + " ".join(c["examples"][0])
        )
        usage += "\n" + "\n".join(
            "--" + x + "  " + CLI["flags"][x.rstrip("!")] for x in c["options"]
        )
    else:
        usage += "\n" + "\n".join(i["path"] for i in items)
    aliases = [
        k
        for k, v in REG.items()
        if c and v["canonical"] == c["canonical"] and k != path
    ]
    if aliases:
        usage += "\nAliases " + ", ".join(aliases)
    if c and c["defaults"]:
        usage += "\nDefaults " + ", ".join(f"{k}={v}" for k, v in c["defaults"].items())
    if c and "expect-revision!" in c["options"]:
        owner = {
            "research results record": "results component",
            "research artifact register": "artifacts component",
            "research log move-day": "owning week",
            "research log summarize": "selected week",
        }.get(c["canonical"], "first target")
        usage += "\nRevision owner " + owner
    return {
        "usage": usage,
        "commands": [i["path"] for i in items],
        "options": c["options"] if c else [],
        "aliases": aliases,
        "errors": CLI["exit"],
    }


def typed(k, v, t):
    def check(ok):
        require(ok, "Invalid " + k, "INVALID_ARGUMENT", field=k)

    check(v.strip() and "\x00" not in v)
    v.encode()
    if t.startswith(("posint", "integer", "nonnegative")):
        check(re.fullmatch("[0-9]{1,18}", v))
        n = int(v)
        check(
            (1 if t.startswith("posint") else 0)
            <= n
            <= {
                "limit": 500,
                "depth": 32,
                "timeout-seconds": 86400,
                "tail-bytes": 65536,
                "poll-seconds": 3600,
            }.get(k, 10**18)
        )
        return n
    if t.startswith("local date"):
        t = "date"
    if t.startswith(("date", "instant")):
        try:
            if t.startswith("date"):
                check(re.fullmatch(r"\d{4}-\d\d-\d\d", v))
                return dt.date.fromisoformat(v)
            d = dt.datetime.fromisoformat(v)
            check(d.tzinfo)
            return d
        except ValueError:
            check(False)
    if k == "timezone":
        try:
            ZoneInfo(v)
        except (ZoneInfoNotFoundError, ValueError):
            check(False)
    if k == "request-id":
        check(re.fullmatch("[a-zA-Z0-9.:_-]{1,128}", v))
    if k == "slug":
        check(re.fullmatch(SLUG, v))
    if k == "expect-digest":
        check(re.fullmatch("[0-9a-f]{64}", v))
    if t == "kind":
        check(v in KINDS)
    if "|" in t and "," not in t.split("|")[0]:
        check(v in t.split(",")[0].split("|"))
    is_reference = t in ("id", "ref", "pin") or re.fullmatch("[A-Z]+(?:ref|pin)?", t)
    if is_reference and ".toml" not in v:
        check(re.fullmatch(REF, v))
        if t.endswith("pin"):
            check("@" in v)
        elif not t.endswith("ref"):
            check("@" not in v)
        if t == "TXN":
            check(v.startswith("TXN-"))
    return v


def parse(argv, service=False):
    words = []
    f = {}
    args = iter(argv)
    for a in args:
        if a == "--":
            words.extend(args)
            break
        if a == "--version":
            words.append(a)
            continue
        if a == "-h":
            a = "--help"
        if not a.startswith("-"):
            words.append(a)
            continue
        k, eq, v = a[2:].partition("=")
        require(
            a.startswith("--") and k in CLI["flags"] and (k not in f or k == "ref"),
            "Unknown or duplicate option " + a.split("=")[0],
            "INVALID_OPTION",
        )
        if CLI["flags"][k].startswith("switch"):
            require(not eq, "Switch takes no value", "INVALID_OPTION")
            f[k] = True
            continue
        if not eq:
            v = next(args, None)
            require(
                v and (not v.startswith("-") or v == "-"),
                "Missing value for --" + k,
                "INVALID_OPTION",
            )
        if k == "ref":
            f.setdefault(k, []).append(typed(k, v, "ref"))
        else:
            f[k] = v
    if "--version" in words:
        require(words == ["--version"], "Unexpected version arguments", "USAGE")
        service = False
        words = ["version"]
    base = "researchd" if service else "research"
    path = base
    while words and any(
        key == path + " " + words[0] or key.startswith(path + " " + words[0] + " ")
        for key in REG
    ):
        path += " " + words.pop(0)
    if f.get("help") and path == "research help":
        return REG[path], {"path": path}, f
    if f.get("help") or path == "research help":
        return (
            REG["research help"],
            {
                "path": (
                    " ".join(["research", *words]) if path == "research help" else path
                )
            },
            f,
        )
    if path not in REG:
        import difflib

        suggestion = difflib.get_close_matches(" ".join([path, *words]), REG, 1)
        raise Error(
            "USAGE", "Expected a command. Try " + (suggestion or [path + " --help"])[0]
        )
    c = REG[path]
    opts = c["options"]
    if path == "research scan" and "adopt" in f:
        opts = (
            opts + CLI["registry"]["inherit"]["write"] + ["reason!", "expect-digest!"]
        )
    for k, v in f.items():
        require(k in opts or k + "!" in opts, "Unsupported --" + k, "INVALID_OPTION")
        if isinstance(v, str):
            f[k] = typed(
                k, v, "path" if k == "from" and "migrate" in path else CLI["flags"][k]
            )
    for x in opts:
        require(not x.endswith("!") or x[:-1] in f, "Required --" + x[:-1], "USAGE")
    for group in [
        ("links", "body-only"),
        ("all", "status"),
        ("check", "once"),
        ("poll-seconds", "once"),
        ("poll-seconds", "check"),
    ]:
        require(not all(k in f for k in group), "Incompatible flags", "USAGE")
    require(
        not (f.get("body-only") and f.get("format") == "human"),
        "Body requires TOML",
        "USAGE",
    )
    if path == "research scan" and not f.get("adopt"):
        require("reason" not in f and "expect-digest" not in f, "Use --adopt", "USAGE")
    if "event" in f:
        require(
            f["event"]
            in SPEC["records"]["week"]["entry"]
            .split("event! = ")[1]
            .split(",")[0]
            .replace("\n", "")
            .split("|"),
            "Invalid event",
            "INVALID_ARGUMENT",
        )
    if path == "research finding evidence" and "relation" in f:
        require(
            f["relation"] in ("supports", "contradicts", "qualifies"),
            "Unknown evidence relation",
            "INVALID_ARGUMENT",
        )
    if path == "research log add":
        require(
            ("input" in f and not {"text", "event"} & f.keys())
            or ("input" not in f and {"text", "event"} <= f.keys()),
            "Supply --input or --event and --text",
            "USAGE",
        )
    if path == "research log list" and "from" in f and "to" in f:
        require(f["from"] <= f["to"], "Reversed range", "USAGE")
    if path == "research graph" and not words:
        require(not {"direction", "depth"} & f.keys(), "Specify graph root", "USAGE")
    a = {}
    for arg in c["args"]:
        k, t = arg.split(":")
        if not words and t.endswith("?"):
            continue
        require(words, "Missing " + k, "USAGE")
        a[k] = typed(k, words.pop(0), t.rstrip("?"))
    require(not words, "Unexpected argument", "USAGE")
    if "bound" in c and c["canonical"] in ("research create", "research list"):
        a["kind"] = c["bound"]
    if f.get("scope-only"):
        require(
            f.get("dry-run") and f.get("format") != "human",
            "Use --scope-only with --dry-run",
            "USAGE",
        )
    for key, kinds in {
        "run": ["job"],
        "experiment": ["job", "run"],
        "campaign": ["run"],
    }.items():
        if key in f:
            require(a.get("kind") in kinds, "Unsupported list filter", "INVALID_OPTION")
    return c, a, f
