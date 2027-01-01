from .contract import Error, dt, require
from .schema import EVENTS


def days(s):
    return [
        (w, d)
        for w in sorted(s.of("week"), key=lambda r: r["week_number"])
        for d in w["days"]
    ]


def regroup(s, all_days):
    all_days.sort(key=lambda d: d["date"])
    s.project["first_research_date"] = all_days[0]["date"]
    for j in range(0, len(all_days), 7):
        group = all_days[j : j + 7]
        n = j // 7 + 1
        i = f"WEEK-{n:04}"
        w = s.records.get(i) or s.add(
            "week",
            {
                "title": f"Research week {n}",
                "week_number": n,
                "timezone": s.project["timezone"],
            },
            i,
            f"logs/week-{n:04}.toml",
        )
        if "summary" in w and w["days"] != group:
            w["summary_stale"] = True
        w.update(start_date=group[0]["date"], days=group)
        if len(group) == 7:
            w.update(end_date=group[-1]["date"])
        else:
            w.pop("end_date", None)


def append(s, b):
    date = b.pop("date", None)
    instant = b.get("occurred_at")
    if instant:
        day = instant.astimezone(s.zone).date()
        require(
            not date or date == day or b.get("provenance"), "Date and instant disagree"
        )
        date = date or day
    date = date or s.today
    require(b["event"] in EVENTS, "Unknown event")
    ds = [d for w, d in days(s)]
    d = next((d for d in ds if d["date"] == date), None)
    focus = b.pop("focus", None)
    if not d:
        if ds and date < ds[-1]["date"] and not s.f.get("reflow"):
            if s.f.get("dry-run"):
                s.blockers.append("Repeat with --reflow")
                s.preview.update(
                    affected_days=[x["id"] for x in ds if x["date"] > date]
                )
            else:
                raise Error(
                    "REFLOW_REQUIRED",
                    "Earlier date changes ordering",
                    "Preview with --dry-run and retry with --reflow.",
                )
        d = {"id": s.alloc("DAY"), "date": date, "entries": []}
        ds.append(d)
    if focus:
        require(not d["entries"] or d.get("focus") == focus, "Conflicting focus")
        d["focus"] = focus
    b["refs"] = list(dict.fromkeys(b.get("refs", [])))
    for ref in b["refs"]:
        s.resolve(ref)
    b.update(
        id=s.alloc("LOG"), order=len(d["entries"]) + 1, actor=s.actor, recorded_at=s.now
    )
    if "request-id" in s.f:
        b["request_id"] = s.f["request-id"]
    d["entries"].append(b)
    for w in s.of("week"):
        if d in w["days"] and "summary" in w:
            w["summary_stale"] = True
    regroup(s, ds)
    n = ds.index(d) // 7 + 1
    s.txdata.update(log_id=b["id"])
    return dict(
        id=b["id"],
        day_id=d["id"],
        date=date,
        week=n,
        path=s.paths[f"WEEK-{n:04}"],
        **({"corrects": b["corrects"]} if "corrects" in b else {}),
    )


def journal(s, a, b):
    cmd = s.cmd
    f = s.f
    if cmd in ("log add", "log correct"):
        if cmd == "log correct":
            s.resolve(a["target"], "log")
            b.update(corrects=a["target"], reason=f["reason"], event="correction")
        for k, x in [
            ("event", "event"),
            ("text", "narrative"),
            ("date", "date"),
            ("occurred-at", "occurred_at"),
        ]:
            if k in f:
                require(x not in b or b[x] == f[k], "Conflicting " + k)
                b[x] = f[k]
        b.setdefault("refs", []).extend(f.get("ref", []))
        return append(s, b)
    if cmd == "log move-day":
        s.operator()
        r = s.resolve(a["target"], "day")
        s.expect(r)
        ds = [d for w, d in days(s)]
        d = next(x for x in ds if x["id"] == r["id"])
        dest = next((x for x in ds if x["date"] == f["date"]), None)
        if dest and dest != d:
            require(
                b
                and b["source_day"] == d["id"]
                and b["destination_day"] == dest["id"]
                and b["target_date"] == f["date"],
                "Explicit merge required",
            )
            require(
                s.resolve(b["decision_ref"], "decision")["status"] == "accepted",
                "Merge needs accepted decision",
            )
            for w in s.of("week"):
                if d in w["days"] or dest in w["days"]:
                    require(
                        b["week_revisions"].get(w["id"]) == w["revision"],
                        "Stale merge",
                        "REVISION_CONFLICT",
                    )
            rows = {e["id"]: e for e in d["entries"] + dest["entries"]}
            require(sorted(rows) == sorted(b["entry_order"]), "Invalid entry order")
            dest["entries"] = [rows[i] for i in b["entry_order"]]
            for j, e in enumerate(dest["entries"], 1):
                e["order"] = j
            dest.setdefault("aliases", []).append(d["id"])
            ds.remove(d)
            d = dest
            require(
                (len(ds) + 6) // 7 == len(s.of("week")), "Merge would retire a week"
            )
        d["date"] = f["date"]
        regroup(s, ds)
        return {
            "day_id": d["id"],
            "date": d["date"],
            "affected_weeks": [i for i in s.changed() if i.startswith("WEEK")],
        }
    if cmd in ("log summarize", "log week"):
        n = f.get("week", a.get("week"))
        w = s.resolve(f"WEEK-{n:04}")
        if cmd == "log week":
            return {"record": w}
        s.expect(w)
        w.update(b, summary_stale=False)
        return {"id": w["id"], "path": s.paths[w["id"]]}
    if cmd in ("log today", "log day"):
        date = a.get("date", s.today)
        for w, d in days(s):
            if d["date"] == date:
                return {
                    "date": date,
                    "entries": d["entries"],
                    "day_id": d["id"],
                    "week": w["week_number"],
                }
        return {"date": date, "entries": []}
    if cmd == "log list":
        return [
            dict(
                date=d["date"],
                day_id=d["id"],
                week=w["week_number"],
                entry_count=len(d["entries"]),
                **({"focus": d["focus"]} if "focus" in d else {}),
            )
            for w, d in days(s)
            if f.get("from", dt.date.min) <= d["date"] <= f.get("to", dt.date.max)
        ]
    since = max(
        (
            x.get("log_id", "")
            for k, x in s.transactions.items()
            if k <= f.get("since", "")
        ),
        default="",
    )
    for ref in f.get("ref", []):
        s.resolve(ref)
    entries = [
        dict(e, date=d["date"], day_id=d["id"])
        for w, d in days(s)
        for e in d["entries"]
        if e["id"] > since and ("ref" not in f or set(e["refs"]) & set(f["ref"]))
    ]
    return sorted(
        entries,
        key=lambda x: (
            (
                x["date"],
                x.get("occurred_at", dt.datetime.max.replace(tzinfo=dt.timezone.utc)),
                x["id"],
            )
            if f.get("order") == "occurred"
            else x["id"]
        ),
    )
