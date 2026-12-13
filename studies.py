"""Dated studies use only records at or before the original source pins."""
from collections import Counter, defaultdict
from datetime import date, timedelta
from statistics import median

from history import END as PIN
from import_studies import build_import_studies
from reproduce import END, read, replay, table


def validate():
    versions = read("live/versions.csv")
    events = defaultdict(list)
    for row in read("live/changes.csv"):
        events[row["commit"]].append(row)
    seen, state, pinned = set(), {}, None
    for v in versions:
        commit = v["commit"]
        if commit in seen:
            raise ValueError("Duplicate version")
        seen.add(commit)
        for r in events.pop(commit, []):
            key = r["cve_id"]
            if state.get(key, ("", "", "")) != (r["old_added"], r["old_due"], r["old_ransomware"]):
                raise ValueError("Prior values disagree for " + key)
            if r["added"]:
                state[key] = r["added"], r["due"], r["ransomware"]
            else:
                del state[key]
        if len(state) != int(v["records"]):
            raise ValueError("Version count mismatch")
        if commit == PIN:
            pinned = {k: a[:2] for k, a in state.items()}
    final = {r["cve_id"]: (r["added"], r["due"], r["ransomware"]) for r in read("live/catalog.csv")}
    if events or pinned != replay() or final != state:
        raise ValueError("Ledger does not reproduce catalog")
    daily = read("live/editions.csv")
    for i, r in enumerate(daily):
        if r["edition"] != str(date(2026, 5, 20) + timedelta(days=i)):
            raise ValueError("Missing or duplicate edition")
        if int(r["results"]) != sum(int(r[k]) for k in ("both","cvss_only","epss_only","neither")):
            raise ValueError("Inconsistent score coverage")
    return versions, daily


def october_comparison():
    """Research 02 uses the actual pair of files, not the final December state."""
    first = "62fee4f4c6c270f234debba8a62a5a32c57374e3"
    second = "be330da604b41a3b29c84b3f0a0122d6d2167417"
    versions = read("data/versions.csv")
    labels = Counter(v["catalog_version"] for v in versions)
    pair = [v["commit"] for v in versions if v["catalog_version"] == "2026.10.08"]
    if pair != [first, second] or sum(n > 1 for n in labels.values()) != 65:
        raise ValueError("Catalog versions changed")
    files = {first: {}, second: {}}
    replay(snapshots=files)
    before, after = files[first], files[second]
    if len(before) != 1739 or before.keys() != after.keys():
        raise ValueError("October CVE identifiers changed")

    def days(start, end):
        return (date.fromisoformat(end) - date.fromisoformat(start)).days

    rows = []
    for key in sorted(before):
        old_added, old_due = before[key]
        added, due = after[key]
        rows.append((key, old_added, added, old_due, due, days(old_added, old_due), days(added, due)))
    changed = [(r[0], r[5], r[6]) for r in rows if r[1] != r[2] or r[3] != r[4]]
    if (changed != [("CVE-2022-0995", 14, 3), ("CVE-2026-86950", 3, 14)]
            or any(sum(r[i] == 3 for r in rows) != 130 for i in (5, 6))):
        raise ValueError("Check the two October releases")
    return table("cve_id,old_added,added,old_due,due,old_window_days,window_days", rows)


def earlier_deadlines():
    """Select by due date first, then compare the files' version labels and counts."""
    versions = read("data/versions.csv")
    pairs = {v["commit"]: (u, v) for u, v in zip(versions, versions[1:])}
    rows = []
    for r in read("data/changes.csv"):
        if r["event"] != "revised":
            continue
        before, after = pairs[r["commit"]]
        released = after["dateReleased"]
        if not released[:10] < r["due"] < r["old_due"]:
            continue
        days = (date.fromisoformat(r["old_due"]) - date.fromisoformat(r["due"])).days
        url = f"https://boxscoresecurity.com/security/changes/kev/{r['commit'][:12]}/{r['cve_id']}/"
        rows.append((r["cve_id"], before["catalog_version"], after["catalog_version"],
                     before["records"], after["records"], released, r["old_added"], r["added"],
                     r["old_due"], r["due"], days, before["commit"], after["commit"], url))
    if (any(r[1] != r[2] or r[3] != r[4] for r in rows)
            or [r[10] for r in rows if r[6] == r[7]] != [28, 14]
            or [r[10] for r in rows if r[6] != r[7]] != [1, 1, 1]):
        raise ValueError("Check the five earlier deadlines against the original files")
    return table("cve_id,before_version,after_version,before_count,after_count,released_at,"
                 "old_added,added,old_due,due,days_earlier,before_commit,after_commit,permalink", rows)


def build_studies():
    versions, daily = validate()
    pinned = {}
    for v in versions:
        pinned[v["commit"]] = v["dateReleased"]
        if v["commit"] == PIN:
            break
    flags = [(pinned[r["commit"]], r["cve_id"], r["old_ransomware"], r["ransomware"], r["commit"])
             for r in read("live/changes.csv") if r["commit"] in pinned and r["old_ransomware"]
             and r["ransomware"] and r["old_ransomware"] != r["ransomware"]]
    periods = []
    for first in ("2026-06-01", "2026-11-01", "2026-09-22", "2026-10-22"):
        last = str(date.fromisoformat(first) + timedelta(days=29))
        subset = [r for r in daily if first <= r["edition"] <= last]
        counts = [int(r["results"]) for r in subset]
        scored = sum(int(r["both"]) + int(r["epss_only"]) for r in subset)
        periods.append([first, last, sum(counts), median(counts), max(counts), sum(counts)-max(counts),
                        scored, round(100*scored/sum(counts), 1)])
    revisions = [r for r in read("data/changes.csv") if r["event"] == "revised"]
    if (len(flags) != 117 or len({r[1] for r in flags}) != 117
            or any(r[2:4] != ("Unknown", "Known") for r in flags)
            or len(revisions) != 24 or len({v["catalog_version"] for v in read("data/versions.csv")}) != 282
            or [p[2:] for p in periods] != [
                [7942, 228.5, 719, 7223, 7942, 100.0], [17253, 462, 2064, 15189, 16859, 97.7],
                [16696, 456.5, 2291, 14405, 4067, 24.4], [16613, 486.5, 2064, 14549, 16588, 99.8]]):
        raise ValueError("Study results changed. Review the source or publish a correction.")
    fields = list(revisions[0])
    return {
        **build_import_studies(),
        "data/october-comparison.csv": october_comparison(),
        "data/earlier-deadlines.csv": earlier_deadlines(),
        "data/ransomware-revisions.csv": table("release,cve_id,previous,current,commit", flags),
        "data/date-revisions.csv": table(",".join(fields), [[r[f] for f in fields] for r in revisions]),
        "data/edition-periods.csv": table("first,last,results,median,largest,without_largest,with_epss,coverage_pct", periods),
    }


def current_summary():
    versions, daily = validate()
    latest = versions[-1]
    end = date.fromisoformat(latest["dateReleased"][:10])
    if end < END:
        raise ValueError("Catalog release moved backwards")
    recent = [r for r in read("live/catalog.csv")
              if end - timedelta(days=29) <= date.fromisoformat(r["added"]) <= end]
    short = sum((date.fromisoformat(r["due"]) - date.fromisoformat(r["added"])).days == 3 for r in recent)
    total = sum(int(r["results"]) for r in daily)
    note = (f"**{short} of {len(recent)}** entries had a three-day federal window."
            if recent else "The catalog lists no additions in this period.")
    return f"""## Latest records

| Source | Through | Coverage |
| --- | --- | --- |
| [CISA catalog](live/catalog.csv) | {end} | {int(latest['records']):,} records · [source file](https://github.com/cisagov/kev-data/blob/{latest['commit']}/known_exploited_vulnerabilities.json) |
| [Catalog history](live/versions.csv) | {latest['committed_at'][:10]} | {len(versions):,} versions · [replay changes](live/changes.csv) |
| [Daily editions](live/editions.csv) | {daily[-1]['edition']} | {len(daily):,} editions · {total:,} results |

**30 days ending {end}** · {note} [Explore the daily publication](https://boxscoresecurity.com/security/).

The tables refresh daily when sources change. The studies below keep their original samples."""
