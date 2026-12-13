"""Build or verify all summary files offline with Python 3.10+."""
import argparse
import csv
import io
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
END = date(2026, 12, 11)
START = END - timedelta(days=179)


def read(path):
    with (ROOT / path).open(newline="") as fp:
        return list(csv.DictReader(fp))


def table(header, rows):
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows([header.split(","), *rows])
    return out.getvalue()


def replay(*, snapshots=None):
    """Fill requested commit keys with copies while checking the frozen history."""
    versions = read("data/versions.csv")
    changes = defaultdict(list)
    for event in read("data/changes.csv"):
        changes[event["commit"]].append(event)
    state = {}
    for version in versions:
        for event in changes.pop(version["commit"], []):
            key = event["cve_id"]
            if state.get(key, ("", "")) != (event["old_added"], event["old_due"]):
                raise ValueError("Prior state mismatch for " + key)
            if event["event"] == "absent":
                del state[key]
            else:
                state[key] = event["added"], event["due"]
        if len(state) != int(version["records"]):
            raise ValueError("Incomplete version " + version["commit"])
        if snapshots is not None and version["commit"] in snapshots:
            snapshots[version["commit"]] = state.copy()
    baseline = {r["cveID"]: (r["dateAdded"], r["dueDate"])
                for r in read("sources/kev-2026-12-11.csv")}
    if changes or state != baseline or len(versions) != 358 or len(state) != 1826:
        raise ValueError("Source history and dated baseline disagree")
    return state


def chart(periods):
    bars = []
    for i, (_, end, total, count, pct) in enumerate(periods):
        width = 5.6 * float(pct)
        bars.append(f'''<g transform="translate(38 {142+i*43})">
<text y="16">{end.strftime("%b %d")}</text>
<rect x="110" width="560" height="21" fill="#e5e5dc"/>
<rect x="110" width="{width:.1f}" height="21" fill="{'#a13720' if i == 5 else '#24546e'}"/>
<text x="765" y="17" text-anchor="end" font-weight="bold">{pct}%</text>
<text x="882" y="17" text-anchor="end">{count} / {total}</text></g>''')
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 470" width="960" height="470" role="img" aria-labelledby="title desc">
<title id="title">Three-day federal windows among CISA KEV additions</title>
<desc id="desc">Six 30-day periods ending December 11, 2026. Overall 162 of 207, or 78.3 percent.</desc>
<rect width="960" height="470" fill="#fbfaf5"/>
<g fill="#162a35" font-family="DejaVu Sans, sans-serif" font-size="18">
<text x="38" y="47" font-family="Georgia, serif" font-weight="bold" font-size="32">How often did CISA set a three-day window?</text>
<text x="38" y="80">Share of catalog additions by 30-day period · June 15 – December 11, 2026</text>
<path d="M38 95H920 M38 405H920" stroke="#86939a"/>
<g font-size="14" font-weight="bold"><text x="38" y="122">ENDING</text><text x="148" y="122">0%</text><text x="708" y="122" text-anchor="end">100%</text><text x="920" y="122" text-anchor="end">ENTRIES</text></g>
{''.join(bars)}
<text x="38" y="442" font-size="15">CISA KEV · December 12 snapshot · Due date minus listing date</text>
<text x="920" y="442" font-size="16" text-anchor="end" font-weight="bold">boxscoresecurity.com</text>
</g></svg>
'''


def weekly_check(study, appearances):
    """Count matching CVEs absent from the seven editions ending on their listing day."""
    matched, outside, short = 0, 0, 0
    for key, _, _, _, added, _, _, window in study:
        day = date.fromisoformat(added)
        dates = [d for d in appearances.get(key, ()) if d <= day]
        if not dates:
            continue
        matched += 1
        if max(dates) < day - timedelta(days=6):
            outside += 1
            short += window == 3
    return matched, outside, short


def build():
    state = replay()
    editions, matches = {}, {}
    appearances = defaultdict(list)
    for r in read("sources/editions.csv"):
        editions[r["edition"]] = int(r["published_count"])
        if r["cve_id"]:
            matches.setdefault(r["cve_id"], (r["edition"], r["rank"]))
            appearances[r["cve_id"]].append(date.fromisoformat(r["edition"]))
    if len(editions) != 206:
        raise ValueError("Expected 206 editions")
    rows, study = [], []
    for key, (added, due) in sorted(state.items(), key=lambda x: (x[1][0], x[0])):
        day = date.fromisoformat(added)
        if not START <= day <= END:
            continue
        window = (date.fromisoformat(due) - day).days
        rows.append((key, day, due, window))
        if day >= END - timedelta(days=29):
            edition, rank = matches.get(key, ("", ""))
            lag = (day - date.fromisoformat(edition)).days if edition else ""
            study.append((key, edition, rank, editions.get(edition, ""), added, lag, due, window))
    periods = []
    for i in range(6):
        start = START + timedelta(days=30*i)
        end = start + timedelta(days=29)
        windows = [r[-1] for r in rows if start <= r[1] <= end]
        n = windows.count(3)
        periods.append((start, end, len(windows), n, f"{100*n/len(windows):.1f}"))
    long = [r for r in study if r[5] != "" and r[5] >= 30]
    counts = (len(rows), sum(r[-1] == 3 for r in rows), len(study), len(long),
              sum(r[-1] == 3 for r in long), sum(r[-1] == 3 for r in study))
    if counts != (207, 162, 47, 4, 4, 38):
        raise ValueError(f"Check published findings against {counts}")
    weekly = weekly_check(study, appearances)
    if weekly != (38, 11, 8):
        raise ValueError(f"Check the seven-day assessment against {weekly}")
    return {
        "data/federal-windows.csv": table("cve_id,added,due,days", rows),
        "data/periods.csv": table("start,end,total,three_days,percent", periods),
        "data/edition-matches.csv": table("cve_id,edition,rank,edition_size,added,lag_days,due,window_days", study),
        "figures/federal-windows.svg": chart(periods),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    from studies import build_studies
    for path, content in {**build(), **build_studies()}.items():
        if args.write:
            (ROOT / path).write_bytes(content.encode())
        if (ROOT / path).read_bytes() != content.encode():
            raise SystemExit("Mismatch in " + path)
    print("Verified six studies and replayed the 358-version baseline. Three-day windows: 162/207 (78.3%), including 38/47 in the final 30 days.")
    print("Seven-day filter: 11 of 38 matches outside the report, 8 with three-day windows.")
    print("Five future deadlines moved earlier under unchanged version labels and entry counts.")
    print("Of 577 first appearances, 14 preceded the CVE publication date, including two published on the due date.")
    print("A label-only replay saw 11 entries on the due date and one later. One never appeared in the selected files.")
    print("Accepting a changed label or count saw every new ID immediately and all five revisions before their deadlines.")
