"""Refresh living tables. The research inputs pinned to December 11 stay frozen."""
import argparse
import csv
import hashlib
import json
import re
import subprocess
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.request import urlopen

from history import END as PIN, FILE
from reproduce import ROOT, read, replay, table

START = date(2026, 5, 20)
ARCHIVE = "https://boxscoresecurity.com/security/"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
FIELDS = "added,due,ransomware"


def parse_catalog(doc):
    state = {}
    for item in doc["vulnerabilities"]:
        key = item["cveID"]
        flag = item.get("knownRansomwareCampaignUse", "Unknown")
        if not CVE.fullmatch(key) or key in state or flag not in ("Known", "Unknown"):
            raise ValueError("Invalid or duplicate catalog row")
        state[key] = tuple(date.fromisoformat(item[k]).isoformat()
                           for k in ("dateAdded", "dueDate")) + (flag,)
    if not state or len(state) != doc["count"]:
        raise ValueError("Incomplete catalog")
    return state


def catalog_files(repo):
    def git(*args):
        return subprocess.check_output(["git", "-C", repo, *args])

    previous, versions, changes = {}, [], []
    excluded = {r["commit"] for r in read("data/skipped.csv")}
    log = git("log", "--first-parent", "--reverse", "--format=%H %cI", "HEAD", "--", FILE)
    pinned = replay()
    checked = False
    for line in log.decode().splitlines():
        commit, stamp = line.split()
        # Git versions differ in rendering UTC as Z or +00:00.
        if stamp.endswith("Z"):
            stamp = stamp[:-1] + "+00:00"
        if commit in excluded:
            continue
        doc = json.loads(git("show", commit + ":" + FILE))
        current = parse_catalog(doc)
        release = doc["dateReleased"]
        date.fromisoformat(release[:10])
        if not re.fullmatch(r"[0-9.]+", doc["catalogVersion"]):
            raise ValueError("Unexpected catalog version")
        versions.append((commit, stamp, doc["catalogVersion"], release, len(current)))
        for key in sorted(current.keys() | previous.keys()):
            before = previous.get(key, ("", "", ""))
            after = current.get(key, ("", "", ""))
            if before != after:
                changes.append((commit, key, *before, *after))
        if commit == PIN:
            if {k: v[:2] for k, v in current.items()} != pinned:
                raise ValueError("Historical checkpoint failed")
            checked = True
        previous = current
    if not checked:
        raise ValueError("Upstream history is missing the pinned commit")
    return {
        "versions.csv": table("commit,committed_at,catalog_version,dateReleased,records", versions),
        "changes.csv": table("commit,cve_id,old_added,old_due,old_ransomware," + FIELDS, changes),
        "catalog.csv": table("cve_id," + FIELDS, [(k, *v) for k, v in sorted(previous.items())]),
    }


def edition_row(day, raw):
    doc = json.loads(raw)
    results = doc["results"]
    n = len(results)
    if doc["day"] != str(day) or doc["published_count"] != n or len({r["cve_id"] for r in results}) != n:
        raise ValueError(f"Inconsistent archive export for {day}")
    scores = Counter((r["cvss_base"] is not None, r["epss_score"] is not None) for r in results)
    return (day, n, sum(r["cvss_severity"] == "CRITICAL" for r in results),
            scores[True, True], scores[True, False], scores[False, True], scores[False, False],
            hashlib.sha256(raw).hexdigest())


def archive_file(local=None):
    def load(path):
        if local:
            return (local / path).read_bytes()
        with urlopen(ARCHIVE + path, timeout=45) as response:
            return response.read()
    end = date.fromisoformat(json.loads(load("latest/data.json"))["day"])
    if not local:
        now = datetime.now(timezone.utc)
        due = now.date() - timedelta(days=1 if now.hour >= 13 else 2)
        if not due <= end <= now.date():
            raise ValueError(f"Boxscore latest is {end}, expected at least {due}")
    existing = ROOT / "live/editions.csv"
    rows = []
    if existing.exists() and not local:
        with existing.open() as f:
            rows = list(csv.reader(f))[1:]
    day = START + timedelta(days=len(rows))
    if day > end + timedelta(days=1):
        raise ValueError("Archive moved backwards")
    while day <= end:
        rows.append(edition_row(day, load(f"{day}/data.json")))
        day += timedelta(days=1)
    return table("edition,results,critical,both,cvss_only,epss_only,neither,sha256", rows)


def save(files):
    for name, content in files.items():
        path = ROOT / "live" / name
        if path.exists() and name != "catalog.csv" and not content.encode().startswith(path.read_bytes()):
            old, new = path.read_text().splitlines(), content.splitlines()
            line = next((i for i, pair in enumerate(zip(old, new)) if pair[0] != pair[1]), min(len(old), len(new)))
            raise ValueError(f"History mismatch in {name} line {line+1}: "
                             f"{old[line:line+1]!r} vs {new[line:line+1]!r}")
    for name, content in files.items():
        (ROOT / "live" / name).write_bytes(content.encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("repo", type=Path, help="Full clone of cisagov/kev-data")
    parser.add_argument("--archive", type=Path, help="Recheck all editions against a local security directory")
    args = parser.parse_args()
    save({**catalog_files(args.repo), "editions.csv": archive_file(args.archive)})
