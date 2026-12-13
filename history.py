"""Rebuild the dated KEV history from an existing clone of cisagov/kev-data."""
import csv
import json
import subprocess
import sys
from pathlib import Path

END = "1f882a9b12d36d6d3d0d29e6b0a02ddba7b501cb"
FILE = "known_exploited_vulnerabilities.json"
ROOT = Path(__file__).resolve().parent


def extract(repo):
    def git(*args):
        return subprocess.check_output(["git", "-C", repo, *args])

    log = git("log", "--first-parent", "--reverse", "--format=%H %cI", END, "--", FILE)
    versions, events, previous = [], [], {}
    skipped = []
    for line in log.decode().splitlines():
        commit, stamp = line.split()
        # Git versions differ in rendering UTC as Z or +00:00.
        if stamp.endswith("Z"):
            stamp = stamp[:-1] + "+00:00"
        try:
            doc = json.loads(git("show", commit + ":" + FILE))
        except json.JSONDecodeError:
            skipped.append((commit, stamp, "invalid JSON"))
            continue
        entries = doc["vulnerabilities"]
        current = {e["cveID"]: (e["dateAdded"], e["dueDate"]) for e in entries}
        if not current or len(current) != len(entries) or len(current) != doc["count"]:
            skipped.append((commit, stamp, "empty, duplicate or count mismatch"))
            continue
        versions.append((commit, stamp, doc["catalogVersion"], doc["dateReleased"], len(current)))
        for key in sorted(current.keys() | previous.keys()):
            if previous.get(key) == current.get(key):
                continue
            kind = ("baseline" if len(versions) == 1 else "absent" if key not in current
                    else "appeared" if key not in previous else "revised")
            events.append((commit, kind, key, *previous.get(key, ("", "")), *current.get(key, ("", ""))))
        previous = current
    with (ROOT / "sources/kev-2026-12-11.csv").open() as f:
        if previous != {r["cveID"]: (r["dateAdded"], r["dueDate"]) for r in csv.DictReader(f)}:
            raise ValueError("Final state differs from the Boxscore baseline")
    for name, header, rows in [
        ("skipped", "commit,committed_at,reason", skipped),
        ("versions", "commit,committed_at,catalog_version,dateReleased,records", versions),
        ("changes", "commit,event,cve_id,old_added,old_due,added,due", events),
    ]:
        with (ROOT / "data" / (name + ".csv")).open("w", newline="") as f:
            csv.writer(f, lineterminator="\n").writerows([header.split(","), *rows])
    print(len(versions), "versions,", len(events), "events")


if __name__ == "__main__":
    extract(sys.argv[1])
