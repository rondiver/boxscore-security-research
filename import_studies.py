"""Research 01 and 02, December 13 revision. Offline, using frozen files only."""
from collections import Counter
from datetime import date

from reproduce import read, replay, table

CVE_COMMIT = "6b7cfab04a5c80cda2fd600749e6f879faee5283"


def file_url(v):
    return f"https://github.com/cisagov/kev-data/blob/{v['commit']}/known_exploited_vulnerabilities.json"


def version_count(v):
    return v["catalog_version"], v["records"]


def accepted(versions, signature):
    """A skip leaves the last accepted file in place. A change back also counts."""
    previous = None
    for v in versions:
        current = signature(v)
        if current != previous:
            yield v
            previous = current


def first_seen(files, snapshots):
    seen = {}
    for v in files:
        for key in snapshots[v["commit"]]:
            seen.setdefault(key, v)
    return seen


def publication_dates(first, snapshots):
    records = read("sources/publications.csv")
    pub = {r["cve_id"]: r for r in records}
    if len(records) != len(first) or pub.keys() != first.keys():
        raise ValueError("CVE publication evidence must cover every first appearance exactly once")
    cohort = {r["cveID"]: (r["dateAdded"], r["dueDate"]) for r in read("sources/kev-2026-12-11.csv")
              if "2026-11-12" <= r["dateAdded"] <= "2026-12-11"}
    if len(cohort) != 47 or not cohort.keys() <= first.keys():
        raise ValueError("Original study cohort changed")
    rows, late, on_due = [], set(), set()
    for key, v in first.items():
        added, due = snapshots[v["commit"]][key]
        if key in cohort and cohort[key] != (added, due):
            raise ValueError("Check original listing and due dates for " + key)
        stamp = pub[key]["published_at"]
        if pub[key]["commit"] != CVE_COMMIT or not stamp.endswith("Z"):
            raise ValueError("Unpinned or non-UTC timestamp for " + key)
        day = stamp[:10]
        _, year, number = key.split("-")
        link = (f"https://github.com/CVEProject/cvelistV5/blob/{CVE_COMMIT}/cves/"
                f"{year}/{number[:-3] or '0'}xxx/{key}.json")
        days = (date.fromisoformat(due) - date.fromisoformat(day)).days
        if days < 0:
            raise ValueError("Publication after initial deadline for " + key)
        if day > added:
            late.add(key)
        if days == 0:
            on_due.add(key)
        rows.append((key, int(key in cohort), added, v["dateReleased"], due, stamp, int(day > added),
                     days, link, file_url(v)))
    advisories = read("sources/geoserver.csv")
    if (len(late) != 14 or len(late & cohort.keys()) != 3 or len(advisories) != 2
            or on_due != {"CVE-2026-129243", "CVE-2026-120705"}
            or {a["cve_id"] for a in advisories} != on_due):
        raise ValueError("Check the publication and due-date comparison")
    for row in advisories:
        key = row["cve_id"]
        if (row["published_at"][:10], first[key]["dateReleased"][:10],
                *cohort[key]) != (
                "2026-11-23", "2026-11-27", "2026-11-27", "2026-11-30"):
            raise ValueError("GeoServer timeline changed for " + key)
    return table("cve_id,in_original_47,kev_added,kev_first_file_utc,due_at_first_appearance,"
                 "cve_publication_utc,published_on_later_day,days_from_publication_to_due,"
                 "cve_record,kev_file", rows)


def import_results(first, snapshots, labels, pairs):
    by_label, by_pair = first_seen(labels, snapshots), first_seen(pairs, snapshots)
    rows, outcomes = [], Counter()
    for key, v in first.items():
        if by_pair.get(key) != v:
            raise ValueError("Label or count missed a first appearance for " + key)
        due = snapshots[v["commit"]][key][1]
        chosen = by_label.get(key)
        observed = chosen["dateReleased"] if chosen else ""
        if not chosen:
            status = "absent from selected files"
        elif chosen == v:
            status = "first file"
        elif observed[:10] < due:
            status = "later, before due"
        else:
            status = "on due date" if observed[:10] == due else "after due date"
        outcomes[status] += 1
        rows.append((key, v["catalog_version"], v["dateReleased"], due, observed, status,
                     by_pair[key]["dateReleased"], file_url(v), file_url(chosen) if chosen else ""))
    if outcomes != {"first file": 518, "later, before due": 46, "on due date": 11,
                    "after due date": 1, "absent from selected files": 1}:
        raise ValueError(f"Check importer results against {outcomes}")
    return table("cve_id,version,first_release_utc,initial_due,first_file_per_label_utc,status,"
                 "label_or_count_utc,first_file,first_file_per_label", rows)


def followup(versions, snapshots, pairs):
    """Compare actual contents of the accepted files on either side of each edit."""
    rows = []
    ranks = {v["commit"]: i for i, v in enumerate(versions)}
    for before, after in zip(versions, versions[1:]):
        prior, revised = snapshots[before["commit"]], snapshots[after["commit"]]
        for key in sorted(prior.keys() & revised.keys()):
            old, due = prior[key][1], revised[key][1]
            if not after["dateReleased"][:10] < due < old:
                continue
            idx = ranks[after["commit"]]
            previous = next(v for v in reversed(pairs) if ranks[v["commit"]] < idx)
            following = next(v for v in pairs if ranks[v["commit"]] >= idx)
            if (following == after or snapshots[previous["commit"]][key][1] != old
                    or snapshots[following["commit"]][key][1] != due or following["dateReleased"][:10] >= due):
                raise ValueError("Check importer catch-up for " + key)
            rows.append((key, old, due, after["dateReleased"], following["dateReleased"],
                         file_url(before), file_url(after), file_url(following)))
    if len(rows) != 5:
        raise ValueError("Unexpected number of earlier future deadlines")
    return table("cve_id,previous_due,revised_due,revision_utc,next_accepted_utc,before_file,"
                 "revision_file,next_accepted_file", rows)


def build_import_studies():
    versions = read("data/versions.csv")
    snapshots = dict.fromkeys(v["commit"] for v in versions)
    replay(snapshots=snapshots)
    baseline = snapshots[versions[0]["commit"]]
    first = {k: v for k, v in first_seen(versions, snapshots).items() if k not in baseline}
    labels = list(accepted(versions, lambda v: v["catalog_version"]))
    pairs = list(accepted(versions, version_count))
    if (len(baseline), len(first), len(labels), len(pairs)) != (1252, 577, 282, 319):
        raise ValueError("Check the study inputs")
    return {
        "data/publication-dates.csv": publication_dates(first, snapshots),
        "data/import-replay.csv": import_results(first, snapshots, labels, pairs),
        "data/deadline-followup.csv": followup(versions, snapshots, pairs),
    }
