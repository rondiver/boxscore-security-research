import json
import unittest
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import refresh
from import_studies import accepted, version_count
import update_readme
from reproduce import build, read, ROOT, weekly_check
from studies import build_studies, current_summary


class ResearchTests(unittest.TestCase):
    def test_publication_sequence(self):
        dates = read("data/publication-dates.csv")
        self.assertEqual(len({r["cve_id"] for r in dates}), 577)
        self.assertEqual(sum(r["in_original_47"] == "1" for r in dates), 47)
        late = [r for r in dates if r["cve_publication_utc"][:10] > r["kev_added"]]
        self.assertEqual(len(late), 14)
        self.assertEqual(sum(r["in_original_47"] == "1" for r in late), 3)
        due = {r["cve_id"] for r in dates if r["cve_publication_utc"][:10] == r["due_at_first_appearance"]}
        self.assertEqual(due, {"CVE-2026-120705", "CVE-2026-129243"})
        self.assertEqual({r["cve_id"] for r in read("sources/geoserver.csv")}, due)

    def test_importer_compares_against_last_accepted_file(self):
        versions = [{"catalog_version": k, "records": n} for k,n in
                    [("a", 1), ("a", 2), ("a", 2), ("a", 1), ("b", 1)]]
        self.assertEqual(list(accepted(versions, version_count)), [versions[i] for i in (0, 1, 3, 4)])
        self.assertEqual(list(accepted(versions, lambda r: r["catalog_version"])), [versions[0], versions[-1]])

    def test_importer_examples(self):
        rows = read("data/import-replay.csv")
        self.assertEqual(len(rows), 577)
        self.assertTrue(all(r["first_release_utc"] == r["label_or_count_utc"] for r in rows))
        july = [r for r in rows if r["first_release_utc"].startswith("2026-07-07T18:28:")]
        self.assertEqual(len(july), 4)
        for r in july:
            self.assertEqual(r["first_file_per_label_utc"][:10], "2026-07-10")
            self.assertEqual(r["initial_due"], "2026-07-10")
        self.assertEqual([r["cve_id"] for r in rows if not r["first_file_per_label_utc"]], ["CVE-2026-69836"])
        after = [r for r in rows if r["first_file_per_label_utc"][:10] > r["initial_due"]]
        self.assertEqual([(r["cve_id"], r["initial_due"], r["first_file_per_label_utc"][:10]) for r in after],
                         [("CVE-2026-1281", "2026-02-01", "2026-02-03")])
        revised = read("data/deadline-followup.csv")
        self.assertEqual(len(revised), 5)
        self.assertTrue(all(r["next_accepted_utc"][:10] < r["revised_due"] for r in revised))
        self.assertEqual(revised[0]["next_accepted_utc"][:19], "2025-02-19T14:08:44")
        self.assertEqual(revised[3]["next_accepted_utc"][:10], "2025-12-11")

    def test_offline_results(self):
        for path, expected in {**build(), **build_studies()}.items():
            self.assertEqual((ROOT / path).read_bytes(), expected.encode(), path)

    def test_weekly_cutoff_uses_last_appearance_by_listing(self):
        cases = {"today": [9], "day_six": [3], "day_seven": [2], "repeat": [1, 7],
                 "future": [10], "missing": [], "older": [1, 10]}
        dates = {key: [date(2026, 12, d) for d in days] for key, days in cases.items()}
        rows = [(key, "", "", "", "2026-12-09", "", "", 14 if key == "older" else 3)
                for key in cases]
        self.assertEqual(weekly_check(rows, dates), (5, 2, 1))

    def test_future_deadlines(self):
        rows = read("data/earlier-deadlines.csv")
        self.assertEqual([int(r["days_earlier"]) for r in rows], [28, 1, 1, 14, 1])
        for r in rows:
            self.assertLess(r["released_at"][:10], r["due"])
            self.assertLess(r["due"], r["old_due"])
            self.assertEqual(r["before_count"], r["after_count"])
            self.assertEqual(r["before_version"], r["after_version"])
            if r["added"] != r["old_added"]:
                self.assertEqual((date.fromisoformat(r["old_added"]) - date.fromisoformat(r["added"])).days, 1)
        self.assertEqual([(r["old_due"], r["due"]) for r in rows if r["added"] == r["old_added"]],
                         [("2025-04-08", "2025-03-11"), ("2025-12-26", "2025-12-12")])

    def test_missing_is_distinct_from_zero(self):
        doc = {"day": "2026-12-11", "published_count": 1, "results": [
            {"cve_id": "CVE-2026-52910", "cvss_base": None, "cvss_severity": None, "epss_score": 0}]}
        day = date.fromisoformat(doc["day"])
        self.assertEqual(refresh.edition_row(day, json.dumps(doc).encode())[3:7], (0, 0, 1, 0))
        doc["published_count"] = 2
        with self.assertRaises(ValueError):
            refresh.edition_row(day, json.dumps(doc).encode())

    def test_reject_duplicate_ids(self):
        row = {"cveID":"CVE-2026-52910", "dateAdded":"2026-12-09", "dueDate":"2026-12-12",
               "knownRansomwareCampaignUse":"Unknown"}
        with self.assertRaises(ValueError):
            refresh.parse_catalog({"count":2, "vulnerabilities":[row, row]})

    def test_append_only(self):
        with TemporaryDirectory() as tmp, patch.object(refresh, "ROOT", Path(tmp)):
            (Path(tmp) / "live").mkdir()
            refresh.save({"versions.csv":"one\n"})
            refresh.save({"versions.csv":"one\ntwo\n"})
            with self.assertRaises(ValueError):
                refresh.save({"versions.csv":"two\n"})
            self.assertEqual((Path(tmp) / "live/versions.csv").read_text(), "one\ntwo\n")

    def test_readme_boundaries(self):
        text = "before" + update_readme.START + update_readme.END + "after"
        rendered = update_readme.render(text)
        self.assertEqual(rendered, update_readme.render(rendered))
        self.assertTrue(rendered.startswith("before") and rendered.endswith("after"))
        self.assertIn(current_summary(), rendered)
        with self.assertRaises(ValueError):
            update_readme.render(text + text)

    def test_article_examples(self):
        dates = read("data/date-revisions.csv")
        change = [r for r in dates if r["commit"].startswith("be330da")]
        self.assertEqual([(r["old_due"], r["due"]) for r in change],
                         [("2026-09-09","2026-08-29"), ("2026-10-02","2026-10-13")])
        paired = read("data/october-comparison.csv")
        self.assertEqual(len({r["cve_id"] for r in paired}), 1739)
        first = {r["cve_id"] for r in paired if r["old_window_days"] == "3"}
        second = {r["cve_id"] for r in paired if r["window_days"] == "3"}
        self.assertEqual((len(first), len(second)), (130, 130))
        self.assertEqual(first - second, {"CVE-2026-86950"})
        self.assertEqual(second - first, {"CVE-2022-0995"})
        cohort = read("data/edition-matches.csv")
        self.assertEqual(sum(not r["edition"] for r in cohort), 6)
        self.assertEqual(sum(int(r["lag_days"] or 0) < 0 for r in cohort), 3)
        self.assertEqual(max(int(r["lag_days"] or 0) for r in cohort), 173)
