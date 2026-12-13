# Methods and source notes

## Source boundaries

The [CISA KEV mirror](https://github.com/cisagov/kev-data) supplies catalog dates. Boxscore supplies edition dates and ranks. All arithmetic uses calendar days. The two sources have different histories.

| File | Contents |
| --- | --- |
| [Baseline](sources/kev-2026-12-11.csv) | CVE ID, dateAdded and dueDate for every record in the [December 11 catalog](https://github.com/cisagov/kev-data/blob/1f882a9b12d36d6d3d0d29e6b0a02ddba7b501cb/known_exploited_vulnerabilities.json). The Boxscore fetch was December 12, 2026 at 18:20:23 UTC. |
| [Versions](data/versions.csv) | Source commit, Git timestamp with offset, catalog label, publisher release timestamp and row count. File order follows the first-parent Git history. Multiple releases may have the same label. |
| [Changes](data/changes.csv) | One event per changed identifier. Only listing and due dates are compared. A summary or vendor edit alone produces no event. Empty old or new fields indicate absence from that side of the comparison. |
| [Excluded versions](data/skipped.csv) | The February 25, 2025 commit contains incomplete JSON. The following comparison spans the gap. |
| [Editions](sources/editions.csv) | Extract of the 206 Boxscore daily results files from May 20 through December 11, 2026. Each matching row contains a CVE ID and rank. A blank pair means no member of the 47-entry cohort matched that edition. The edition size repeats for multiple matches. |

## Replay the source history

Read versions in file order. Apply each commit’s events to a map keyed by CVE identifier. The first file supplies 1,252 baseline records. Later versions contain 578 appearances, four absences and 24 date revisions. An appearance can be a return. An absence records only that the identifier disappeared from that file. A date revision can correct a historical error. It does not establish that an agency received a new deadline.

The offline check validates earlier values and row counts, then compares the replayed state with the independent Boxscore extract. To rebuild the version and change files from Git, use a full clone with history. The script pins the ending commit.

```sh
git clone https://github.com/cisagov/kev-data.git ../kev-data
python3 history.py ../kev-data
python3 reproduce.py
git diff --exit-code -- data/
```

## Research 01 and 02, revised December 13, 2026

Both studies use the same [358 readable files](data/versions.csv) through commit `1f882a9`. Exclude the 1,252 IDs in the opening file, then take each new ID once, including an ID that later disappears. The resulting 577 IDs include one that returned. Read each initial listing date and due date from the file in which the ID first appeared. [The calculation](import_studies.py) replays every state using the pinned events. Run `python3 reproduce.py` to verify both studies offline.

### Research 01 · Publication dates

Join first appearances to [577 CVE Program timestamps](sources/publications.csv) by ID. The extract contains only identifier, publication timestamp and source commit. Read the `cveMetadata.datePublished` field from the record at [cvelistV5 commit 6b7cfab](https://github.com/CVEProject/cvelistV5/tree/6b7cfab04a5c80cda2fd600749e6f879faee5283). The [comparison file](data/publication-dates.csv) links to the exact record and CISA file in every row. We use the following checks.

- Compare the UTC publication date with the original KEV listing date. A later date gives `published_on_later_day` a value of 1. Fourteen records qualify. Three also belong to the earlier 47-entry study.
- Subtract the publication date from the original due date. Two rows have zero days and none have a negative interval.
- For those two rows, [the project advisory extract](sources/geoserver.csv) links to each GeoServer advisory and its public metadata endpoint. We checked `cve_id`, `ghsa_id`, `published_at`, `html_url` and withdrawal status. The links reflect the published records at review time. We cannot reconstruct the content each reader received on the publication day.

The three dates describe separate events. An advisory may be available before publication of a CVE record. A KEV due date states a calendar day without an hour. The comparison does not establish when any particular feed delivered the item.

### Research 02 · Import replay

Feed every usable file to both rules in commit order. The first accepts a changed version label. The second accepts a change to either the label or the entry count. Compare to the last accepted file each time, so a count returning to a previous value still triggers a refresh. All occurrences of each label in this sample are consecutive. The rules accepted 282 and 319 files, respectively.

For every new ID, compare its first source release with the first accepted file containing that ID. Use `dateReleased` in UTC, separate from the Git commit time. The [replay](data/import-replay.csv) assigns mutually exclusive results. The label rule imported 518 IDs immediately, 46 later but before the initial due date, 11 on the due date and one after it. One ID never appeared in the selected files and has a blank timestamp. The 12 in the headline count only the 11 and the one. The second rule caught all 577 immediately.

[Follow up each of five revisions](data/deadline-followup.csv) that brought a future deadline closer. Verify the last accepted file contained the earlier value, then inspect the first accepted file after the edit. Check that the new due date is present and still ahead. All five passed this check. The elapsed time measures the gap between release timestamps in the replay. An actual polling schedule can encounter a different sequence.

## Original Research 02 · October comparison

The [October comparison](data/october-comparison.csv) pairs every CVE in the 17:20 and 20:09 UTC releases on October 8, 2026. In [studies.py](studies.py), `october_comparison()` takes snapshots while replaying the frozen date history. It checks the two commit identifiers, verifies that the CVE sets match and subtracts the listing date from the due date separately in each file. The [published comparison](https://boxscoresecurity.com/research/2026-12-13/comparison.csv) uses the same columns. Both files contain 130 three-day windows. The sets differ by one CVE in each direction.

For the [five earlier deadlines](data/earlier-deadlines.csv), `earlier_deadlines()` joins each date revision to its new file and the preceding readable file. Keep rows where the UTC release day of the new file falls strictly before the new due date, and that due date falls strictly before the old one. Check version labels and record counts **after** selecting the rows. Compare listing dates separately to see whether the window shortened. The [published supplement](https://boxscoresecurity.com/research/2026-12-13/earlier-deadlines.csv) contains both commits for each comparison.

The [change tracker](https://boxscoresecurity.com/security/changes/) uses the living catalog history below. Each linked comparison identifies a CVE and its source files. For CVSS it uses the separate RESCORED entries in Boxscore’s frozen daily exports. Publication intervals use [pinned CVE Program timestamps](https://boxscoresecurity.com/security/changes/sources/publications.csv), which can differ from edition dates. They count calendar days from publication to the listing date in the first appearance file, even if a later file revises the date.

## Federal windows

Select all rows with dateAdded from June 15 through December 11, inclusive, in the pinned December snapshot. Subtract dateAdded from dueDate. Split into six successive 30-day periods by listing date. Divide the count with an interval of exactly three days by all entries in that period. For the aggregate, divide total counts directly. Do not average the percentages. We use the deadlines in the final snapshot, including corrections. A three-day interval does not specify an exact number of hours.

## Edition matches

Select entries listed from November 12 through December 11 inclusive. Read the results array from each archived edition in ascending order. For example, the [June 19 file](https://boxscoresecurity.com/security/2026-06-19/data.json) includes the Linux record at rank 194. Keep the earliest match and subtract its edition date from dateAdded. A negative interval means the catalog date came first. Unmatched rows retain empty fields. The [published study data](https://boxscoresecurity.com/research/2026-12-11/data.json) includes all 47 records. Some editions were assembled later. These comparisons cannot test how well a score predicted future exploitation.

For the seven-day test, `weekly_check()` in [reproduce.py](reproduce.py) uses every match in the edition extract. For each CVE, ignore appearances after its listing day and set aside IDs with no remaining appearance. Check whether any of the last seven edition dates, including the listing day, contained the ID. For this sample each matching CVE appeared only once, so filtering [the results](data/edition-matches.csv) for `lag_days` of 7 or more gives the same 11 older matches. Eight have `window_days` of 3.

## Attribution and corrections

CISA distributes the KEV database under [CC0](https://github.com/cisagov/kev-data/blob/1f882a9b12d36d6d3d0d29e6b0a02ddba7b501cb/LICENSE). The [press page](https://boxscoresecurity.com/press/) explains reuse of Boxscore charts. Please cite the study date, filename and commit. Report discrepancies with the relevant ID and a dated source to [Ron Diver](mailto:rondiver@gmail.com).

## Optional check against original editions

If you have local copies of the 206 public daily exports, arrange them as `YYYY-MM-DD/data.json` beneath a common directory. Run `python3 verify_archive.py /path/to/editions` to check every edition size, rank and match against the extract. This reads local files only. The offline reproduction command needs no separate archive.

## Living data and daily checks

The [refresh workflow](.github/workflows/refresh.yml) requests a run at 08:41 UTC daily. GitHub may start it later. It reads the first-parent history of CISA’s develop branch, skips the documented invalid commit, checks for duplicate identifiers, and verifies the original December baseline. A malformed new file or a rewrite of recorded history stops publication for review.

- [Versions](live/versions.csv) follows commit order. [Changes](live/changes.csv) provides old and new listing date, federal deadline and knownRansomwareCampaignUse. Empty prior fields indicate an appearance, empty later fields an absence. The baseline contains only later fields. Each additional row replaces all three tracked values for its ID.
- [Catalog](live/catalog.csv) is the current state obtained by replay. A change to another upstream field alone produces no row in our change ledger.
- [Editions](live/editions.csv) has one row per frozen daily export. The columns both, cvss_only, epss_only and neither partition all results by non-null score availability. Critical counts use the printed CVSS severity. The SHA-256 identifies the original JSON bytes. Results are edition rows, not necessarily distinct identifiers across days.
- Daily runs read the [latest edition pointer](https://boxscoresecurity.com/security/latest/data.json) and fetch missing editions in order. A rollback or missing day fails the run. Previously recorded days stay unchanged. To recheck all prior bytes, use the local archive option below.

Use a full clone of the upstream develop branch at the desired revision. On your own branch, run the following to refresh. Omit the archive option to download only missing days.

```sh
python3 refresh.py ../kev-data --archive /path/to/editions
python3 reproduce.py
python3 update_readme.py
python3 -m unittest
```

The README summary uses the date of the last catalog release and the previous 29 calendar days. Its rolling denominator may differ from the site’s edition-based window. The six studies use the original pinned sample. The scheduled job can change only the four living CSVs and the marked README block. If upstream is unchanged there is no new commit.
