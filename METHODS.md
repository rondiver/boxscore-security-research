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

## Federal windows

Select all rows with dateAdded from June 15 through December 11, inclusive, in the pinned December snapshot. Subtract dateAdded from dueDate. Split into six successive 30-day periods by listing date. Divide the count with an interval of exactly three days by all entries in that period. For the aggregate, divide total counts directly. Do not average the percentages. We use the deadlines in the final snapshot, including corrections. A three-day interval does not specify an exact number of hours.

## Edition matches

Select entries listed from November 12 through December 11 inclusive. Read the results array from each archived edition in ascending order. For example, the [June 19 file](https://boxscoresecurity.com/security/2026-06-19/data.json) includes the Linux record at rank 194. Keep the earliest match and subtract its edition date from dateAdded. A negative interval means the catalog date came first. Unmatched rows retain empty fields. The [published study data](https://boxscoresecurity.com/research/2026-12-11/data.json) includes all 47 records. Some editions were assembled later. These comparisons cannot test how well a score predicted future exploitation.

## Attribution and corrections

CISA distributes the KEV database under [CC0](https://github.com/cisagov/kev-data/blob/1f882a9b12d36d6d3d0d29e6b0a02ddba7b501cb/LICENSE). The [press page](https://boxscoresecurity.com/press/) explains reuse of Boxscore charts. Please cite the study date, filename and commit. Report discrepancies with the relevant ID and a dated source to [Ron Diver](mailto:rondiver@gmail.com).

## Optional check against original editions

If you have local copies of the 206 public daily exports, arrange them as `YYYY-MM-DD/data.json` beneath a common directory. Run `python3 verify_archive.py /path/to/editions` to check every edition size, rank and match against the extract. This reads local files only. The offline reproduction command needs no separate archive.
