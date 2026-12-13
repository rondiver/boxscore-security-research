# A KEV version check delayed 12 entries until their due date or later in our test

*Boxscore Security · Research 02 · Revised December 13, 2026 · [Published article](https://boxscoresecurity.com/research/2026-12-13/)*

On July 7, 2026, CISA released [a catalog of 1,631 vulnerabilities](https://github.com/cisagov/kev-data/blob/da74638721468c593fce61dd60a5decc5ef9b0b7/known_exploited_vulnerabilities.json). A little over four hours later, [CISA added four more](https://github.com/cisagov/kev-data/commit/860e9cb9c6056187f53df93e629c3df8b4435880). Both files carried the version label `2026.07.07`.

Our test importer read the first file and skipped the second because it had already seen that version. It first picked up the four additions in the [July 10 file](https://github.com/cisagov/kev-data/blob/a35cad83b705964915e6d14d9a4977422b884a7c/known_exploited_vulnerabilities.json). All four were due July 10.

## What the importer missed

We replayed 358 files from CISA’s Known Exploited Vulnerabilities catalog in archive order. We gave the importer every file. Its only shortcut was to keep the first file for each version label.

Of the 577 distinct CVEs that first appeared after the opening file, the importer picked up 518 immediately. It picked up another 46 later, with at least one calendar day left before the original due date.

That left 13. Eleven first appeared in the importer on the due date. One appeared two days after it. The last appeared and disappeared under a single label and never reached the importer. That entry was CVE-2026-69836. We excluded that brief appearance from the headline count.

The overdue case was [CVE-2026-1281](https://github.com/cisagov/kev-data/commit/6bc191b6944f5989ccbe22528e0761e50f1c558f). It appeared, disappeared and [returned on January 29](https://github.com/cisagov/kev-data/commit/349cf84024ee164beed849d18d1f91a2f5ddef46). Its due date was February 1. The [next version label](https://github.com/cisagov/kev-data/blob/f8af51a702e961ef4216891ba1aa1ec38a0795f3/known_exploited_vulnerabilities.json) arrived February 3.

## Would checking the entry count fix it?

For new entries in this sample, yes. We ran the importer again, this time accepting a file whenever the version label **or** entry count changed. It picked up all 577 at their first appearance.

| First import | Version changed | Version or count changed |
| --- | ---: | ---: |
| At first appearance | 518 | 577 |
| Later, before due date | 46 | 0 |
| On due date | 11 | 0 |
| After due date | 1 | 0 |
| Never imported | 1 | 0 |

Existing tickets were a different matter. Five times, a future deadline moved earlier while both the version label and count stayed the same. The second importer caught all five changes on its next accepted file, before the revised deadline.

The biggest date change and the tightest deadline were different cases.

- [CVE-2025-0108](https://boxscoresecurity.com/security/changes/kev/c1a93886cde8/CVE-2025-0108/) moved from April 8 to March 11, 2025. The two dates were four weeks apart. The importer carried the old date for about 18 hours.
- [CVE-2025-55182](https://boxscoresecurity.com/security/changes/kev/efaebb85a372/CVE-2025-55182/) moved from December 26 to December 12, 2025. The revision was in a December 9 file. The importer picked it up on December 11, one calendar day before it was due.

## Boxscore assessment

**For teams importing KEV, replay the two July 7 files and check that the second one adds four entries.** Then replay the December 9 revision and check that the existing ticket changes to December 12. Those tests exercise two separate jobs, finding new records and revising old ones.

Compare new file contents with the last processed copy. For each CVE, flag changes to existing due dates as well as new IDs. A team that already does this can use the file pairs as regression tests.

### What the replay measures

We used each file’s UTC release date and the federal due date shown at first appearance. We excluded the 1,252 entries already present at the start, counted returns once and tracked subsequent due-date changes separately. The sample covers 358 readable files committed from January 27, 2025 through December 12, 2026. [One file was unreadable](../data/skipped.csv).

The simulation assumes access to every archived release. A service that first fetched the second July 7 file would have seen all four entries that day. These results describe the two rules we tested. They do not establish how any agency configured its systems or whether it missed a deadline.

[Check all 577 entries](../data/import-replay.csv) · [When each revision reached the model](../data/deadline-followup.csv) · [Original October comparison](https://boxscoresecurity.com/research/2026-12-13/comparison.csv)

Run `python3 reproduce.py` from the repository root. [Calculation](../import_studies.py) · [Sources and methods](../METHODS.md)
