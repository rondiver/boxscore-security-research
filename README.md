# Boxscore Security Research

We track how public vulnerability records change. Follow an individual deadline back to the file where it changed, compare daily disclosure counts, or check the numbers behind a published chart.

[Daily edition](https://boxscoresecurity.com/security/) · [What changed?](https://boxscoresecurity.com/security/changes/) · [Press and charts](https://boxscoresecurity.com/press/) · [Methods](METHODS.md) · [Reproduce the studies](#check-the-numbers)

## What happens when a KEV importer trusts the version number?

On July 7, 2026, CISA added four vulnerabilities to its Known Exploited Vulnerabilities catalog under a version label it had already used. Our test importer skipped the second file. It first saw all four on July 10, the day they were due.

We replayed 358 archived files under two rules. The first accepted a new version label. The second accepted a change in either the version or the number of entries.

| When the importer first saw each new CVE | Version changed | Version or count changed |
| --- | ---: | ---: |
| At first appearance | 518 | 577 |
| Later, before the original due date | 46 | 0 |
| On the due date | 11 | 0 |
| After the due date | 1 | 0 |
| Never imported | 1 | 0 |

**Checking the count caught all 577 additions.** Five existing deadlines moved earlier while both the version and count stayed the same. The second importer caught all five on a later file, before the revised deadlines. The replay tests the rules. It cannot establish whether any agency acted late.

[Read Research 02](https://boxscoresecurity.com/research/2026-12-13/) · [Check the replay](studies/import-replay.md) · [All 577 rows](data/import-replay.csv) · [Five deadline revisions](data/deadline-followup.csv)

## Two GeoServer CVE records were published on the federal due date

GeoServer issued both advisories on November 23, 2026. CISA listed the vulnerabilities on November 27. The CVE records carry November 30 publication dates, the federal deadline. Both cases came from the same project. They were the only two such matches among 577 first appearances.

[Read Research 01](https://boxscoresecurity.com/research/2026-12-11/) · [Inspect the timeline](studies/publication-dates.md) · [All publication dates](data/publication-dates.csv) · [Project advisories](sources/geoserver.csv)

<!-- live:start -->
## Latest records

| Source | Through | Coverage |
| --- | --- | --- |
| [CISA catalog](live/catalog.csv) | 2026-12-23 | 1,867 records · [source file](https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json) |
| [Catalog history](live/versions.csv) | 2026-12-23 | 367 versions · [replay changes](live/changes.csv) |
| [Daily editions](live/editions.csv) | 2026-12-26 | 221 editions · 100,746 results |

**30 days ending 2026-12-23** · **62 of 75** entries had a three-day federal window. [Explore the daily publication](https://boxscoresecurity.com/security/).

The tables refresh daily when sources change. The studies below keep their original samples.
<!-- live:end -->

## Six studies you can check

| Question | Finding in the dated sample | Data |
| --- | --- | --- |
| [Can a version check delay a new entry?](studies/import-replay.md) | The test importer picked up 11 IDs on the due date and one later. One ID never reached it. | [577 first appearances](data/import-replay.csv) |
| [How common is a three-day window?](studies/federal-windows.md) | 162 of 207 additions had three calendar days between listing and the federal deadline. | [207 entries](data/federal-windows.csv) |
| [When did the CVE record appear?](studies/publication-dates.md) | Fourteen CVE publication dates followed KEV listing. Two fell on the federal deadline. | [577 date comparisons](data/publication-dates.csv) |
| [How often did ransomware attribution change?](studies/ransomware.md) | 117 records moved from Unknown to Known across the observed files. | [All transitions](data/ransomware-revisions.csv) |
| [Did a few busy days drive the increase?](studies/volume.md) | Even after removing the busiest day from each month, November had more than twice June’s results. | [Daily counts](live/editions.csv) |
| [Was a score available when the edition was assembled?](studies/coverage.md) | EPSS coverage rose from 24.4% to 99.8% across the October publishing change. | [Comparison periods](data/edition-periods.csv) |

![Three-day federal windows by 30-day period, ranging from 63.6% to 96.7%](figures/federal-windows.svg)

**Coverage matters.** The [December snapshot](sources/kev-2026-12-11.csv) contains listing dates back to November 2021. Our first source commit is January 27, 2025. We excluded [one unreadable file](data/skipped.csv). Boxscore editions begin May 20, 2026 and include reconstructed days.

## Check the numbers

From the repository root, run this with Python 3.10 or newer. It works offline using only the standard library.

```sh
python3 reproduce.py
```

The script checks all six studies in memory, compares the results with the committed CSVs and chart, and exits with an error if they differ. To regenerate the files, use `python3 reproduce.py --write`.

**What the clock measures.** We subtract the catalog addition date from the federal due date in calendar days. Research 02 compares each first import with the original due date, then checks revised deadlines separately. The 180-day and 30-day studies use a December 12 capture that may reflect revisions. The archive includes reconstructed editions. Neither interval establishes when attacks began, when a patch became available, or how long an organization took to fix the issue.

## Cite and contribute

For the chart above, cite the following study.

> Ron Diver, “How common is a three-day deadline?” *Boxscore Security Research*, December 12, 2026. CISA catalog version 2026.12.11. Study period June 15–December 11, 2026.

For an exact reference, include the Git commit ID with the filename. The earlier [47-entry edition analysis](studies/archive-timing.md) and [October comparison](studies/deadline-revisions.md) retain their original samples. The [rolling report](https://boxscoresecurity.com/security/research/kev-timing/) changes with each edition.

Questions or corrections? [Email Ron Diver](mailto:rondiver@gmail.com) with the affected row, the source you checked, and the date you retrieved it.

[Reuse and attribution](LICENSE.md) · [Contributions and corrections](CONTRIBUTING.md) · [Correction log](CORRECTIONS.md)
