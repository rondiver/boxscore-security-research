# Boxscore Security Research

We track how public vulnerability records change. Follow an individual deadline back to the file where it changed, compare daily disclosure counts, or check the numbers behind a published chart.

[Daily edition](https://boxscoresecurity.com/security/) · [What changed?](https://boxscoresecurity.com/security/changes/) · [Press and charts](https://boxscoresecurity.com/press/) · [Methods](METHODS.md) · [Reproduce the studies](#check-the-numbers)

## Two deadlines changed. The total stayed the same.

On October 8, 2026, CISA published two updates labeled `2026.10.08`. Compare the [earlier file](https://github.com/cisagov/kev-data/blob/62fee4f4c6c270f234debba8a62a5a32c57374e3/known_exploited_vulnerabilities.json) with the [later revision](https://github.com/cisagov/kev-data/commit/be330da604b41a3b29c84b3f0a0122d6d2167417).

| Record | Earlier due date | Later due date | Window from listing |
| --- | --- | --- | --- |
| CVE-2022-0995 | September 9 | August 29 | 14 days → 3 days |
| CVE-2026-86950 | October 2 | October 13 | 3 days → 14 days |

Each file had 130 three-day windows. One Linux record joined that group as an Apple record left it. The two edits offset each other exactly.

[Read Research 02](https://boxscoresecurity.com/research/2026-12-13/) · [Compare all 1,739 pairs](data/october-comparison.csv) · [Check the method](studies/deadline-revisions.md) · [Inspect all 24 date revisions](data/date-revisions.csv)

<!-- live:start -->
## Latest records

| Source | Through | Coverage |
| --- | --- | --- |
| [CISA catalog](live/catalog.csv) | 2026-12-11 | 1,826 records · [source file](https://github.com/cisagov/kev-data/blob/1f882a9b12d36d6d3d0d29e6b0a02ddba7b501cb/known_exploited_vulnerabilities.json) |
| [Catalog history](live/versions.csv) | 2026-12-12 | 358 versions · [replay changes](live/changes.csv) |
| [Daily editions](live/editions.csv) | 2026-12-11 | 206 editions · 91,968 results |

**30 days ending 2026-12-11** · **38 of 47** entries had a three-day federal window. [Explore the daily publication](https://boxscoresecurity.com/security/).

The tables refresh daily when sources change. The studies below keep their original samples.
<!-- live:end -->

## Six studies you can check

| Question | Finding in the dated sample | Data |
| --- | --- | --- |
| [What can a version number hide?](studies/deadline-revisions.md) | 358 catalog files carried just 282 distinct labels. | [Date revisions](data/date-revisions.csv) |
| [How common is a three-day window?](studies/federal-windows.md) | 162 of 207 additions had three calendar days between listing and the federal deadline. | [207 entries](data/federal-windows.csv) |
| [What happened to the last entry on the page?](studies/archive-timing.md) | A Linux record ranked 194th of 194 in an edition dated 173 days before listing. | [47 matches and gaps](data/edition-matches.csv) |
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

**What the clock measures.** We subtract the catalog addition date from the federal due date in calendar days. Research 02 uses the dates in each October file. The 180-day and 30-day studies use a December 12 capture that may reflect revisions. The archive includes reconstructed editions. Neither interval establishes when attacks began, when a patch became available, or how long an organization took to fix the issue.

## Cite and contribute

For the chart above, cite the following study.

> Ron Diver, “How common is a three-day deadline?” *Boxscore Security Research*, December 12, 2026. CISA catalog version 2026.12.11. Study period June 15–December 11, 2026.

For an exact reference, include the Git commit ID with the filename. For the 47-entry study, cite the [dated article](https://boxscoresecurity.com/research/2026-12-11/). The [rolling report](https://boxscoresecurity.com/security/research/kev-timing/) changes with each edition.

Questions or corrections? [Email Ron Diver](mailto:rondiver@gmail.com) with the affected row, the source you checked, and the date you retrieved it.

[Reuse and attribution](LICENSE.md) · [Contributions and corrections](CONTRIBUTING.md) · [Correction log](CORRECTIONS.md)
