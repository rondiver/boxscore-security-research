# Boxscore Security Research

We track how public vulnerability records change. Follow an individual deadline back to the file where it changed, compare daily disclosure counts, or check the numbers behind a published chart.

[Daily edition](https://boxscoresecurity.com/security/) · [What changed?](https://boxscoresecurity.com/security/changes/) · [Press and charts](https://boxscoresecurity.com/press/) · [Methods](METHODS.md) · [Reproduce the studies](#check-the-numbers)

## Five KEV deadlines moved up without a version change

A team importing CISA’s Known Exploited Vulnerabilities catalog could have kept April 8 on a ticket that was now due March 11. Both files carried the label `2025.02.18` and listed 1,273 entries.

**For teams importing KEV**, compare due dates by CVE ID on each refresh. A matching version label and entry count would have missed all five revisions that brought a future deadline closer in the 358 files we examined.

| Record and source revision | Previous deadline | Revised deadline | Days earlier |
| --- | --- | --- | --- |
| [CVE-2025-0108](https://github.com/cisagov/kev-data/commit/c1a93886cde8e504ce8c648fbfb0ea4bbe629937) | April 8, 2025 | March 11, 2025 | 28 |
| [CVE-2025-55182](https://github.com/cisagov/kev-data/commit/efaebb85a372cdfc634d949c32671051d3451143) | December 26, 2025 | December 12, 2025 | 14 |

These two revisions shortened the time from listing to deadline. In the other three, CISA shifted both dates one day earlier. The files cannot tell us whether any team missed a deadline.

[Read the assessment](https://boxscoresecurity.com/research/2026-12-13/#assessment) · [Check all five](data/earlier-deadlines.csv) · [Inspect all 24 date revisions](data/date-revisions.csv) · [Compare the October files](data/october-comparison.csv)

**For vulnerability managers**, check new KEV entries against the full inventory each day. A report limited to seven days of new CVEs would have left out 11 of 38 archive matches on their listing dates. [See how we tested the cutoff](https://boxscoresecurity.com/research/2026-12-11/#assessment).

<!-- live:start -->
## Latest records

| Source | Through | Coverage |
| --- | --- | --- |
| [CISA catalog](live/catalog.csv) | 2026-12-11 | 1,826 records · [source file](https://github.com/cisagov/kev-data/blob/1f882a9b12d36d6d3d0d29e6b0a02ddba7b501cb/known_exploited_vulnerabilities.json) |
| [Catalog history](live/versions.csv) | 2026-12-12 | 358 versions · [replay changes](live/changes.csv) |
| [Daily editions](live/editions.csv) | 2026-12-12 | 207 editions · 92,169 results |

**30 days ending 2026-12-11** · **38 of 47** entries had a three-day federal window. [Explore the daily publication](https://boxscoresecurity.com/security/).

The tables refresh daily when sources change. The studies below keep their original samples.
<!-- live:end -->

## Six studies you can check

| Question | Finding in the dated sample | Data |
| --- | --- | --- |
| [What can a version number hide?](studies/deadline-revisions.md) | Five future deadlines moved earlier with no change in version label or record count. | [Date revisions](data/date-revisions.csv) |
| [How common is a three-day window?](studies/federal-windows.md) | 162 of 207 additions had three calendar days between listing and the federal deadline. | [207 entries](data/federal-windows.csv) |
| [Which CVEs fell outside a seven-day report?](studies/archive-timing.md) | Eight of the 11 older matches had three-day federal windows. | [47 matches and gaps](data/edition-matches.csv) |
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

**What the clock measures.** We subtract the catalog addition date from the federal due date in calendar days. Research 02 compares successive files and examines two October releases in detail. The 180-day and 30-day studies use a December 12 capture that may reflect revisions. The archive includes reconstructed editions. Neither interval establishes when attacks began, when a patch became available, or how long an organization took to fix the issue.

## Cite and contribute

For the chart above, cite the following study.

> Ron Diver, “How common is a three-day deadline?” *Boxscore Security Research*, December 12, 2026. CISA catalog version 2026.12.11. Study period June 15–December 11, 2026.

For an exact reference, include the Git commit ID with the filename. For the 47-entry study, cite the [dated article](https://boxscoresecurity.com/research/2026-12-11/). The [rolling report](https://boxscoresecurity.com/security/research/kev-timing/) changes with each edition.

Questions or corrections? [Email Ron Diver](mailto:rondiver@gmail.com) with the affected row, the source you checked, and the date you retrieved it.

[Reuse and attribution](LICENSE.md) · [Contributions and corrections](CONTRIBUTING.md) · [Correction log](CORRECTIONS.md)
