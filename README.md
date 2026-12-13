# Boxscore Security Research

**Two copies of CISA’s catalog carried the same version number and the same 1,739 entries. Two deadlines changed.**

On October 8, 2026, CISA published two updates labeled `2026.10.08`. Compare the [earlier file](https://github.com/cisagov/kev-data/blob/62fee4f4c6c270f234debba8a62a5a32c57374e3/known_exploited_vulnerabilities.json) with the [later revision](https://github.com/cisagov/kev-data/commit/be330da604b41a3b29c84b3f0a0122d6d2167417).

| Record | Earlier due date | Later due date | Window from listing |
| --- | --- | --- | --- |
| CVE-2022-0995 | September 9 | August 29 | 14 days → 3 days |
| CVE-2026-86950 | October 2 | October 13 | 3 days → 14 days |

One window shrank by 11 days. The other grew by 11 days. A count of three-day windows would miss both changes.

Boxscore Security tracks how the public vulnerability record changes. This repository lets you replay **358 versions** of CISA’s Known Exploited Vulnerabilities (KEV) catalog, check individual dates, and reproduce the figures we publish.

[Date changes](data/changes.csv) · [Catalog history](data/versions.csv) · [Methods](METHODS.md) · [Press and charts](https://boxscoresecurity.com/press/) · [Daily edition](https://boxscoresecurity.com/security/)

## What can you look up?

| Question | Start here |
| --- | --- |
| Which dates were on file in December 2026? | [1,826 entries with listing dates back to November 2021](sources/kev-2026-12-11.csv) |
| What changed between files? | [24 date revisions, plus appearances and absences since January 2025](data/changes.csv) |
| Can I reproduce the numbers? | [Run one offline command](#check-the-numbers) |

**Coverage matters.** A 2021 listing date in a later file cannot reconstruct what the catalog said in 2021. Our version history starts January 27, 2025. We [excluded one unreadable file](data/skipped.csv).

## How common is a three-day deadline?

**162 of 207 catalog additions had a three-day federal remediation window** in the 180 days ending December 11, 2026. The other 45 had 14 days.

![Share of CISA catalog additions with three days between listing and the federal due date, in six consecutive 30-day periods. The share ranged from 63.6% to 96.7%.](figures/federal-windows.svg)

The final 30 days look different depending on the comparison. The share was 80.9%, up from 67.5% in the prior 30 days. Across the 150 days before that final period, it was already 77.5%. The six periods show no steady rise.

[Download the 207 records](data/federal-windows.csv) · [See the six periods](data/periods.csv) · [Inspect the calculation](reproduce.py)

## What happened to the last entry on the page?

A Linux kernel vulnerability ranked **194th out of 194** in the [June 19 edition](https://boxscoresecurity.com/security/2026-06-19/). CISA listed it 173 days after that edition date. Its federal due date was three days later.

| June 19, 2026 | December 9, 2026 | December 12, 2026 |
| --- | --- | --- |
| [CVE-2026-52910 in the archive](https://boxscoresecurity.com/security/2026-06-19/data.json) | Added to CISA KEV | Federal remediation due |

We matched all 47 additions in the final 30 days against 206 archived editions. Four had an interval of at least 30 days. All four had three-day windows. So did 34 of the remaining 43. **The short window was common even without those four cases.**

Six entries had no matching edition. Three entered the catalog before their first matching edition. We kept both groups in the data.

[Read the study](https://boxscoresecurity.com/research/2026-12-11/) · [Inspect all 47 matches and gaps](data/edition-matches.csv) · [Get the chart for publication](https://boxscoresecurity.com/research/2026-12-11/chart.png)

## Check the numbers

From the repository root, run this with Python 3.10 or newer. It works offline using only the standard library.

```sh
python3 reproduce.py
```

The script rebuilds both studies in memory, compares the results with the committed CSVs and chart, and exits with an error if they differ. To regenerate the files, use `python3 reproduce.py --write`.

**What the clock measures.** We subtract the catalog addition date from the federal due date in calendar days. Both come from a December 12 capture and may reflect revisions. The archive includes reconstructed editions. Neither interval establishes when attacks began, when a patch became available, or how long an organization took to fix the issue.

## Cite this work

> Ron Diver, “How common is a three-day deadline?” *Boxscore Security Research*, December 12, 2026. CISA catalog version 2026.12.11. Study period June 15–December 11, 2026.

For an exact reference, include the Git commit ID with the filename. For the 47-entry study, cite the [dated article](https://boxscoresecurity.com/research/2026-12-11/). The [rolling report](https://boxscoresecurity.com/security/research/kev-timing/) changes with each edition.

Questions or corrections? [Email Ron Diver](mailto:rondiver@gmail.com) with the affected row, the source you checked, and the date you retrieved it.
