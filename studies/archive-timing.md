# What happened to the last entry on the page?

*Earlier analysis · See the revised study on [CVE publication dates](publication-dates.md).*

A Linux kernel vulnerability ranked **194th out of 194** in the [June 19 edition](https://boxscoresecurity.com/security/2026-06-19/). CISA listed it 173 days after that edition date. Its federal due date was three days later.

| June 19, 2026 | December 9, 2026 | December 12, 2026 |
| --- | --- | --- |
| [CVE-2026-52910 in the archive](https://boxscoresecurity.com/security/2026-06-19/data.json) | Added to CISA KEV | Federal remediation due |

We matched all 47 additions in the final 30 days against 206 archived editions. Four had an interval of at least 30 days. All four had three-day windows. So did 34 of the remaining 43. **The short window was common even without those four cases.**

Six entries had no matching edition. Three entered the catalog before their first matching edition. We kept both groups in the data.

[Read the study](https://boxscoresecurity.com/research/2026-12-11/) · [Inspect all 47 matches and gaps](../data/edition-matches.csv) · [Get the chart for publication](https://boxscoresecurity.com/research/2026-12-11/chart.png)

## How to interpret the gap

We selected additions dated November 12 through December 11, 2026 and subtracted each earliest matched edition date from its CISA listing date. The comparison covers every archived results file from May 20 to December 11. Some editions were reconstructed. Rank describes an archived page and cannot establish what a reader knew at the time. Neither date establishes when exploitation began.

[Edition extract](../sources/editions.csv) · [Methods](../METHODS.md)

## Boxscore assessment

**For vulnerability managers**, match new KEV additions against the full software inventory each day. A three-day deadline can pass between weekly meetings.

A report limited to the listing day and the six preceding edition dates included 27 of the 38 CVEs we could match by listing day. It left out 11 older matches. Eight of those 11 had three-day federal deadlines. We set aside the nine late or missing matches for this test.

This measures what the filter excludes. An archive match tells us nothing about a particular organization’s software or remediation work. [Read the assessment on Boxscore](https://boxscoresecurity.com/research/2026-12-11/#assessment).
