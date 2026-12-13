# How often did the archive include an EPSS score?

On October 22, 2026, Boxscore moved the target publishing time from 06:00 to 13:00 UTC to allow more time for the daily FIRST EPSS file to arrive. We compared the 30 edition dates on either side of that cutoff.

| Edition dates (inclusive) | Results | With EPSS | Coverage |
| --- | ---: | ---: | ---: |
| September 22 – October 21 | 16,696 | 4,067 | 24.4% |
| October 22 – November 20 | 16,613 | 16,588 | 99.8% |

The two windows had almost the same number of results, but the later archive had far more scores. Comparing high-score counts across this boundary without accounting for missing scores could produce a misleading trend.

## How to reproduce

For each period, add the daily counts in the **both** and **epss_only** columns and divide by total results. An explicit zero counts as available. A missing value stays missing.

This is a measurement of archived field availability. A populated score can be stale. The comparison does not isolate the effect of publication time from other changes to data feeds, reconstruction or collection. It says nothing about the underlying probability of exploitation.

[Boxscore day boundary](https://boxscoresecurity.com/security/methodology/) · [Daily data](../live/editions.csv) · [Period totals](../data/edition-periods.csv)
