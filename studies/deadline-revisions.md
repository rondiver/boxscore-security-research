# Two deadlines changed. The total stayed the same.

**Two copies of CISA’s catalog carried the same version number and the same 1,739 entries. Two deadlines changed.**

On October 8, 2026, CISA published two updates labeled `2026.10.08`. Compare the [earlier file](https://github.com/cisagov/kev-data/blob/62fee4f4c6c270f234debba8a62a5a32c57374e3/known_exploited_vulnerabilities.json) with the [later revision](https://github.com/cisagov/kev-data/commit/be330da604b41a3b29c84b3f0a0122d6d2167417).

| Record | Earlier due date | Later due date | Window from listing |
| --- | --- | --- | --- |
| CVE-2022-0995 | September 9 | August 29 | 14 days → 3 days |
| CVE-2026-86950 | October 2 | October 13 | 3 days → 14 days |

One window shrank by 11 days. The other grew by 11 days. A count of three-day windows would miss both changes.

## Which 130?

The [paired data](../data/october-comparison.csv) include all 1,739 identifiers in both releases. Filter each window column for 3. Both selections have 130 rows, with 129 CVEs in common. The earlier file includes Apple CVE-2026-86950 in that group. The later file substitutes Linux CVE-2022-0995.

[Research 02 and chart](https://boxscoresecurity.com/research/2026-12-13/) · [Linux comparison](https://boxscoresecurity.com/security/changes/kev/be330da604b4/CVE-2022-0995/) · [Apple comparison](https://boxscoresecurity.com/security/changes/kev/be330da604b4/CVE-2026-86950/)

## How often did labels repeat?

We compared the listing and deadline fields in 358 usable files, from the January 27, 2025 baseline commit through the December 12, 2026 commit. The publisher used 282 distinct catalog version labels. Of these, 65 appeared on more than one file. A repeated label can cover a change in any field, even one outside the scope of this study.

Comparing identifiers present in successive usable files yielded 24 revisions to listing dates, due dates or both. A revision counts once per record per transition. Appearances and absences are separate events. The [December 17, 2025 release](https://github.com/cisagov/kev-data/commit/c84af05b0d177ab93e40a681fa977cca4837bf20) accounted for 15 of those revisions. Each of the 15 showed a due date before its listing date in the earlier file. All 15 due dates became May 3, 2022. We cannot tell from the file alone whether an agency received different instructions or the publisher corrected a historical entry.

For reproducible citations, record the Git commit alongside the catalog version.

[Version list](../data/versions.csv) · [24 revisions](../data/date-revisions.csv) · [Methods](../METHODS.md)
