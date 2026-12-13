# When two deadlines traded places

**Two copies of CISA’s catalog carried the same version number and the same 1,739 entries. Two deadlines changed.**

On October 8, 2026, CISA published two updates labeled `2026.10.08`. Compare the [earlier file](https://github.com/cisagov/kev-data/blob/62fee4f4c6c270f234debba8a62a5a32c57374e3/known_exploited_vulnerabilities.json) with the [later revision](https://github.com/cisagov/kev-data/commit/be330da604b41a3b29c84b3f0a0122d6d2167417).

| Record | Earlier due date | Later due date | Window from listing |
| --- | --- | --- | --- |
| CVE-2022-0995 | September 9 | August 29 | 14 days → 3 days |
| CVE-2026-86950 | October 2 | October 13 | 3 days → 14 days |

One window shrank by 11 days. The other grew by 11 days. A count of three-day windows would miss both changes.

## How often did labels repeat?

We compared the listing and deadline fields in 358 usable files, from the January 27, 2025 baseline commit through the December 12, 2026 commit. The publisher used 282 distinct catalog version labels. Of these, 65 appeared on more than one file. A repeated label can cover a change in any field, even one outside the scope of this study.

Comparing identifiers present in successive usable files yielded 24 revisions to listing dates, due dates or both. A revision counts once per record per transition. Appearances and absences are separate events. Some revisions affect old dates, as in the August example above. We cannot tell from the file alone whether an agency received different instructions or the publisher corrected a historical entry.

For reproducible citations, record the Git commit alongside the catalog version.

[Version list](../data/versions.csv) · [24 revisions](../data/date-revisions.csv) · [Methods](../METHODS.md)
