# Two GeoServer CVE records were published on the federal due date

*Boxscore Security · Research 01 · Revised December 13, 2026 · [Published article](https://boxscoresecurity.com/research/2026-12-11/)*

The first two entries in [Boxscore’s November 30, 2026 edition](https://boxscoresecurity.com/security/2026-11-30/) were GeoServer vulnerabilities. Both CVE records give that Monday as their publication date. CISA’s deadline for covered federal agencies to act was the same day.

GeoServer had published both advisories the previous Monday.

## What each source showed

**November 23.** The GeoServer project published [one advisory](https://github.com/geoserver/geoserver/security/advisories/GHSA-rv5g-g2r9-58rj) at 22:08 UTC and [the other](https://github.com/geoserver/geoserver/security/advisories/GHSA-39mw-5chv-jh47) at 22:10 UTC.

**November 27.** [CISA’s Known Exploited Vulnerabilities (KEV) catalog](https://github.com/cisagov/kev-data/commit/2e72167134c741e68926dacbbb632ab543b28f13) listed both vulnerabilities with a November 30 federal due date.

**November 30.** The CVE Program records for [CVE-2026-120705](https://github.com/CVEProject/cvelistV5/blob/6b7cfab04a5c80cda2fd600749e6f879faee5283/cves/2026/120xxx/CVE-2026-120705.json) and [CVE-2026-129243](https://github.com/CVEProject/cvelistV5/blob/6b7cfab04a5c80cda2fd600749e6f879faee5283/cves/2026/129xxx/CVE-2026-129243.json) both give 17:39 UTC as their publication minute.

A report organized by CVE publication date would place both vulnerabilities in Monday’s queue. A reader following the project had a public source seven calendar days earlier. CISA supplied the federal deadline on Friday.

## How unusual was that?

Our original review covered [47 KEV additions](https://boxscoresecurity.com/research/2026-12-11/data.csv) from November 12 through December 11. Three CVEs first appeared in Boxscore editions dated after listing. We set them aside when testing how many older entries disappeared from a seven-day report.

Those three cases raised another question. How often did the CVE publication date come **after** the KEV listing date?

We compared 577 distinct CVEs that first appeared after our opening catalog file. Fourteen had later CVE publication dates. Only the two GeoServer records carried the due date itself. None had a later publication date than the original deadline. Both examples came from the same project on the same day, so counting them as two independent patterns would overstate the evidence.

## Boxscore assessment

**For vulnerability managers, check whether an advisory can enter your review queue before the CVE record arrives.** Try these two IDs against your November history. When did the first alert appear? When did the federal date reach the person responsible for the software?

A new-CVE report can tell you which records were published today. Use project advisories for earlier notice about software you run, and check KEV additions independently for federal dates.

The dates cannot establish when an organization received notice, whether it ran GeoServer, or when a fix was applied. Federal due dates apply to covered agencies. Other organizations set their own priorities.

### Sources and scope

We compared the first listing and due dates for each identifier in [CISA’s file history](../data/versions.csv) with the UTC date in [CVE Program publication timestamps](../sources/publications.csv). The opening file contained 1,252 identifiers. We excluded those and counted a returning identifier only once. The history contains 358 readable files committed from January 27, 2025 through December 12, 2026. One file was unreadable. Edition dates describe the archive, including reconstructed editions. The source dates above come directly from the issuing projects and agencies.

[Check all 577 comparisons](../data/publication-dates.csv) · [GeoServer timestamps](../sources/geoserver.csv) · [Original 47-row analysis](archive-timing.md)

Run `python3 reproduce.py` from the repository root. [Calculation](../import_studies.py) · [Sources and methods](../METHODS.md)
