# FIRST EPSS (Exploit Prediction Scoring System) — Upstream Data Terms & Attribution Note

- **Upstream Maintainer:** Forum of Incident Response and Security Teams (FIRST.org, Inc.) — EPSS Special Interest Group (SIG)
- **Official Portal & Documentation:** https://www.first.org/epss/
- **Official FAQ & Terms Reference:** https://www.first.org/epss/faq
- **Daily Bulk Feed Reference:** `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`
- **Verification & Retrieval Date:** `2026-12-12`
- **Formal SPDX License File:** None published by FIRST (`Source verified via FIRST.org documentation and FAQ; no standalone SPDX license text file is distributed by upstream`).

---

## 1. Summary of Verified Upstream Usage Terms

Based on FIRST.org's published EPSS guidance verified on `2026-12-12`:

1. **Free & Open Access:** Daily EPSS probability scores and percentiles are published publicly by FIRST without registration or licensing fees.
2. **Offline Snapshot Compatibility:** Organizations and open-source tools are permitted to ingest, process, and display EPSS scores within vulnerability management and security analytics software, including air-gapped offline snapshots built from the official daily bulk CSV archive.
3. **Required / Requested Attribution:** FIRST requests clear attribution wherever EPSS scores or percentiles are displayed, stored in reports, or redistributed in derived datasets:
   > *"Exploit Prediction Scoring System (EPSS) scores and percentiles are provided by the Forum of Incident Response and Security Teams (FIRST.org, Inc.). See https://www.first.org/epss/."*
4. **Zero Runtime Network Egress:** VAegis Community performs **0 bytes** of runtime API calls to FIRST infrastructure during appliance operation (`NET TX: 0 B`).
5. **No Warranty / "AS IS" Basis:** EPSS scores are statistical probability estimates (30-day exploitation likelihood in the wild), provided strictly **"AS IS"** without warranty of accuracy, completeness, or fitness for a particular purpose. EPSS scores do not guarantee whether a vulnerability will or will not be exploited and must be interpreted by qualified human security analysts alongside organizational threat context.

---

## 2. VAegis Community Compliance Obligations

- Retain FIRST EPSS attribution in `NOTICE`, `THIRD_PARTY_LICENSES.md`, and exported vulnerability/SARIF/HTML reports whenever EPSS enrichment fields are included.
- Never claim endorsement by FIRST.org, Inc. or the EPSS SIG.
- Never perform live scraping against the FIRST EPSS REST API from deployed VAegis appliances (air-gap invariant: `NET TX: 0 B`).
