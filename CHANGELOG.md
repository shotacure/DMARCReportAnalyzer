# Changelog

All notable changes to **DMARC Report Analyzer** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.1] - 2026-12-20

### Changed
- **Enforcement preview**: categories with no affected mail are no longer
  listed. Previously "No valid authentication" was always shown, even as
  "0 message(s)". When no mail at all would be treated differently, the panel
  says so in one line instead, and the "with reject, the same messages would
  be rejected" note is left out. CSV and JSON exports are unchanged and still
  include the zero counts.

### Notes
- Added unit tests for the cache size limits (20,000 entries / about 48 MB,
  pruned oldest-first to 90%, results over 2 MB not cached). The selection of
  entries to remove is now a pure function so it can be tested without
  IndexedDB; behaviour is unchanged.

## [1.2.0] - 2026-12-20

### Changed
- **Policy handling updated to RFC 9989 / RFC 9990** (DMARC and DMARC
  aggregate reporting, May 2026, obsoleting RFC 7489 and RFC 9091):
  - The `pct` tag was removed from DMARC. The advice that recommended
    `pct=100` is replaced: a reported `pct` below 100 now explains that the
    tag is obsolete — updated receivers ignore it, older ones may still apply
    the policy to only that share — and recommends removing it (`t=y` for a
    trial phase).
  - The new test mode tag `t=y` (`<testing>` in reports) is recognised. The
    advice explains that the policy is applied one level weaker
    (`reject` → `quarantine`, `quarantine` → `none`) and recommends `t=n`
    once reports look clean. While `t=y` is in effect the domain is no longer
    described as fully protected, and the health badge is based on the
    weakened policy.
  - "Fully protected with p=reject" is no longer shown while `pct` is below 100.
  - The per-domain policy line shows `pct=` only when a report carried it, and
    `t=y` when test mode is on.
- A missing `<pct>` is no longer treated as `pct=100`, and `<pct>0</pct>` is
  no longer turned into 100.
- Saving the folder selection in Settings no longer resets other stored
  settings.
- When reporters disagree on what they include, `testing` and `pct` (like
  `np`) are taken from the most recent report that states them, so a mix of
  old-format and new-format reports gives one consistent policy per domain.

### Added
- **Enforcement preview** — every domain that is not yet at full enforcement
  shows what the next policy step would do, estimated from the reports in the
  selected period: `p=none` → `quarantine`, `quarantine` → `reject`,
  `t=y` → `t=n`, and the same for `sp=` when it differs from `p=`
  (subdomain mail is counted separately). Mail that fails DMARC and would be
  treated more strictly is split into:
  - *known senders failing authentication* — the IP range also sends mail that
    passes, so this is collateral damage to fix first; the ranges are listed
    with their DKIM and SPF results;
  - *authenticated as another domain* — DKIM or SPF passes, but not aligned
    (a service without DKIM for the domain, or forwarded mail);
  - *no valid authentication* — most likely spoofing; stopping it is the benefit;
  - *exempted by receivers* — overrides such as `forwarded`, `mailing_list`,
    `local_policy` (including ARC) and `trusted_forwarder`, which would
    probably still be delivered.

  The preview says when a domain looks safe to tighten, warns when the sample is
  small, and is included in the CSV and JSON exports.
- **New-sender detection** — IP ranges (and DKIM selectors that verify) seen
  for the first time within the selected period, capped at the last 30 days,
  get a **NEW** badge. New sources whose unauthenticated mail was delivered
  are listed in a "New Senders" section at the top. First-seen dates are kept
  locally, so a longer scan done once also serves later short scans. Nothing
  is flagged for a domain until reports from before the window are known.
- **Notification when a new report needs attention** (off by default) — with
  the option enabled in Settings, reports arriving in the aggregate report
  folder are analyzed right away and a Thunderbird notification is shown when
  unauthenticated mail was delivered from a source that has never passed
  DMARC. Notifications are combined into one, at most every 6 hours (once a
  day when no new source is involved). Clicking it opens the dashboard and
  rescans. The `notifications` permission is optional and requested only when
  the option is turned on, so updating does not ask for a new permission.
- **Incremental scan** — parsed reports are cached locally (IndexedDB) per
  message, keyed by Message-ID and date, so a rescan only reads messages it has
  not seen. Results are identical to a full scan. The scan status shows how
  many messages came from the cache and how many were newly read, with a
  "Full rescan" link; Settings shows the cache size and a "Clear cache" button.
  The cache is bounded (20,000 messages / about 48 MB, oldest first), is
  rebuilt automatically after an add-on update, and only stores messages that
  were read without problems.
- RFC 9990 aggregate reports (XML namespace `urn:ietf:params:xml:ns:dmarc-2.0`)
  are parsed alongside the RFC 7489 format, including `<testing>` and
  `<discovery_method>`.

## [1.1.4] - 2026-12-19

### Fixed
- **Redundant `np=reject` advice** ([#3](https://github.com/shotacure/DMARCReportAnalyzer/issues/3)) —
  the advice fired whenever `p=reject` was published without `np=`, even
  though non-existent subdomains then fall back to `sp=` (and to `p=` when
  `sp=` is absent too). It is now shown only when that effective policy is
  weaker than `reject`, i.e. `sp=` is `none`/`quarantine` and `np=` is absent.

### Changed
- When the latest report for a domain omits `<np>` from `<policy_published>`
  (many reporters do), the value from the most recent report that includes it
  is used, and a published `np=` is now shown in the per-domain policy line.

## [1.1.3] - 2026-12-12

### Fixed
- **Empty folder list in Settings** ([#2](https://github.com/shotacure/DMARCReportAnalyzer/issues/2)) —
  the folder pickers only offered folders whose path contained "dmarc", so
  accounts that receive reports in e.g. `postmaster` or `reports` had nothing
  to choose. All folders are now listed, with DMARC-named folders grouped
  first. Automatic detection still looks only under DMARC-named folders.
- Folder lookup now falls back to `rootFolder` / `folders.getSubFolders` when
  the deprecated `MailAccount.folders` is unavailable on newer Thunderbird.

## [1.1.2] - 2026-08-13

### Changed
- Version bump only — the code is identical to 1.1.1, which could not be
  resubmitted to addons.thunderbird.net under its original version number.

## [1.1.1] - 2026-08-13

### Removed
- **`fo=0` policy advice** — the suggestion to switch to `fo=1` has been dropped.
  The value came from the aggregate report's `<policy_published>`, where many
  reporters omit `<fo>` entirely; an omitted element was indistinguishable from
  an explicit `fo=0`, so the warning fired on domains that do publish `fo=1`.
  Failure (`ruf`) reports are also rarely sent in practice, making the advice
  low-value even when correct.

## [1.1.0] - 2026-06-20

### Added
- **"Misconfigured" source classification** — IP ranges that have valid signing
  keys (some messages authenticate) yet also deliver unauthenticated mail are now
  flagged ⚠️ *Misconfigured* instead of being hidden under ✅ *Legitimate*. This
  surfaces real configuration gaps in otherwise-trusted senders.
- **Expanded policy advice** — per-domain recommendations now also cover:
  - `aspf=r` (relaxed SPF alignment) — suggests `aspf=s`.
  - `sp=` weaker than `p=` — warns that subdomains are less protected.
  - missing `np=` under `p=reject` — suggests `np=reject` to block non-existent
    subdomain spoofing.
  - `fo=0` while enforcing — suggests `fo=1` for fuller failure reporting.
- **JSON export** — structured export alongside CSV for SIEM / scripting use.
- **Scan progress** — the status bar now shows live `processed / total` counts
  during long scans.
- **Sortable tables** — click any column header in the IP / reporter tables to
  sort; **click-to-copy** on IP-range cells for faster incident reporting.
- **Domain quick-filter** — filter visible domain sections by name when many
  domains are present.
- **Accessibility** — health badges expose `aria-label`; table headers use
  `scope="col"`.

### Changed
- **More accurate aggregation** — domain/global summaries are now recomputed from
  raw records instead of each report's pre-truncated top-N lists. This eliminates
  a double-truncation that could drop low-volume sources spread across many
  reports (relevant to distributed-spoofing detection), and makes
  `uniqueSourceIps` / `uniqueIpRanges` exact.
- **Hardened XML sanitizer** — now strips UTF-8 BOM, removes invalid XML control
  characters, escapes bare `&`, and normalizes the Microsoft `<diskim>` typo
  (open and close tags), reducing parse failures from quirky ISP reports.
- Pure analysis logic (classification + policy advice) extracted to
  `parser/analysis.js`, shared by the dashboard and covered by unit tests.
- Faster scans on Thunderbird 121+ via server-side date filtering
  (`messages.query`), with a safe fallback on older versions.
- Internal: statistic cards unified into a single shared builder; version is now
  sourced solely from `manifest.json`.

### Fixed
- `tagMisconfigured` localization (present in all 12 languages) was never shown;
  it is now wired to the new classification.

### Notes
- Added unit tests (`npm test`, Node's built-in test runner) covering the
  aggregation accuracy fix, source classification, and policy advice.
