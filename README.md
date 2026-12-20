# DMARC Report Analyzer

**Your DMARC reports are telling you something. This add-on helps you listen.**

**DMARCレポートが伝えていること。このアドオンはそれを読み解く手助けをします。**

---

## Why This Exists / なぜこれを作ったか

You set up DMARC. You configured SPF. You rotated your DKIM keys. Now what?

Every day, ISPs send you XML reports buried in ZIP and GZ attachments. They contain the ground truth about your email authentication — which IPs are sending as your domain, whether they pass or fail, and what the receiving server did about it. But nobody reads raw XML. The reports pile up. Threats go unnoticed. Misconfigurations persist.

**DMARC Report Analyzer turns those reports into actionable insight — entirely within Thunderbird, entirely offline, with zero data leaving your machine.**

This is not a SaaS dashboard that wants your DNS credentials. This is a local tool for engineers who own their infrastructure and want to see exactly what's happening to their domains.

---

DMARC を設定した。SPF を書いた。DKIM 鍵もローテーションした。で、その後は？

毎日 ISP から ZIP や GZ で圧縮された XML レポートが届く。そこにはメール認証の真実 — どの IP があなたのドメインで送信し、認証に成功したか失敗したか、受信サーバーがどう処理したか — がすべて記録されている。しかし誰も生の XML は読まない。レポートは積み上がり、脅威は見過ごされ、設定不備は放置される。

**DMARC Report Analyzer はそれらのレポートをアクションにつながるインサイトに変える。Thunderbird の中だけで、完全にオフラインで、データは一切外に出ない。**

DNS の認証情報を要求する SaaS ダッシュボードではない。自分のインフラを自分で管理し、ドメインに何が起きているかを正確に把握したいエンジニアのためのローカルツールだ。

---

## What You Can Do / このツールでできること

### See the real picture — 実態を把握する

- **8-stat summary** per domain: Total emails, Delivered (Auth OK), Delivered (Auth Fail), Quarantined, Rejected, DKIM+SPF Pass, DKIM Pass, SPF Pass
- **Pie charts**: Domain distribution, Disposition breakdown (4 categories), Reporter distribution
- **Time series**: Disposition trends over time with automatic period aggregation (daily / weekly / monthly)
- **Period comparison**: Previous vs current period change indicators (↑↓→) on every stat card

### Identify threats — 脅威を特定する

- **IP range classification**: Each source IP range is automatically tagged based on DMARC authentication (DKIM or SPF pass):
  - ✅ **Legitimate** — Has ever passed DMARC authentication. Holding a DKIM private key proves this is an authorized sender.
  - ⚠️ **Misconfigured** — Has valid signing keys (some messages pass) yet also delivers unauthenticated mail. A real sender with a configuration gap, or stale historical failures.
  - 🛡️ **Blocked** — Never passed authentication, all rejected. Attackers being stopped by your policy.
  - 🔴 **Threat (Unblocked)** — Never passed authentication, yet delivered. Someone is spoofing your domain and getting through.
- **Adaptive IP aggregation**: Automatically merges IP ranges when multiple /24s share the same /16
- **New-sender detection**: IP ranges and passing DKIM selectors that were never seen for the domain before the current period (at most the last 30 days) get a **NEW** badge. New sources whose unauthenticated mail was delivered are listed at the top of the dashboard. A locally kept first-seen history means a sender that mails once a month is not "new" every month
- **Envelope alignment**: Detect Header From / Envelope From mismatches — distinguish third-party senders from spoofing
- **Subdomain analysis**: Track authentication status per subdomain

### Deep analysis — 認証基盤の深掘り

- **DKIM signature analysis**: Signing domains, selectors, third-party signature detection
- **SPF domain analysis**: Authentication domains, mfrom/helo scope tracking with helo-only warnings
- **Policy recommendations**: Per-domain advice for p=none → reject migration, adkim/aspf strict, sp/np subdomain protection, test mode (`t=y`, RFC 9989) and the obsolete `pct` tag, alignment mismatch notes
- **Enforcement preview**: For every domain that is not yet at full enforcement, an estimate of what the next step (`p=none` → `quarantine`, `quarantine` → `reject`, `t=y` → `t=n`, or the same for `sp=`) would do to real mail: which known senders would be caught and need fixing first (with their DKIM/SPF results), which mail authenticates only as another domain and needs a look, how much unauthenticated mail would be stopped, and what receivers already exempt (forwarding, mailing lists, local policy). Says so when the domain looks safe to tighten
- **Policy override details**: Override reasons with associated IP ranges and forwarder detection

### Know your domain health — ドメインの健全度を知る

- **Health badges** with reason: ✅ Healthy / 🛡️ Under Attack / ⚠️ Needs Attention / 🔴 At Risk — each badge displays the specific reason for its classification
- **Alignment mismatch info**: SPF/DKIM alignment mismatches are noted alongside the badge without affecting the health status
- **Delivered (Auth Fail)**: The most critical metric — emails where neither DKIM nor SPF passed, yet were delivered

### Operational intelligence — 運用インテリジェンス

- **Forensic report cross-reference**: Forensic reports grouped per domain and linked to aggregate IP data
- **CSV & JSON export**: Export all IP range statistics and forensic reports for incident reporting (CSV) or SIEM / scripting (JSON)
- **Sortable tables & click-to-copy**: Sort IP / reporter tables by any column; click an IP range to copy it
- **Incremental scan**: Parsed reports are cached locally, so a rescan only reads messages it has not seen. The status line shows how many messages came from the cache and how many were newly read, and a full rescan is one click away
- **New report notifications** (opt-in): Reports arriving in the aggregate folder are analyzed right away, and a Thunderbird notification is raised when unauthenticated mail was delivered from a source that has never passed DMARC. Notifications are combined and rate-limited; clicking one opens the dashboard
- **Live scan progress**: Processed / total message count shown while scanning
- **Result caching**: Scan results persist across tab reopens

---

## Features / 機能一覧

- **Full tab dashboard** — Opens in a dedicated Thunderbird tab
- **Collapsible domain sections** — Manage multiple domains without scrolling
- **Automatic folder detection** — Finds DMARC report folders by naming convention
- **ISP compatibility** — Handles gzip-first detection, Microsoft XML typos, zero-record reports
- **Period comparison** — Previous vs current period change detection
- **DKIM/SPF/Envelope deep analysis** — Full authentication chain visibility
- **Subdomain tracking** — Per-subdomain authentication status
- **Policy override details** — Override reasons with IP range attribution
- **Enforcement preview** — What the next policy step would stop, and what to fix first
- **New-sender detection** — NEW badges and a summary of new unauthenticated sources
- **Incremental scan** — Local cache of parsed reports; only new messages are read
- **New report notifications** — Optional, rate-limited, opens the dashboard on click
- **Forensic cross-reference** — Forensic reports linked to domain sections
- **CSV & JSON export** — IP ranges + forensic data for compliance (CSV) or machine ingestion (JSON)
- **Scan period selection** — 1 week / 1 month / 3 months / 6 months / 1 year / all time
- **Dark mode** — Full dark mode following system preference
- **i18n** — 12 languages: English, Japanese, German, French, Spanish, Italian, Korean, Chinese (Simplified/Traditional), Portuguese (BR), Russian, Arabic
- **Privacy first** — Zero network requests. Everything stays on your machine.

---

## Prerequisites / 前提条件

### DNS Configuration / DNS設定

```
_dmarc.example.com. 300 IN TXT "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; fo=1; rua=mailto:dmarc-rua@example.com; ruf=mailto:dmarc-ruf@example.com"
```

### Mail Folder Setup / メールフォルダ設定

```
DMARC/
├── Aggregate    ← rua reports (auto-detected)
└── Forensic     ← ruf reports (auto-detected)
```

Route reports with mail filters by `To:` address.

---

## Installation / インストール

> Requires [JSZip](https://stuk.github.io/jszip/) and [pako](https://github.com/nodeca/pako) in the `lib/` directory.

1. `npm install` or manually place `jszip.min.js` and `pako.min.js` in `lib/`
2. Build: `./build.sh` (Linux/macOS) or `pwsh build.ps1` (Windows)
3. Install in Thunderbird: Tools → Add-ons → Install Add-on From File

### Tests / テスト

```
npm test
```

Unit tests run on Node's built-in test runner (no extra dependencies) and cover the
parser aggregation accuracy, source classification, policy-advice logic, the
enforcement preview, new-sender detection, and the equivalence of cached and
freshly parsed scan results.

---

## Architecture / アーキテクチャ

```
manifest.json               Extension manifest (manifest_version 2)
VENDOR.md                    Third-party library sources and versions
background.js               Tab management, incremental message scanning, decompression
                             pipeline, folder auto-detection, result caching,
                             new-report notifications (optional)
store.js                    IndexedDB storage: per-message parse cache (size-bounded)
                             and first-seen history of senders — local only
parser/
├─ ar_parser.js             RFC 7489 aggregate report parser with validation,
│                            IP range aggregation (adaptive /16 merging),
│                            deliveredPass/Fail classification, DKIM signature analysis,
│                            SPF domain analysis, envelope alignment detection,
│                            subdomain tracking, override detail attribution
├─ fr_parser.js             RFC 6591 forensic report parser with validation
├─ analysis.js              Pure analysis logic (source classification incl.
│                            "misconfigured", policy advice for p/sp/adkim/aspf/np/
│                            t/pct, per-domain policy resolution, enforcement
│                            preview, new-sender detection, notification triggers)
│                            — shared by background and dashboard, covered by unit tests
└─ scan_core.js             Pure scan logic: cache key and entry format, assembly of
                             per-message results into scan results (dedup, period
                             split, previous-period comparison, per-domain details)
                             — identical for cached and freshly parsed messages
dashboard/
├─ dashboard.html           Full-tab dashboard UI with export buttons & domain filter
├─ dashboard.css            CSS variables, dark mode, 8-column grid, IP/health tags,
│                            collapsible sections, pie/line charts, advice boxes
└─ dashboard.js             Rendering logic — all analysis views, period comparison,
│                            CSV/JSON export, sortable tables, scan progress
test/
├─ analysis.test.js         Classification, policy-advice, enforcement-preview,
│                            sender-history & notification-trigger tests
├─ parser.test.js           Aggregation accuracy & summary tests
├─ scan_core.test.js        Cache format, cached-vs-full equivalence, dedup,
│                            period split & new-sender tests
└─ store.test.js            Cache size limits: pruning by count and size,
                             oldest-first order, oversized results
options/
├─ options.html             Settings page
└─ options.js               Folder selection & persistence, notification opt-in
                             (requests the optional permission), cache control
lib/
├─ jszip.min.js             ZIP decompression (user-provided)
└─ pako.min.js              GZIP decompression (user-provided)
_locales/
├─ ar/  de/  en/  es/  fr/  it/  ja/  ko/  pt_BR/  ru/  zh_CN/  zh_TW/
└─ (198 keys per locale, 12 languages)
```

### Processing Pipeline

```
Period Filter (current + previous) → Auto-Detect Folders → Message Scan
→ Cache Lookup (Message-ID + date) ─ hit ──────────────────────────┐
→ Attachment Extraction → Decompress (GZ-first/ZIP) → XML Sanitize │
→ Parse → Validate → Cache Store ←──────────────────────────────────┘
→ Deduplicate → Current/Previous Period Split → Sender History
→ DeliveredPass/Fail → IP Classification (adaptive merging)
→ DKIM Signature Aggregation → SPF Domain Aggregation → Envelope Alignment
→ Subdomain Detection → Override Detail Attribution → Forensic Cross-Reference
→ Domain Health Scoring → Policy Advice → Enforcement Preview → New-Sender Detection
→ Period Comparison → Cache → Render
```

---

## License / ライセンス

[GNU General Public License v3.0](LICENSE)

Copyright (C) 2025 Shota (SHOWTIME)
