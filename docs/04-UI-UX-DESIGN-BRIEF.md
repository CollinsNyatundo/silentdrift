# 4. UI and UX Design Brief — SilentDrift

## Audience & Tone
- **Audience:** Staff Data Engineers, ML Engineers, Fintech Risk/Compliance Auditors, and Technical Hiring Managers.
- **Three Design Adjectives:** **Forensic**, **High-Signal**, **Clinical**. (Zero marketing fluff, zero generic SaaS gradients — designed like a precision financial/security observability instrument.)

---

## Reference Products
- **Borrow from:** Linear (crisp typography, high-contrast status pills), Datadog/Arize Phoenix (dense scannable telemetry tables), Stripe Docs (clean copyable code blocks and JSON receipts).
- **Avoid:** Bloated BI pie charts, decorative 3D illustrations, low-contrast pastel cards.

---

## Color Palette
- **Background (Canvas):** `#0A0D12` (deep obsidian slate)
- **Surface (Cards/Tables):** `#11161F` with `1px solid #1E2736` borders
- **Primary Text:** `#F1F5F9` | **Secondary Text:** `#94A3B8`
- **Primary Accent:** `#38BDF8` (cyan-blue for interactive controls/links)
- **Semantic Status Colors:**
  - `TIER_1_DETERMINISTIC` / **Caught Loudly (PASS):** `#10B981` (emerald)
  - `TIER_2_PROBABILISTIC` / **Warning / Drift:** `#F59E0B` (amber)
  - `TIER_3_HARD_REFUSAL` / **Silent Acceptance (FAIL):** `#EF4444` (crimson)

---

## Typography
- **UI Sans:** `Inter`, system-ui, sans-serif (headings: `600/700`, tight tracking `-0.02em`).
- **Telemetry / Numbers / Hashes:** `JetBrains Mono`, `Fira Code`, monospace (`tabular-nums` enforced on all numeric columns, bps drift, and SHA-256 digests).

---

## Core Components & Layout Rules
- **Grid:** 12-column responsive container (`max-width: 1280px`, `24px` gutters, `16px` mobile padding).
- **Components:**
  - **KPI Strip (4 cards):** Total Audited Rows (`186,850`), Silent Failures Exposed, Max Partition Fanout (`31×`), Firewall Throughput (`<2s / 1M rows`).
  - **Chaos Matrix Table:** Rows = 5 Pathologies; Columns = `DuckDB`, `Polars`, `Pandas`; each cell displays a semantic pill (`SILENT CORRUPTION` / `LOUD REFUSAL` / `PARTIAL DRIFT`) + exact metric (`+31× partitions`, `0.05 bps drift`, `9,905 NULL keys`).
  - **Receipt Drawer / Panel:** Monospace JSON viewer with copy button and SHA-256 verification badge.
- **Accessibility:** WCAG AA contrast (`>= 4.5:1`), full keyboard tab navigation on tabs/filters, semantic `<table>` headers, `aria-label` on all icon buttons.
- **Interaction States:** Explicit hover border highlight (`#334155`), focus ring (`2px solid #38BDF8`), loading skeleton, empty state, and error alert with `correlation_id`.
