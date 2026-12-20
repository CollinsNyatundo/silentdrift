# SilentDrift Commercial License

Required Notice: Copyright (c) 2026 Collins Nyatundo Nyagaka (https://collinsnyagaka.com)

## Dual-Licensing Overview

Starting with **SilentDrift `v2.0.0`**, SilentDrift is dual-licensed:

1. **Noncommercial License (`PolyForm-Noncommercial-1.0.0`)** — Free for personal study, hobby projects, academic research, charities, educational institutions, public research organizations, and government institutions under the terms in [`LICENSE`](LICENSE).
2. **Paid Commercial License** — Required for **any commercial, for-profit, internal business production, SaaS, consulting, or enterprise use** (including running SilentDrift in commercial CI/CD pipelines, lakehouse gates, ML training gates, or API sidecars).

## When You Need a Commercial License

You must purchase a Commercial License if you or your company use SilentDrift `v2.0.0+` for:
- Production data pipelines, ETL/ELT ingestion, Apache Iceberg / Delta Lake gates, or MLflow training gates at a for-profit organization.
- Commercial software products, managed services, APIs, or consulting engagements.
- Internal financial, compliance, risk, or ML data-quality operations at any commercial entity.

## Commercial Pricing & Self-Serve Checkout

Instant self-serve checkout (powered by Polar.sh Merchant of Record, global VAT/sales tax handled automatically, automated license key issuance):

| Tier | Price | Scope | Checkout |
| :--- | :--- | :--- | :--- |
| **Commercial Team (Monthly)** | **$149 / month** | Flat per organization, unlimited repos, CI runs, pipelines & nodes (`SD-` license key) | [Buy Team Monthly](https://buy.polar.sh/polar_cl_eoHdiK3jxcGB0nl2KYSoneccOmi3z0BjoJ8Vj3jzrru) |
| **Commercial Team (Annual)** | **$1,490 / year** *(save 2 months)* | Flat per organization, unlimited pipelines & nodes, email support (`SD-` license key) | [Buy Team Annual](https://buy.polar.sh/polar_cl_mNyJCvXc0DfS2Su41mmkGewdu10cac5t8dcxX19TKjP) |
| **Enterprise (Annual)** | **$4,999 / year** | All corporate affiliates/subsidiaries, next-business-day SLA, custom Pathology Registry rules, AWS KMS/Sigstore/Iceberg WAP onboarding (`SD-` license key) | [Buy Enterprise Annual](https://buy.polar.sh/polar_cl_qI3Y8CGCt0Qe43eeeDsqfvLaxVZbpk69dp8AA154qeC) |

### Direct Enterprise Invoicing, Purchase Orders & Custom Agreements
- **Email:** `cnyagakan@gmail.com` (Subject: `[SilentDrift Commercial License]`)
- **Website:** <https://collinsnyagaka.com>
- **Author:** Collins Nyatundo Nyagaka

## Using Your License Key (`v2.6.0+`)

Set your key as a CI secret and pass it to SilentDrift. Every run then records which license it ran under:

```yaml
- uses: CollinsNyatundo/silentdrift@v2
  with:
    path: data/incoming.parquet
    license-key: ${{ secrets.SILENTDRIFT_LICENSE_KEY }}
    require-commercial: "true"   # optional: fail with exit 4 unless the license verifies
```

On the command line, set `SILENTDRIFT_LICENSE_KEY` (preferred) or pass `--license-key`. Add `--require-commercial` to stop with exit code `4` before auditing when no commercial license verifies.

The license mode is stamped into the printed JSON, `--out-metadata`, the `license_mode` Action output, the job summary, signed DSSE/Sigstore attestations, lakehouse gate metadata, and API sidecar responses:

| Mode | Meaning |
| :--- | :--- |
| `NONCOMMERCIAL_ONLY` | No key, or the key could not be verified recently |
| `COMMERCIAL_TEAM` / `COMMERCIAL_ENTERPRISE` | Key verified with Polar (or a valid offline token) for that tier |
| `COMMERCIAL_UNVERIFIED_OFFLINE` | Polar unreachable; the key verified within the last 7 days |
| `INVALID_LICENSE` | Key unknown, revoked, disabled, expired, or for another product |

### What is sent, and what is stored

- **Sent:** checking an `SD-` key sends the key and SilentDrift's Polar organization ID to `api.polar.sh` over HTTPS. Polar also sees the caller's IP address. Nothing about your data is sent. Runs with no key make no network call.
- **Stored:** a verification is cached for 24 hours (in the Action, between runs with `actions/cache`). The cache holds only the key's SHA-256 fingerprint, status, tier, expiry and check time — never the key itself or any customer details from Polar.
- **Offline:** `--license-offline` (Action input `license-offline`) never contacts Polar and relies on a verification from the last 7 days. For fully air-gapped CI, Enterprise customers can request a signed `SD1.` offline token by email (requires `pip install "silentdrift[crypto]"`).

The license check is a compliance record, not copy protection. The license terms above are what govern commercial use.

## Note on Prior Releases (`<= v1.2.0`)

Earlier versions of SilentDrift (`v0.1.0` through `v1.2.0`) were previously released under the MIT License. Those prior releases remain governed by the MIT License. All releases from **`v2.0.0` onward** are governed by the PolyForm Noncommercial License 1.0.0 or a separate written Commercial License from the copyright holder.
