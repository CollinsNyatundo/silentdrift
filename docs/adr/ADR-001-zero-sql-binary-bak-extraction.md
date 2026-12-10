# ADR-001: Zero-SQL Binary MTF/MDF Extraction for SQL Server `.bak` Forensics

- **Status:** Accepted
- **Context:** Restoring `Sale_2019.bak` inside Microsoft SQL Server requires a 2+ GB engine/Docker image, mutates physical heap allocation during restore/export, and prevents lightweight CI reproducibility.
- **Decision:** Implement a pure-Python, zero-dependency MTF (`TAPE`) + 8 KB MDF page parser (`src/silentdrift/bak_extractor.py`) that decodes `sys.sysschobjs`, `sys.syscolpars`, `sys.sysrowsets`, `sys.sysallocunits`, null bitmaps, fixed columns, and UTF-16LE variable columns directly from raw backup bytes.
- **Consequences:**
  - *Positive:* Extracts all 186,850 rows (185,950 valid + 900 junk) in ~1.5 seconds on any OS with zero SQL Server installation; preserves exact physical `(page_id, slot_id)` order and raw IEEE-754 bit patterns.
  - *Negative / Tradeoff:* Supports uncompressed SQL Server `.bak` files in v0.1.0; compressed backups (`WITH COMPRESSION`) require LZ77 stream decoding in v0.2.0.
