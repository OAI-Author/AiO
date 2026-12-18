# Privacy Policy

This document gives an exact 1:1 inventory of all network requests, server-side retention windows, and local files used by the `!AiO!` qBittorrent search plugin (`aio.py` and `__aio/core.py`).

## 1. Endpoints Contacted by the Plugin

1. **Public torrent trackers (`Config.aio`)**
   - Regular searches send your query string (`q`) directly to enabled torrent sites listed in `Config.aio`.
2. **Info-hash resolver (`worker` — `aio-worker.workacc2026-oai.workers.dev`)**
   - For trackers whose search results only link to `.torrent`/detail pages, `worker_resolve()` sends `POST /resolve` with `{ "urls": [...] }` (up to 30 URLs per batch, restricted to `acg.rip`, `mikanani.me`, `mikanime.tv`, `archive.org`, `dl.pornxlab.com`, `j.freejavtorrent.com`) to retrieve and cache 40-hex/32-base32 info-hashes.
   - **Data retention (`worker/src/index.js`):** Cached page-to-hash entries in Cloudflare D1 (`torrent_hashes`) are automatically pruned after **90 days** by the daily cron job (`DELETE FROM torrent_hashes WHERE last_update < unixepoch() - 90 * 86400`).
3. **Plugin distribution & optional `/S` DHT search (`https://dht.pp.ua` mirror & `worker2` — `aio-worker2.workacc2026-oai.workers.dev`)**
   - **Regular searches make ZERO requests to `worker2` or `dht.pp.ua`** once installed. Neither search queries nor result counts are transmitted during normal searches.
   - **No usage telemetry or search analytics pings:** the plugin sends no install, update, or background search analytics pings.
   - **Initial bootstrap (`GET /plugin/manifest.json`, `/plugin/core.py`, `/plugin/Config.aio`)**: if `aio.py` is installed standalone without verified `__aio/core.py` and `Config.aio`, it automatically downloads and RSA-verifies them on `--capabilities` or first search (preferring `https://dht.pp.ua`, falling back to `aio-worker2.workacc2026-oai.workers.dev`).
   - **Update & service checks (`GET /plugin/manifest.json`, `GET /key/site`, `GET /message`, fallback `version.json` on GitHub/jsDelivr)**: there is **no** background timer or daemon. Checks run only when qBittorrent itself invokes `--capabilities` (on client startup or when opening the Search plugins window) and only if at least **24 hours** (`_LOADER_TTL = 86400` cooldown) have elapsed since the previous check, and are **completely disabled if `/upd=off` is active** — never on regular searches or `/h`. These plain `GET` requests send no plugin version, OS name, or query parameters. When a newer RSA-signed revision is detected (and not skipped via `\skip`), the loader automatically downloads, verifies SHA-256 + RSA-2048 signatures, and installs the updated `aio.py`, `__aio/core.py`, or `Config.aio` (you can also trigger an immediate check/install with `/upd`).
   - **Explicit DHT-only search (`/S`)**:
     - `POST /prefetch`: `{ "q", "n", "code", "key" }`.
     - `POST /fetch`: `{ "code", "q", "total", "key" }` (requires a one-time `code` from `/S`).
     - `GET /t/<rid>` (optional, browser-only): for `/S` DHT results there is no upstream tracker website, so `desc_link` points to the item's info page on `worker2` (`rid` is the numeric pack/slot index, requested only if you explicitly open the result's description page; regular tracker results point `desc_link` directly to the source tracker website).
     - **Third-party transit & retention (`/S` only):** Paid balance validation and debit for `/S` searches communicate from Cloudflare `worker2` to the project's **Firebase Realtime Database (Google LLC)** backend over HTTPS. Regular tracker searches and `/h` never touch Firebase. Temporary per-search transit entries (`outbox/{code}` and `inbox/{code}`) are deleted by the home crawler server immediately after delivering results, and any orphaned/timed-out entry is purged automatically by the server sweep within **180 seconds (~3 minutes)** (`STALE = 180`).

## 2. Paid DHT Access Key (`AiO_DHT.key`)

- Setting a key via `/K=...` writes a 16-character prepaid access code (`XXXX-XXXX-XXXX-XXXX`) to `AiO_DHT.key` in the plugin directory.
- On Windows, `AiO_DHT.key` is encrypted using Windows DPAPI (`DPAPI1:`) tied to the local OS user account; on Linux/macOS, it is stored in an obfuscated `OBF1:` envelope. Legacy plaintext `AiO_DHT.key` files are migrated automatically on first read.
- The key is an anonymous prepaid token without user accounts, emails, or machine identifiers, and is transmitted **only** to `worker2` during explicit `/S` searches (`POST /prefetch` and `POST /fetch`).

## 3. Local Files Written by the Plugin

Release builds (`Tests/strip_logs.py`) strip all debug logging (`_log`, `_le`, `C:\aio_debug.log`, `%TEMP%\aio_stats`). The release plugin only writes inside its own plugin folder:
- `__aio/core.py`, `__aio/core.py.sig`, `__aio/core.py.bak`, `__aio/core.py.bak.sig`, `__aio/core.meta`
- `__aio/aio.py.bak`, `__aio/loader.meta`, `__aio/key.site`, `__aio/msg.cache`
- `Config.aio`, `__aio/Config.aio.sig`, `__aio/Config.aio.bak`, `__aio/Config.aio.bak.sig`, `Config.aio.check`
- `__aio/upd.off`, `__aio/upd.avail`, `__aio/upd.skip`, `__aio/perfect.off`, and `AiO_DHT.key` (only created when the corresponding commands are used).

No browser cookies, qBittorrent configs, local file paths, or installed plugin lists are read or transmitted.

## 4. Closed Backend Scope & Verifiability Boundary

- Client code (`aio.py`, `aio.py.sig`, `__aio/core.py`, `__aio/core.py.sig`, `Config.aio`, `__aio/Config.aio.sig`) and all deployed routes of `worker/src/index.js` and `worker2/src/index.js` are open-source and verifiable against `CHECKSUMS.txt`.
- Private backend infrastructure (DHT index crawlers, `dht.pp.ua` payment/licensing portal, private databases) is closed-source for commercial reasons. Blocking `*.workacc2026-oai.workers.dev` at the firewall disables `/S` DHT search, announcements, and worker update checks while leaving direct tracker scraping active.
