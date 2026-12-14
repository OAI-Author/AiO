<p align="center">
  <img src="logo.png" alt="!AiO! logo" width="96" height="96">
</p>

# !AiO! — qBittorrent Search Plugin (Open Part)

> **Current release:** **1.2.0** (`#VERSION: 1.2.0` — 3-part versioning: `loader.core.config`)

**!AiO!** is an all-in-one search plugin for [qBittorrent](https://www.qbittorrent.org/) (`https://dht.pp.ua`) that searches across multiple public torrent sites and an optional built-in DHT index (`/S`), deduplicates results by info-hash, and resolves magnet links.

> **Repository scope:** This repository publishes the **open client and full public worker code**: `aio.py`, `aio.py.sig`, `__aio/core.py`, `__aio/core.py.sig`, `Config.aio`, `__aio/Config.aio.sig`, `version.json`, `worker/`, and `worker2/`. Private backend infrastructure (crawlers, payment/licensing site, and private databases) is closed-source for commercial reasons.
>
> **Reproducible client artifacts:** `aio.py`, `aio.py.sig`, `__aio/core.py`, `__aio/core.py.sig`, and `Config.aio` in this repository match byte-for-byte with the release assets served by `https://aio-worker2.workacc2026-oai.workers.dev/plugin/*`. See [`CHECKSUMS.txt`](CHECKSUMS.txt) and [`RELEASES.md`](RELEASES.md).

## Structure

- `aio.py` — qBittorrent search plugin loader, runtime signature verifier, and consent-gated installer/updater.
- `aio.png` (`AiO16.png`) — 16×16 PNG qBittorrent search-engine icon (placed alongside `aio.py` in `nova3/engines/`).
- `aio.py.sig` — detached RSA-2048 signature of `aio.py` for independent bootstrap verification.
- `__aio/core.py` — search engine, deduplication, SSRF/DNS-rebinding/TLS/size-cap controls, and command handler.
- `__aio/core.py.sig` — detached RSA-2048 signature of `__aio/core.py` checked on every load.
- `Config.aio` — signed declarative tracker definitions (`aio/1` format, documented in [`ENGINE_FORMAT.md`](ENGINE_FORMAT.md)).
- `trackers.json` — public tracker directory with short English descriptions.
- `ENGINE_FORMAT.md` — declarative `aio/1` tracker definition format reference.
- `__aio/Config.aio.sig` — detached RSA-2048 signature of `Config.aio` checked on every load.
- `version.json` — signed metadata (`sig` + `msig`) for fallback GitHub/jsDelivr config checks.
- `worker/` — Cloudflare Worker 1 (`src/index.js`, `schema.sql`) for resolving and caching torrent info-hashes from tracker description pages (90-day retention).
- `worker2/` — Cloudflare Worker 2 (`src/index.js`, `schema.sql`) for signed plugin distribution (`/plugin/*`), signed announcements (`/message`), signed key site lookup (`/key/site`), and `/S` DHT search endpoints (`/prefetch`, `/fetch`, `/t/*`).
- [`SECURITY.md`](SECURITY.md) — cryptographic verification, pinned key fingerprints & rotation policy, opt-in install/update trust model, TLS policy, and SSRF protections.
- [`PRIVACY.md`](PRIVACY.md) — exact 1:1 disclosure of every network request, retention window, and local file used by the plugin.
- [`LICENSE`](LICENSE) — PolyForm Noncommercial License 1.0.0.

## Pinned RSA-2048 Public Keys

All client updates and announcements are verified locally in pure Python against two hardcoded RSA-2048 public moduli (`_RSA_N` and `_MSG_RSA_N`, exponent `65537`). Full fingerprints and key-rotation procedures are documented in [`SECURITY.md`](SECURITY.md):

- **Code & Config Signing Key (`_RSA_N`)**
  - SHA-256 (SubjectPublicKeyInfo DER): `a49baefa83ca67b1fa552a17b2d247e7c01c5e9fc2126d6fa1f4a44edce6d05d`
  - SHA-256 (256-byte big-endian modulus): `f71af2151b7c8b4aa1fd76d09a3aff4c38c98ecef097b7b0733601336929bc83`
- **Announcement & `/key/site` Signing Key (`_MSG_RSA_N`)**
  - SHA-256 (SubjectPublicKeyInfo DER): `6c3450c721b7bbd70f0acbe4df212cbbd5f2ba7dcfd463f937afb36c7564ffea`
  - SHA-256 (256-byte big-endian modulus): `99d0ad181c7f9ed0e5c2e1f8c49378bbef55d3eebd8276b1314b4064216c3696`

## Installation & Consent-Based Updates (Opt-In Only)

1. Download `aio.py` (and optionally `aio.png`, plus verify `aio.py` against `aio.py.sig` / `CHECKSUMS.txt`) from this repository or from `https://dht.pp.ua/plugin/aio.py?dl=1` (or clone the full repository including `__aio/core.py`, `__aio/core.py.sig`, `Config.aio`, and `__aio/Config.aio.sig`).
2. In qBittorrent, open **Search** → **Search plugins...** → **Install a new one** → **Local file** (or **Web link** with `https://dht.pp.ua/plugin/aio.py`) and select `aio.py`.
3. **Consent before first download:** If you only installed `aio.py`, nothing is downloaded automatically on startup or `--capabilities`. Searching shows a short welcome notice in the search results table explaining the plugin and asking you to type `\inst` (or `/inst`) directly in the qBittorrent search box to download and verify the signed `__aio/core.py` and `Config.aio` modules (or you may simply remove the plugin if you choose not to install them).
4. **Updates only with explicit confirmation:** The plugin **never** downloads or installs updates automatically in the background. A lightweight check runs at most once every **24 hours** on qBittorrent's `--capabilities` call so users can actually learn when trackers break and fixes are released. When a newer signed release is detected in `manifest.json` / `version.json`, normal search still runs as usual and shows short notice lines at the top of the search table offering two commands in the search box:
   - `/upd` — download, verify SHA-256 + RSA-2048 signatures, and install this update;
   - `\skip` — hide this notice until the next release.
   - You can also run `/upd off` to disable `--capabilities` update/service checks completely (a brief notice appears at the top of search results reminding you that trackers break over time and `/upd on` restores update checks), or `/upd on` to re-enable them.

Type `/h` in the qBittorrent search box to list built-in commands and site filters.

## Network & Privacy Summary

Every network request sent to project workers (`worker`, `worker2`) is documented in [`PRIVACY.md`](PRIVACY.md). In summary:
- **Regular searches make ZERO requests to `worker2` or `dht.pp.ua`.** Only the public torrent sites configured in `Config.aio` (and `worker /resolve` for trackers whose pages lack inline magnet links) receive requests.
- **No usage telemetry or install/update pings:** the plugin sends no install, update, or background search analytics pings.
- **On qBittorrent plugin load (`--capabilities`, only after `\inst` and only if `/upd off` is NOT set):** no background timer or daemon runs; checks are triggered only by qBittorrent's own `--capabilities` call with a **24-hour cooldown** (`_LOADER_TTL = 86400`), performing concurrent plain `GET` requests (no version/OS parameters) to `/key/site` (RSA-verified and cached in `__aio/key.site`), `/message` (RSA-verified and cached in `__aio/msg.cache`), and `/plugin/manifest.json` (never downloads code/config automatically). Regular searches and `/h` never make these requests.
- **`/S` paid DHT searches (explicit user command):** Only when you explicitly invoke `/S` does the plugin send `POST /prefetch` (`{ q, n, code, key }`) and `POST /fetch` (`{ code, q, total, key }`) to `worker2`.
- **Local `AiO_DHT.key` protection:** When `/K=KEY` is saved, `AiO_DHT.key` is encrypted with Windows DPAPI (`DPAPI1:`) on Windows or obfuscated (`OBF1:`) on Linux/macOS, and legacy plaintext keys are migrated automatically on read.

No user accounts, local file paths, browser cookies, or qBittorrent settings are collected or transmitted.

## Declarative `Config.aio` Engine Format (`aio/1`)

Trackers are defined declaratively in `Config.aio` (`format: "aio/1"`):

```json
{
  "format": "aio/1",
  "v": "12-char-sha256",
  "rev": 1795777247,
  "adc": 4,
  "sites": [
    {
      "key": "example",
      "name": "ExampleTracker",
      "site": "https://example.org",
      "search": "/search?q={q}&page={page}",
      "pages": { "mode": "counter", "start": 1, "max_pages": 3 },
      "list": { "kind": "table", "rows": "..." },
      "fields": { "link": "...", "name": "...", "size": "...", "seeds": "...", "leech": "...", "details": "..." },
      "detail": { "magnet": "..." }
    }
  ]
}
```

- Supported `list.kind` modes: `"table"` (regex row matching), `"split"` (section splitting + field regexes), `"cells"` (`<tr>`/`<td>` cell extraction), and `"json"` (dot/bracket path extraction with optional `nested` and `followup` requests).
- Supported `pages.mode`: `"none"`, `"counter"`, `"next"`.
- Optional per-site blocks: `mirrors`, `second_source`, `fallback`, `prepare` (session/CSRF token fetch), `resolve` (`worker` `/resolve` info-hash lookup), `detail` (batch magnet extraction), `extends` (template inheritance), and `tls_insecure` (strictly for sites with broken certs, disallowed on `_STRICT_HOSTS`, and flagged in `/h` and search results).
- **Strict signature requirement:** Only RSA-signed `Config.aio` (verified against `__aio/Config.aio.sig`, with signed rollback to `__aio/Config.aio.bak` + `__aio/Config.aio.bak.sig`) is loaded; arbitrary or unsigned `*.aio` files are never loaded.
