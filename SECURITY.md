# Security Policy

## 1. Cryptographic Verification & Opt-In Update Trust Model

Because `!AiO!` runs inside qBittorrent's `nova` Python 3.9+ environment (standard library only, no third-party crypto packages), all signature checks use pure-Python `RSASSA-PKCS1-v1_5` (RSA-2048 + SHA-256) against hardcoded public moduli (`_RSA_N` for code/config, `_MSG_RSA_N` for announcements and `/key/site`).

### Pinned Public Key Fingerprints

| Key | Purpose | SHA-256 (SPKI DER) | SHA-256 (256-byte Modulus `n`) |
| --- | --- | --- | --- |
| `_RSA_N` (`e=65537`) | `aio.py`, `__aio/core.py`, `Config.aio`, `manifest.json`, `version.json` | `a49baefa83ca67b1fa552a17b2d247e7c01c5e9fc2126d6fa1f4a44edce6d05d` | `f71af2151b7c8b4aa1fd76d09a3aff4c38c98ecef097b7b0733601336929bc83` |
| `_MSG_RSA_N` (`e=65537`) | `GET /message`, `GET /key/site` | `6c3450c721b7bbd70f0acbe4df212cbbd5f2ba7dcfd463f937afb36c7564ffea` | `99d0ad181c7f9ed0e5c2e1f8c49378bbef55d3eebd8276b1314b4064216c3696` |

### Key-Rotation & Compromise Policy

- **Planned rotation:** A new public modulus is shipped in an update signed by the **current** `_RSA_N` key (`aio.py` + `__aio/core.py`) before the old private key is retired, ensuring uninterrupted verification during `/upd`.
- **Emergency revocation:** If a private signing key is ever suspected of compromise, a signed notice (or repository advisory if offline) will instruct users to upgrade `aio.py` directly from `https://github.com/OAI-Author/AiO` and verify the new detached `aio.py.sig` and `CHECKSUMS.txt`.

### Runtime Trust Rules

1. **Bootstrap & runtime verification on every load**
   - `aio.py` is published alongside a detached RSA-2048 signature (`aio.py.sig` in this repository, `CHECKSUMS.txt`, and `GET /plugin/aio.py.sig`) so first-time installers can verify `aio.py` independently against this repository before adding it to qBittorrent.
   - `aio.py` sets `sys.dont_write_bytecode = True` and verifies `__aio/core.py` against its detached RSA-2048 signature (`__aio/core.py.sig`) **on every load** (`_verify_file_sig`), then reads and compiles `__aio/core.py` directly via `compile()`/`exec()` into an isolated `types.ModuleType` (`_exec_file`). Pre-compiled `__pycache__/*.pyc` bytecode files are never loaded or written.
   - Rollback to `__aio/core.py.bak` is permitted **only** if `core.py.bak` also passes RSA-2048 verification against `__aio/core.py.bak.sig`.
   - Unsigned or locally modified `core.py` / `core.py.bak` files are never executed.
   - `Config.aio` is verified against `__aio/Config.aio.sig` on every load (`_has_valid_cfg`, `_uaio_sites`), with signed rollback to `__aio/Config.aio.bak` + `__aio/Config.aio.bak.sig`. Unsigned or foreign `*.aio` files are never loaded.
2. **Consent-only installation & updates (strict opt-in)**
   - **Initial install (`\inst`):** If `aio.py` is installed standalone without verified `__aio/core.py` and `Config.aio`, nothing is downloaded on `--capabilities` or startup. Searching displays a brief welcome prompt and waits for the user to explicitly type `\inst` (or `/inst`) in the qBittorrent search box before downloading or verifying components.
   - **Updates (`/upd` or `\skip`):** The plugin **never** downloads or applies updates automatically, and runs no background timer or daemon. Checks occur only when qBittorrent invokes `--capabilities`, rate-limited to at most once every **24 hours** (`_LOADER_TTL = 86400`) — this daily check is necessary so users actually learn when a tracker breaks and a fix is released — using plain `GET` requests without version/OS metadata, and are **completely disabled** when `/upd off` is active (`__aio/upd.off`, which adds a brief reminder line during searches so users know tracker fixes require `/upd on`). When a newer signed release is available, search displays a short notice at the top of results without blocking search, allowing the user to run `/upd` (download, verify, and install) or `\skip` (hide the notice until the next release).
3. **Signed manifests, strict anti-rollback & non-restarting updates**
   - `manifest.json` (`sig`) and fallback `version.json` (`msig`) are signed over canonical sorted JSON and checked before any download (`_valid_manifest`, `_valid_version_meta`).
   - Strictly increasing revision checks (`>`) reject downgrades and same-revision replacement for `loader_rev`, `core_rev`, and `cfg_rev`.
   - Downloaded `aio.py`, `__aio/core.py`, and `Config.aio` must match manifest SHA-256 digests, pass RSA-2048 `_verify_sig`, and pass Python `compile()` / JSON schema checks before atomic `os.replace`.
   - `aio.py` never calls `os.execv` or `exec()`, and `SIGTERM` shutdown stops worker threads cleanly without `os._exit`; updates applied via `/upd` write atomically to disk and take effect on the next search invocation.

## 2. Server Response, Announcement & Local Key Protection

- **`GET /message`**: responses must include `{ text, url, ts, sig }` signed by `_MSG_RSA_N` over `text\nurl\nts`, within a freshness window (`<= 180 days` old, `<= +5 minutes` future skew) to block stale replay, and `url` is restricted to `_MSG_HOSTS` (`dht.pp.ua`, `aio-worker2.workacc2026-oai.workers.dev`, `aio-worker3.workacc2026-oai.workers.dev`, `github.com/OAI-Author/*`).
- **`GET /key/site` & `_dht_msg`**: responses from `/key/site` must include `{ url, ts, sig }` signed by `_MSG_RSA_N` over `keysite\nurl\nts` within the same freshness window (`<= 180 days`, `<= +5 minutes` future skew), and `url` is restricted to exact host matches in `_KEY_HOSTS` (`dht.pp.ua`, `aio-worker2.workacc2026-oai.workers.dev`, `aio-worker3.workacc2026-oai.workers.dev`). Invalid or unsigned payloads are rejected and fall back to `https://dht.pp.ua`.
- **Local `AiO_DHT.key` storage**:
  - On Windows, the key is encrypted at rest via Windows DPAPI (`CryptProtectData`, stored with prefix `DPAPI1:`) bound to the local user account.
  - On Linux/macOS (stdlib-only environments), the key is stored obfuscated with an `OBF1:` envelope derived from machine/user identifiers (`SHA-256` + HMAC-SHA-256 integrity tag) to prevent casual plaintext exposure.
  - Existing plaintext `AiO_DHT.key` files are automatically migrated to `DPAPI1:`/`OBF1:` on first read.
- **Result sanitization (`prettyPrinter`, `_emit_lines`, `_valid_dht_item`)**:
  - `link` must use `magnet:`, `http:`, or `https:`; `desc_link` allows only `http:`/`https:` (and DHT `/fetch` items restrict `desc_link` to `_AIO_BASE` / `_KEY_HOSTS`).
  - Control characters (`0x00-0x1f`, `0x7f`) and pipe delimiters (`|`) are stripped from `name`, `size`, `seeds`, `leech`, `engine_url`, and `desc_link` with bounded field lengths.
  - `worker_resolve()` rejects any info-hash not matching `^[a-fA-F0-9]{40}$` or `^[A-Za-z2-7]{32}$` and ignores unexpected URL keys.

## 3. Transport Security (TLS) & Signed Tracker Definitions

- Strict TLS (`ssl.create_default_context()`) is enforced by default for `https://dht.pp.ua`, all project workers, GitHub/jsDelivr mirrors, and trackers.
- `_STRICT_HOSTS` (`workers.dev`, `github.com`, `githubusercontent.com`, `jsdelivr.net`) never allow `tls_insecure`.
- All tracker URLs and third-party API hosts (including YTS API mirrors `movies-api.accel.li` and `yts.gg`) are fixed inside the RSA-signed `Config.aio`.
- Current transport exceptions in `Config.aio` (tagged in both `/h` and search result `engine_url` labels as `[HTTP]` or `[no-TLS]`):
  - `mixtapetorrent` uses `http://` (upstream server fails modern TLS handshake with `SSLV3_ALERT_HANDSHAKE_FAILURE`).
  - `torrentby` (`https://torrent.by`) uses `"tls_insecure": 1` (upstream server fails certificate chain verification with `CERTIFICATE_VERIFY_FAILED`).
  - Only public search queries (never `AiO_DHT.key` or client data) are sent to those trackers.

## 4. SSRF, Redirect, DNS Rebinding, Host-Pinning & Resource-Cap Protections

- **`_safe_url` & `_SafeRedirectHandler(allow_hosts)`**: all HTTP calls in `retrieve_url`, `_sget`, `_uaio_http`, and `worker_resolve` allow only `http`/`https`, block `localhost`/`.local`/`.localhost`/`.internal`, CGNAT (`100.64.0.0/10`), cloud metadata (`169.254.0.0/16`, `100.100.100.200/32`), IPv4-mapped IPv6 addresses, and all private/loopback/link-local/multicast/reserved/unspecified IPv4/IPv6 addresses (literal and DNS-resolved), fail closed on DNS errors, and re-validate every HTTP redirect target against both `_safe_url` and the caller's `allow_hosts`.
- **Post-connect DNS rebinding protection (`_SafeHTTPHandler` / `_SafeHTTPSHandler`)**: wraps socket creation to inspect the connected peer IP (`sock.getpeername()`) via `_safe_url` before sending any HTTP request, closing and rejecting connections if DNS rebinding resolves to an internal/private address while preserving standard TLS SNI and certificate verification.
- **Loader `_http()` isolation**: `aio.py:_http()` restricts both initial URLs and redirects (`_BaseRedirectHandler`) strictly to `_AIO_BASE` over HTTPS.
- **Tracker navigation host allow-list**: `UniversalEngine` restricts `prepare.fetch`, HTML `next_url` pagination, `detail` pages, and `followup` subfetches to hosts explicitly declared in the signed tracker entry (`_site_hosts`), propagating `allow_hosts` into both initial requests and redirect chains.
- **Response & gzip-bomb caps**: streaming reads and gzip decompression are bounded via `_read_cap` and `zlib.decompressobj().decompress(..., limit + 1)` (`_MAX_RESP_BYTES = 4 MiB` for tracker pages, `_MAX_META_BYTES = 2 MiB` for loader/worker metadata).

## 5. Verifiable Open Scope vs. Closed Backend

- Public client files (`aio.py`, `aio.py.sig`, `__aio/core.py`, `__aio/core.py.sig`, `Config.aio`, `__aio/Config.aio.sig`) match `worker2 /plugin/*` byte-for-byte, and `worker/src/index.js` + `worker2/src/index.js` match the deployed routes 1:1; see [`CHECKSUMS.txt`](CHECKSUMS.txt) and [`RELEASES.md`](RELEASES.md).
- Closed-source server infrastructure (private DHT index crawlers, payment/licensing portal, private databases) is excluded for commercial reasons.

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/OAI-Author/AiO/security/advisories) or contact the maintainer (`304858645+OAI-Author@users.noreply.github.com`).
