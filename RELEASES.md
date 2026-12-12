# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `1.0.1`
- **Loader revision (`loader_rev`):** `1797049936`
- **Core revision (`core_rev`):** `1797049936`
- **Config version (`cfg_v` / `cfg_rev`):** `0718d0eba158` / `1797080074` (`71` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 24179 | `549478b6d345d873935d35645bc682246211090d4f772be147f503bd34e9ba79` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 104832 | `3e3f14a0e6950f94544d7f8b5ab346b963ccd5a912bec56c4dbad6f367680528` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 69227 | `8ec6df07fa56fdee1f29d22dcb786ef00a4a026b4da10a0afc03e91b3cd50518` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "1.0.1",
  "loader_rev": 1797049936,
  "loader_sha": "549478b6d345d873935d35645bc682246211090d4f772be147f503bd34e9ba79",
  "loader_bytes": 24179,
  "loader_sig": "UO35spEQohjf02mSsu6kvuOy/2tN6E1qG+gi+6WRCWlJ6XAVGWjraTFbZ6HSRsJNz5KmeG+VSoharyD4w/JVVLyHNvdJoXdlPukM9MuJHiSPxtotQMlHFIpt1qTUMNE52cgRPKrUWs+SYC3oxhN7MbyqoDCCsAb/M489UrPed+y94a3mdNxNV7pj4QZlIK3J2KUx5VhnMypsEfmYvsJfrKEZSX0PtxTRMh1udw6PNEkQIYQCqencdxRnPOwz2fX68k9tpPYU7U2LCfX5u3xGRuuadndSm2zSyJ102mTLU3M93sxmG3aXGSZHqD7Xr7apO3G+BxDVGbo1DSfOhfbsXg==",
  "core_rev": 1797049936,
  "core_sha": "3e3f14a0e6950f94544d7f8b5ab346b963ccd5a912bec56c4dbad6f367680528",
  "core_bytes": 104832,
  "core_sig": "clBYOjQy6EPdj1gNwURBe5vPaz2C7ukbzcyIH4fT+UFkitN6w9aCRHlmWV//7wijBsnmmwFUi1ZmG1VXTV8Z1M7NynX03+JRV5t95osbGNfLIChg83jEsyPkvMCI9/m8ZTFAzklKoIsLeghePMviOzE8K13E9eOktzD6McQUWRs3LmANJb1nuKo+ROmG+B1j/9eJVu2Xnl4SfTqQnKhcYKCa3ppWVlS4WJV3rklbyTxUNqIxspfHNh5cpe1SKybbWCkRCuX3aHHp/GfnSauvj2iRooSH2to7ghJYRIIoLt4TSr00mL3dPVTYQmJcQxJMjoDdNCVOyXLMaPtMpHb5RA==",
  "cfg_v": "0718d0eba158",
  "cfg_rev": 1797080074,
  "cfg_sha": "8ec6df07fa56fdee1f29d22dcb786ef00a4a026b4da10a0afc03e91b3cd50518",
  "cfg_adc": 4,
  "cfg_sites": 71,
  "cfg_sig": "oe8shm521fYAyaXqwgDKmab4oh0iHVwl552TG8JjpfwsZYvmJbzmQSQ1GweXMsXY31osyhxKPvug9CkDHxxrm8bAosllyy4Got8t9DPoCBILfSCKBJ0AdZ2lBLNQF4eHal+++0yNrIOuVb7JN8ELKzYd67rygA9ksXE6gtO60tunY1wufOb9PqQCQGkCHMaGBu+ig0E5xEbho7XXerbHa7OxXeFT12ab+6n2urao2sptLJGmOAx6AOAF7udqygkkyf6OSamzdgxR7C2BHSiLaBrWNG938MSijlQvo0mAN3WNI2IQs8kev30UWOUNbCSOcbNY94+Bh3LnfQERNe+wxQ==",
  "sig": "LDM4OsuOogd5TgiAKcB62TBc75nNEMmKjbhfgQdRNM+rVtn97fbzWDtq4KaYTUMLTDkib/QtdZju5WeQUSB1uG/jK6hzFpPAnZf6I0FkDEIQL4JCeoGhVnz8nGOxuDsnDZ+D0AQZYobbVBuBVoDTg3wK87DTjSbK9mSUSNCKlE7v9i8iEhcUEt3Fy5o2rDjg7EaTKs7AsFAI+5uUO6assBj8wuHrQ4FceEe+EYPFeckR+scGw9srOYqJQWtHf2eG+EFRe8065WAnQXJlMSWAhVrTgKUnZcA+F4jC0HBMcUlqxVUDrrmncPIQnpPAdrvqWxHDkZO7FV9EMQG16rXl4Q=="
}
```

## Verification

```bash
sha256sum -c CHECKSUMS.txt
```

## Byte-for-Byte Verification

Run the following script from the root of this repository to verify that local files match the live `worker2` `/plugin/*` endpoints and pass RSA-2048 signature verification (including `manifest.json` signature `sig` and detached `.sig` files):

```python
import hashlib, importlib.util, json, urllib.request

base = "https://aio-worker2.workacc2026-oai.workers.dev"
ua = {"User-Agent": "Mozilla/5.0"}
get = lambda p: urllib.request.urlopen(urllib.request.Request(base + p, headers=ua), timeout=15).read()

m = json.loads(get("/plugin/manifest.json").decode("utf-8"))
spec = importlib.util.spec_from_file_location("aio", "aio.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

assert mod._valid_manifest(m), "Manifest RSA-2048 signature or anti-rollback failed"
assert mod._verify_file_sig("aio.py", "aio.py.sig")
assert mod._verify_file_sig("__aio/core.py", "__aio/core.py.sig")
assert mod._verify_file_sig("Config.aio", "__aio/Config.aio.sig")
for local_path, endpoint, sha_key, sig_key in (
    ("aio.py", "/plugin/aio.py", "loader_sha", "loader_sig"),
    ("__aio/core.py", "/plugin/core.py", "core_sha", "core_sig"),
    ("Config.aio", "/plugin/Config.aio", "cfg_sha", "cfg_sig"),
):
    local_bytes = open(local_path, "rb").read()
    remote_bytes = get(endpoint)
    assert local_bytes == remote_bytes, f"Bytes differ for {local_path}"
    assert hashlib.sha256(local_bytes).hexdigest() == m[sha_key]
    assert mod._verify_sig(local_bytes, m[sig_key])
assert open("aio.py.sig", "rb").read() == get("/plugin/aio.py.sig")
assert open("__aio/core.py.sig", "rb").read() == get("/plugin/core.py.sig")
print("Verified byte-for-byte + RSA-2048 signatures!")
```
