# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `1.1.0`
- **Loader revision (`loader_rev`):** `1797049936`
- **Core revision (`core_rev`):** `1797124673`
- **Config version (`cfg_v` / `cfg_rev`):** `0718d0eba158` / `1797080074` (`71` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 24179 | `ffd0f1128135299f7ebcbd229cd507e535c59f98e7e6368ee83163482a6a2982` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 105301 | `98210a94b74daf0db36cedab6dc608dcb703a10322a5ed74147062f03678f33d` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 69227 | `8ec6df07fa56fdee1f29d22dcb786ef00a4a026b4da10a0afc03e91b3cd50518` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "1.1.0",
  "loader_rev": 1797049936,
  "loader_sha": "ffd0f1128135299f7ebcbd229cd507e535c59f98e7e6368ee83163482a6a2982",
  "loader_bytes": 24179,
  "loader_sig": "uLmEDZaZQ2QQWCLmbxMe5E0tmRm5lLJ7qVlKpR4LjssnMleox0UXRqRHQVvg1wONjMMGhEN+qzaHQuUcCTrls4BVonlSB2JeyVhmUk9HwlAbKBifUX/w6VmhDP3iYcczi8lYyfdwPJX9fcN0B/TIkJdn8YVbupro9zUBeII9DTlugSet+1cR86nAd/Xn86xSG3c0ryX0SNJsXOIf41SEGBgmzneds/JoM7eL7QbGjzgNkIVXV2ujoAcY2UQURCkuoHAgDEbNddCqK417H4iIXOTLrY+/PrADQ+zXw57xkPGZpopjhOFsg6VO32uFAbVwdiSgsMUPftmW8X3j0riMNA==",
  "core_rev": 1797124673,
  "core_sha": "98210a94b74daf0db36cedab6dc608dcb703a10322a5ed74147062f03678f33d",
  "core_bytes": 105301,
  "core_sig": "N8F45YbRw3etyDlJ1TyYme6gjz+4t4WDHo+VjlmydoYlxqMhpZqkPjur9fYrX+pEOgNXOucss4pHWDpfkrfneT6s9KD9uRsHlRIKKytt2sp3nnPb7KIezNu61K9e5qwjEslw24EvE/CwUOo8m6mHqLbfIi+vBpyqzJfbVDVPCxMEgp5zk3pL3UiFKlddjcxNp2a0kJWgmYWDW+a0EbMj5TvXjm7hIbyeTmZPu5ggetIFaljc8m9qPtog9jk/PsT19DzzTjrjmJ/zt5ty60WbT1r0AvwAsxICraduLKzNDhUuf81B7x+7816XCE6yeQKPJJm5UHmFJMSuyv3QAYr62Q==",
  "cfg_v": "0718d0eba158",
  "cfg_rev": 1797080074,
  "cfg_sha": "8ec6df07fa56fdee1f29d22dcb786ef00a4a026b4da10a0afc03e91b3cd50518",
  "cfg_adc": 4,
  "cfg_sites": 71,
  "cfg_sig": "oe8shm521fYAyaXqwgDKmab4oh0iHVwl552TG8JjpfwsZYvmJbzmQSQ1GweXMsXY31osyhxKPvug9CkDHxxrm8bAosllyy4Got8t9DPoCBILfSCKBJ0AdZ2lBLNQF4eHal+++0yNrIOuVb7JN8ELKzYd67rygA9ksXE6gtO60tunY1wufOb9PqQCQGkCHMaGBu+ig0E5xEbho7XXerbHa7OxXeFT12ab+6n2urao2sptLJGmOAx6AOAF7udqygkkyf6OSamzdgxR7C2BHSiLaBrWNG938MSijlQvo0mAN3WNI2IQs8kev30UWOUNbCSOcbNY94+Bh3LnfQERNe+wxQ==",
  "sig": "Q+bzI28iGnFyLDdaboht6h6+kpOXbCqyBDLAIZ4z2TnCWHpT9LprV1dNllA2NxE+UhDgpz7uvvl5dQYRBifvu8Th5CkOGVMstEjsdefBwX0VoTj+8UN+SOcDOryplkiSd1q/LW4Khg5TQu//tjoZlZrJSYfzxii7eNv0FELVjAsRjIWzeWsRPdqKC24D6/eD705xh9WMYZLxIhP0zciKqC1xekWjC5zCZj2WeARlE8mNgtzJb3DFa+hitB6HPGWLLSFaiBIrWg7XD3uDGT1hrt2jEtNOJbNeCK7xRCc0DV0BYGYtiWxx0BGQvGKdDWdFEwDTnULA5DCOTLh4SjCMew=="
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
