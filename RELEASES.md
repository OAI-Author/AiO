# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `1.6.1`
- **Loader revision (`loader_rev`):** `1797415553`
- **Core revision (`core_rev`):** `1797665230`
- **Config version (`cfg_v` / `cfg_rev`):** `e68f93813ce6` / `1797753869` (`73` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 27850 | `419da90fae61409a5ae4e53c4c1da435b2affbf30e51097f687275da5cb64fed` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 115825 | `1a20026bf028fae7c6bfcb127a3f3858ec77a247639f107a5b6eab68d2ae76e1` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 71735 | `ac1e8b1e0f07d7537782a7edbdf7b548b613e14cca2e3f1681fa30c89a154adf` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "1.6.1",
  "loader_rev": 1797415553,
  "loader_sha": "419da90fae61409a5ae4e53c4c1da435b2affbf30e51097f687275da5cb64fed",
  "loader_bytes": 27850,
  "loader_sig": "thJxGP3sT0WObE+0+9loqt7EYK+xrjMgXOpmpjVlJTajmsboPMyBQ3Oa8kKaxI9no6A7CMBFNoO2snNVHmMBt2q0EfMW1EA1WTDB+CD+iLQ6WwWNBel9Qa4lcye+MKVXqyg+dQ+BmUB/y8pEw/ZdDW7SdW8G+FPbJ/n9B3D2P5pG9cHAZrJiM6b+uqPgNrYnVzqTnHXLg8/kx00fKrsPUqSia3ib1DBh65wbCvxvkbnvVPQGxJVcQ9jrzojgXLesmxN3w8jqQw7Ng6Klgm3gqjpjjQmYvllfLQWokdI56+EI5ogCZZnFk+52XCdguGhDJN8SXxbPivpeaTlLXQZNGw==",
  "core_rev": 1797665230,
  "core_sha": "1a20026bf028fae7c6bfcb127a3f3858ec77a247639f107a5b6eab68d2ae76e1",
  "core_bytes": 115825,
  "core_sig": "tS8LKDV8vrD9FY8rzrH8R4vvGGNpFfNF8C8kQdwMcfLiH0XiswLmpRGWwuyAl21zRVcGAiG2HUNkgJNNUicafR3cJnaYf5UOyzVH827uMA4xLpm92qKZQ4/I9C8cO2oHmE7xPOOFJPWNPacKF1X9GVCuiFyY1m5DI6PibtemnreTdBERNIQEDBPKkn91TvfKGcGaC++7lHGvtCC6k5i5ynb8SkYYkdhQE0Uegj+8vilXP+rTd6QS6t3vJsObz18e4sRKg4LLHCGfd1jX7hPkWAYmN280BAbItuuWt08PROkDhrIvjMPT/7NLrPQW35bGIUGGxicT7Pnrv8+C23l/cw==",
  "cfg_v": "e68f93813ce6",
  "cfg_rev": 1797753869,
  "cfg_sha": "ac1e8b1e0f07d7537782a7edbdf7b548b613e14cca2e3f1681fa30c89a154adf",
  "cfg_adc": 4,
  "cfg_sites": 73,
  "cfg_sig": "fPt8VOih5H2hWOhJML2IyVyeOWQqT7vQth8lux0LgEU3FvRRgqsVbyqgnX6tjv3lI39KIsN6XU1JmWC5eL9u0ZcKo7AiVqmh7zB3UWqubEaZrHfw2k+YzPANl2uyEucu09KMuiL2ubG8GP4hpeOxKs8r5DQshRAiz6BW+QXdFcOs3C6JbwdBKCwwoPu5TJM901mcR+tX+KWnBVngius2PU21SvVFuCjy7iNqKMoUJMjtSVIBwDqNBtYqXh0ntbdjvDqmPd9KWQ8KutiKaUEiDVgIh8zyOCGLiToeqI8r6J2F+sxuMASAy0Stlp9u5968Prmmjvi99MwM/W9/Asz2qg==",
  "sig": "NsG0WGhxhMlf0/HrPXPrxn3RApjnwysNY7TBucZFC/7mSyPaW+P6P21ligogtOMPhMS9if53JDMV1ih/9CG77EtfRpmkfDcO+cqcb8CIev6Bx6F7kF0+IYrPxWU1RGQ78DGtLO45BbjQ3MoVcZ2RTKxF3IZS+UcTpVwaqp/PVhbqZ8sVCaVDPz8K9VoiZHtiBWuG2pwc9SP11rpdar1Q2hI9/aU6NLhmSTXkm8c26pshGEJaOGmGWfLJWX0M5s+UQpSVA4LbCh+NWh1+bG1jnihhwp9tYc+qjJuOLKjOZicXDEqtvITg63qrblVTYnhU2oaM6iObk7MJkvPgNOpeHQ=="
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
