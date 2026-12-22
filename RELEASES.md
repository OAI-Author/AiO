# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `1.6.3`
- **Loader revision (`loader_rev`):** `1797415553`
- **Core revision (`core_rev`):** `1797665230`
- **Config version (`cfg_v` / `cfg_rev`):** `8289e7e469f8` / `1797938224` (`80` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 27850 | `fdb8c1429fc25796ac8899b63e5310f0acfe8f64c9de3c5a5d987fbe25d3fdc6` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 115825 | `33a8e753fc17754e99b0ca24ac928d361d492f9777fb2c1d3e958b33a14c1a6e` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 77693 | `86266a9efe9044619dce083992ea0b83e2c2b538fc11c602d5117ec413d19891` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "1.6.3",
  "loader_rev": 1797415553,
  "loader_sha": "fdb8c1429fc25796ac8899b63e5310f0acfe8f64c9de3c5a5d987fbe25d3fdc6",
  "loader_bytes": 27850,
  "loader_sig": "GrtSOlk0fVcMV75JQaNc3sPDlk7icAY2rGD+4H8sORxcSDITRy83pTyQmWqQJHV5h2r+Gj3O4b/aP82NukIAgYXS1Zgh6OQjsz0Zkocg+Ixv0+HFEpdWkabv2DcLBNfmbsjPKm9aJpF/C8KHWr1ah0pKXR3GL1eUELhHF86LAqMbB6I1GHLBT/d6m/CxJ89UHMv6BPD4rXDljoSxwk1W+1cKe7udxDECBhZEjxu1DsUGFny4ABPvyYJnqpmGo5NJ2j37hBweXMHWc4TgpNSPMse/3wPthd1WO5grbbhToFL06iUX5FAeMA60s7WWmD64aUEGnKQC4PPX142K6J0GOg==",
  "core_rev": 1797665230,
  "core_sha": "33a8e753fc17754e99b0ca24ac928d361d492f9777fb2c1d3e958b33a14c1a6e",
  "core_bytes": 115825,
  "core_sig": "d3wTy1fYwbuYNs+E3XcHmZG/0oSR67F/IZoUQ1KE5u9Lvg1CgMU6UHmYkfvF8BVTJ2dgwEA+yYe3sFBOpc01AsOKuK9K3QW7Ejqxe5hmzikcvx1igtDtrFBlYV5Lyb9GbGf0ZYwa1d3GCz28/MBTbAeywlCg3bZqUdfxd6+33hhi0iqiU3AtORZ9+VFLxIJSYleUiP6AAlHJ01/99duCixyGhnjlwSgwbhSRwjVSOYRDldQNeKh5L/6iTLT16xGasPOY+Yr56and7SYMKwNW21UvQoSX5+0bLV3ecHTnRzLC/AqhPYPIr1QAJs/bX2TlEAnLdD7E72lYqQvpCYlFpw==",
  "cfg_v": "8289e7e469f8",
  "cfg_rev": 1797938224,
  "cfg_sha": "86266a9efe9044619dce083992ea0b83e2c2b538fc11c602d5117ec413d19891",
  "cfg_adc": 4,
  "cfg_sites": 80,
  "cfg_sig": "pKcXC6FISXq+2iG5WbXJ2nBGvhPo7rHtKgYBz/ZUVkBQWJxW1QAJtg7BhwyhPz6AdGUA5pjuu4tTkSgwmrPJcz84x0PPlBKlv18lPAfUhrcVrOCwD2nJYLI8XCAz19VBHHcW0GZW98pSbJtffIM/z4DQ30zhN8jn/JYz8Y4qx3W2HMGOqbwFzqsz0W4PmUtXel5vEU6o5uZa54jTcEsIh+3pW7BdumvCUnk6SwY76uaQfrEUcmaDAq+GuSgLGnYBhDDI2jR0i91cWkHAUu7R3zXjhUpWV8CMimOtY433OGuXXALDzSP+V5MA5TyWTKh5uyH7ZqSlCELKakNQDPePHw==",
  "sig": "cu0ZDQNV3cc4rEjRSJ6uoOlXFP/mmiHbAQ0hGFZ/NwSBMO0geXH3ePxFeY71Z/r9z7P8r0AWyC5wJZImEAwxJ5ithA9vN8nnja1sj5/8bVwq+KpgZUcqM9eQQkPF5VBhFER4F/suiM9FIxtFAieE5t7br2UoFjzS9aYK99a6f4reoslzCiMrc2t6icHqoXi8/NiXk9y6wpw+UA5sjY7wm4PI9KBn50tN4u+OYpD2CZ0qWyzPrfN8C/vzPNHiFcEZ2E+dbWUdueYxZ9afxw9UeR283la/IXUmKm3VWdtpjN/VwA0ZNOZ/wn1XsfOiLiRmAuIPsQjSEF1Mp9qatIdrpg=="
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
