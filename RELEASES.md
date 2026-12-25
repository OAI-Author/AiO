# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `2.4.0`
- **Loader revision (`loader_rev`):** `1798206861`
- **Core revision (`core_rev`):** `1798204489`
- **Config version (`cfg_v` / `cfg_rev`):** `946c9d7854c8` / `1798171344` (`79` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 28530 | `8a1f3bede775eafe23b9f8464b85130d15045b89180182704953d559306fe769` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 149802 | `d8bae2284a4ec9f416f8bd7fcc13cfb9d3e7cdce84771577eba10665eeae69a6` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 76167 | `e5ae33dc0fd6a6a0d4996ceb5676d20b2984ce80f7862c2cb4faff402cac4e40` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "2.4.0",
  "loader_rev": 1798206861,
  "loader_sha": "8a1f3bede775eafe23b9f8464b85130d15045b89180182704953d559306fe769",
  "loader_bytes": 28530,
  "loader_sig": "CWLlR84/zZEaxcB4qUKqp/PjpEEWUdIvb990QXk+6oC1MFyokyKF8rXH7SGh/yQS0EPAsRUpFVxAYjnYYYxfyeSVumcJIsABrrPc9VriZAP8OMgZMLckG2M79Nd9cHP6rG5rCtt12K+4NVflppqwmV4zA1PwzokUiDq9/5onFcpvGhR5XS+QWOc5VRLgvK09+l8lfQESsT/LYAEfRruxbSzDnZceskhqpVSrp9B3lH5FZP+n/R93oa8/B/CwRYnlzSy3Yi/22hQQyPAqnXWXhERRc6YZjk5O9BuZ5MX9rABbtzbIHW6lL9qmvatuDdPQx3O5nxrEr1QH7dpIbefFnA==",
  "core_rev": 1798204489,
  "core_sha": "d8bae2284a4ec9f416f8bd7fcc13cfb9d3e7cdce84771577eba10665eeae69a6",
  "core_bytes": 149802,
  "core_sig": "C6LzZNNz6n78E0AC/SIHV/u1T0kX6hPU0O8JxH1zHtVOVDCd/CbGVRUQsR5YAYTM4qfw3fQ1iPMVzF4qQ40neFKHdDo5CppniL8SZ8vgKp/yTUAvf3y8vVinrf6Jub3TiiM7V6FQgN7Fe2hEBskYHy50HLMFqWThWfGblLIIlimylIs/aa4rLnWJfj4JDKGLAX2J1n9IJi1ysvvT8Zneibh1MBRhQvMrHFr3s7VNloX+nr1JgbBajGvqEC9za/7RhXAuuraShybkkSjCgTW4VEwp+bHr2rhIgbpcSjfQn8nvpxCtoQr1ktpzcML/rMXRldKkTXupo/jHPQXhU4FoOQ==",
  "cfg_v": "946c9d7854c8",
  "cfg_rev": 1798171344,
  "cfg_sha": "e5ae33dc0fd6a6a0d4996ceb5676d20b2984ce80f7862c2cb4faff402cac4e40",
  "cfg_adc": 4,
  "cfg_sites": 79,
  "cfg_sig": "sFsqMw2Y43eYJgopMLu//nFW4FeH8nMq3wI+w3vh/d3O1StnegPTM+4I0zkoJel3dV1NN9Ys9VQCrSzH96i2/FiAPn3ClC+n+tsApzmJ1Ci80nSYbr6D7o+1UmWMrS/7OT3sSdSUUIM4jUZaV5VmOzfv90f8dCjkm9+EIkKJmAPjiBGdcSeGL3akVngfSotyrXdLByXx/tVjsVD1gOKgvlMEWep+aVXVNhDQXrNWjP6i92VNwEJmc0sVb4vNqMkHjtmQVOD6xtxe/8RYRF5xMvQgkdl3bLEbSrVQmK3NmWqw4RqcG50feFLigJLU1CWOWUuqW9pH+zH7chmNLSi3wQ==",
  "sig": "SrkmzkMyC1lynZUPafI1oOvS5UO/3SPzBHeJWlW/zlyyTi0MIxKx6Lg0njYUa7MVxhAltNIxAW+RfoCkBDIB0IpRjIH3kIKZ4pdb9t7pAwZtDK0NI86q66qWxc0iB4QxTY4V1RzDcCChTqYDpi/kP2m/adrZP3SGPh3XlVk2eAcnU8j83hbZ/kqhEuwKjR3AXRvpQwfJbX92wqxYe/bni7h5CuoFTg6Yta05Pqk4LGGSBzIQ52eYYSNlEAuF2wfBi2xSmFO2ovzM7FZ6iQmfT1L0oA+NdCA5DThxnw6lFR0S8S1jgZbzvvHKppYd6a9EfWaq4E5cAZZ1aRoc0tltag=="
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
assert open("__aio/core.py.sig", "rb").read() == get("__aio/core.py.sig")
print("Verified byte-for-byte + RSA-2048 signatures!")
```
