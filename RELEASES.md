# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `3.0.0`
- **Loader revision (`loader_rev`):** `1798204489`
- **Core revision (`core_rev`):** `1798204489`
- **Config version (`cfg_v` / `cfg_rev`):** `946c9d7854c8` / `1798171344` (`79` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 28530 | `9afb2bdfef04fe5e35bb4b629ac8211b5a60ad59d00330128fc4937f8fbb4ce6` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 149802 | `d8bae2284a4ec9f416f8bd7fcc13cfb9d3e7cdce84771577eba10665eeae69a6` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 76167 | `e5ae33dc0fd6a6a0d4996ceb5676d20b2984ce80f7862c2cb4faff402cac4e40` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "3.0.0",
  "loader_rev": 1798204489,
  "loader_sha": "9afb2bdfef04fe5e35bb4b629ac8211b5a60ad59d00330128fc4937f8fbb4ce6",
  "loader_bytes": 28530,
  "loader_sig": "HC7oIGzExnH9eJ3z/cTBdJznq8/hPZF5IozVWDth5nqXkCbwiPpaBEtQVPJESoKxYQbyghXoLiF+LhD1alkfRV7heBldhkaOy4B9U1JXi4s5ZM8rrD6iE5BJeCzf0596fgdAofW0aYlwGQ7CaWYyswHWY38SThFyKGDzJxE/cxU/x4+yeS0ZHTri/zLTCm2QFASNlXfRXJWzZ9A6wcjGIM4bcPdjfxiy2+jfjKFBGXfgetSvQ8v6stW7bANHhWyhAgAIhrcfxbULiUQs2hL3SrU5VTm70N1Q7CPV7jUPVlA25WTgFet1aCXig/68lv+WqkvtuRe5ZDGbyM+FRayXdA==",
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
  "sig": "sulTE+EnhcOXrJO7tZvL+Kz7qZN49tqhXqBgdpcvE9gAx7hHsWGqQJMzDwm9jOVlRq2kBgBio+XxU+qHEqNyEA8JJntwrVYmCIG2VmmSDL4usHTkKuWEcu3HmWwUOWz5wEJI/XDVXdSrflmeFk6z0TN1dH080DOoU2jawThizFTF0Wg9N3R4ejI5Q2UtkEi2jR4MsQsQrmZHQBPchi5TGWu2Jvoe8qfZbZhJLgxzWVu1f0fMQTro6d0zG40b+Wn7ctZ5kSqdGSllbBtYxhOkOWmxEK8vbexx3r9cO7dI5RwPJ5hEawu58/2wX9ee4g5BEmdj3dKKx1kOxhq2ZUyz6w=="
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
