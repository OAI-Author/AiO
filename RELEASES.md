# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `1.5.0`
- **Loader revision (`loader_rev`):** `1797415553`
- **Core revision (`core_rev`):** `1797644946`
- **Config version (`cfg_v` / `cfg_rev`):** `50a28e69f397` / `1797643829` (`72` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 27766 | `7d5eebecc8572cc1b86565dd83e63d8f9134ff32f363333115c282a3d6ee881e` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 115740 | `b7d2f6945b18a742f37b287e1103533296e072626393e48c7b17602496cc965d` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 71007 | `f3f5a185ffba35f6d4e9c3c573131eeab78c999e91a32ccfba5c98c20f9308ad` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "1.5.0",
  "loader_rev": 1797415553,
  "loader_sha": "7d5eebecc8572cc1b86565dd83e63d8f9134ff32f363333115c282a3d6ee881e",
  "loader_bytes": 27766,
  "loader_sig": "kYqhwKfZXj9r2wcZbwzri4veJuIaeuPN58vgXC1LZ0BQyZM3k4IRNeNVOwGgXkCNjtKml+Kdwooxh48vKCdFeDFYJ3TjUac6r+LeANxz7YZXpjIZmPOF7DaFQW/kh4r33lUU8wmKlCnYXMP7ucrPqES8WRAy5WqO1qWqFXzuTO6VEYAQMS62DzQxKtnlljCQBZMWXwrl7nLFGxX5du6Iz7KCxGVe8FbQl5rAXatA0DAAKJd5y6bYS0enXzYco2XDTtRqg1tvXW3qChRV8IJrqx+DYsMKTXctbphg8XbfBrMI+P8WJ1xhzY3FePhxhGDmtFvGvy1Bge5RnvJd/MeMCQ==",
  "core_rev": 1797644946,
  "core_sha": "b7d2f6945b18a742f37b287e1103533296e072626393e48c7b17602496cc965d",
  "core_bytes": 115740,
  "core_sig": "A0p/aEj4HwcpQImi2JVjSuLCluQYy+mhUIQaKp5F9Xd4mPMGTftdr2GuHwaRO2XB698lnQMXSAOS/yWZV5280iWQ4UHon4xuD5UWl1Ix6oAor73omHL+clb0tRpCETNo4vZeCywVf9ZIRNM+PUrJsBb2ub4ksTMnicwFb+cpks/EpFdOFNaT7CCVqk4qkm2mrgS5YqCXIGMi6wGrJrsNzUA1mXUopay+KoMLsdvm9kx0dxcG9/7Wzj3fH76I83SZrO7Xi3s2haOLTp0/lo74UwrKNnNhf7n60okDHtmRYg5d1V076cozFs6k9xqDYAkzodHoifzuCEXAsEo6MzycSw==",
  "cfg_v": "50a28e69f397",
  "cfg_rev": 1797643829,
  "cfg_sha": "f3f5a185ffba35f6d4e9c3c573131eeab78c999e91a32ccfba5c98c20f9308ad",
  "cfg_adc": 4,
  "cfg_sites": 72,
  "cfg_sig": "RAHysWaM02ixh3OoHVLGtvO1ks7uLlGc4lJjCnWgjFcIBBQnQjgTaD9arIVAlKb10j4YT29YXQ8DeWnsb4ZrB6SCSkRhu0/kQq14FfGSAYJlUwl9vNfZiLrdL5IwTS5iEKYO+sS68krI68M6ec8adz6ajUDfYjlxMh+lKbRg3/DzAp4XrKrFUNo5Ka8t69kxFeyh3hG0i8FGRnEdT5nLpM//i0gAqcD2ly/tcWsij3FD2yNoxmL8BnmiY1uzEzpc5yNitX5Aa61c3D/sra2LeeqIASf2A3fSLiBF8ajBQ1RiacYV4kmP0NeH5uIrw4xiTa2mH1ldCLbrHm7dvCqVZQ==",
  "sig": "aa9YZO2TUn5wBo4AFLHqnazc1cHv9Fi8ZSa3LUYAWXeP2aRmnniNtbVNnoqb1fy7FZ6r8x3bOchNr1UyaXTUpQbSmGD8FGL7tsNq/zLFbIDfSj/zT7LhdLvl2kVLDLV+kkGLv5K11AARqomlb/+IH9fUfc6N/Oi7158jvVCwQ7Emta7MRUK6UjZ5ZMmd27ror7vTYW2gOS6EhowbU3ALnF2ECQ7kQSYoyxnVvuSo4dqY75ZCqxMhyL4CQ07qCG1PKjxEjCgFGufY9uO4rRyA/en3HnnTSYedTJotTkxMQk4jskHWy5wm1+v2ePDEOTs5ihln7gX/mL1fMcFzPEwKLA=="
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
