# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `1.6.0`
- **Loader revision (`loader_rev`):** `1797415553`
- **Core revision (`core_rev`):** `1797665230`
- **Config version (`cfg_v` / `cfg_rev`):** `50a28e69f397` / `1797643829` (`72` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 27850 | `4329b126cec62a7c6856ee14a68f751703ed5f8b7de71946f56b0dd99cee913f` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 115825 | `1e8ffe3b512e52290188efe9bf479d7821f6297664069d4ed7767f569bec3602` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 71007 | `f3f5a185ffba35f6d4e9c3c573131eeab78c999e91a32ccfba5c98c20f9308ad` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "1.6.0",
  "loader_rev": 1797415553,
  "loader_sha": "4329b126cec62a7c6856ee14a68f751703ed5f8b7de71946f56b0dd99cee913f",
  "loader_bytes": 27850,
  "loader_sig": "j5nF7xnkPHROW9P6Jx1T4BJP01kVgisivclX5yyr2e26jFyyqFemPasmDx2spcmRmn5Rw1cmy4G9bYZGO+exZlHzUgg2b9baw8qWSbfljpZaZqn220Xr1fMpzdeyN2XTs7/x1Z6ICc3uivQxbAm4tCS8Gxir4ECFk/RlWMCuPdqXK+D38Erl9drkXblkNNwnn9116CTAf3JcUm3fTsnP3h37aPMfNKai2KdE2IqAIOMXsSxdaQKM1sIdmuYwL565iCRHpNuZUASkKGb4MOZfmE8C1hzhbSj2L4EBiAOptlTP+2S2BlUFnmU8ax828eyYQdQSgdgfpfYwwFpNLWi2vg==",
  "core_rev": 1797665230,
  "core_sha": "1e8ffe3b512e52290188efe9bf479d7821f6297664069d4ed7767f569bec3602",
  "core_bytes": 115825,
  "core_sig": "lnDOnoXjRQ/15MEx660pN6A2rb9izVWxcEgJFA+29ihQPpd4xcHRPoKPUDPk2iuAiqX394noQlocerUQZVHu0gH853LKMdMNGLKfAwZ5ukXPUdlIsXG9XJmCOhTUqFriua6PwuEboduNMfhJGkz9SK5py0cJKxkVb82jTACDiephRGNmHfA23XKKpf997R0PJSUj6Wruck4SXDf79RY4AX0/m6iNe/g/hMaf724QcwQGZmlgJr0jRMurR40DUOWQl6jEMU9674JWrO/WG00UsH0UXP8mwClMbsDagrlrBY5aMLH2EKNYplNwaFexRtWk3yyu8wa9n+y3z6Alhpw/gA==",
  "cfg_v": "50a28e69f397",
  "cfg_rev": 1797643829,
  "cfg_sha": "f3f5a185ffba35f6d4e9c3c573131eeab78c999e91a32ccfba5c98c20f9308ad",
  "cfg_adc": 4,
  "cfg_sites": 72,
  "cfg_sig": "RAHysWaM02ixh3OoHVLGtvO1ks7uLlGc4lJjCnWgjFcIBBQnQjgTaD9arIVAlKb10j4YT29YXQ8DeWnsb4ZrB6SCSkRhu0/kQq14FfGSAYJlUwl9vNfZiLrdL5IwTS5iEKYO+sS68krI68M6ec8adz6ajUDfYjlxMh+lKbRg3/DzAp4XrKrFUNo5Ka8t69kxFeyh3hG0i8FGRnEdT5nLpM//i0gAqcD2ly/tcWsij3FD2yNoxmL8BnmiY1uzEzpc5yNitX5Aa61c3D/sra2LeeqIASf2A3fSLiBF8ajBQ1RiacYV4kmP0NeH5uIrw4xiTa2mH1ldCLbrHm7dvCqVZQ==",
  "sig": "fXzS0deLlWFk8UJx/LeG0z3+Sy9batsGzOT8C4UjsGnJtiH1uGevSC1DWu6A4ScbwiCM8Sv3QQnNsRPjijcc36Jg7MlD08uMD84HjOoIw1boGR6XMinuXezvd2y/25U8bt5cFdiGzWpG/D4Gr9jeKmptYPhhRIO6ciAgbmPlrAVO9Uq8oKfpgJfpoeSmv5zXT/CKnt7eSAjCTrknzDSaTlAuxzgr1QK96ibL/vp/hqEhJAbcx55pai4lQdrGcOM3/hvc31JKNTPMijQSz88Wi9Ala49UDeGshuUVa3cg9pMfCIxLQhF+gM8skmJ5Xi50e72CY7Ill/fy8v2eJ6NaBA=="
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
