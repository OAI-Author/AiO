# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `1.6.2`
- **Loader revision (`loader_rev`):** `1797415553`
- **Core revision (`core_rev`):** `1797665230`
- **Config version (`cfg_v` / `cfg_rev`):** `50399d204c5e` / `1797815082` (`74` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 27850 | `cc8e064de52c1151d60abaaa0328fa49e1d7fd60519e54e0e676a1e3ca539f50` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 115825 | `33a8e753fc17754e99b0ca24ac928d361d492f9777fb2c1d3e958b33a14c1a6e` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 72625 | `49ef8a7f75d0ae64fb8bd379b7a9b8c84fd2c97dc596967b72e6a1ea30105e95` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "1.6.2",
  "loader_rev": 1797415553,
  "loader_sha": "cc8e064de52c1151d60abaaa0328fa49e1d7fd60519e54e0e676a1e3ca539f50",
  "loader_bytes": 27850,
  "loader_sig": "Fq7CGYjTPKZLDflo+1+LSWiwYCnEgaKmXNPvRv12gQT1XZ0CuLnqKHU6P3LaopE5m09FsH0W9xAo3zjuJ6hVlUrvgBIUepOkKf1xhFBto0TFfT+95mTaV56mLpZHnKxEJxYZLbSiX+ZUKnnibyDYD4gXl1Wp72/i+8ye2FpfUcKamPTLYOL+gvYwv5/oiD9+beu06740jwqUFXDm/eBG+cpJ6kkOrhltOyhj5PsTIAPu0mq40O+sF/NQJR1A/S7pmPngUU7RmelWBlsRftAZStDk748nCwS+yhAS32TxBAzAOXUZ7H9U6T7VOf4ytdMI4xHJv9I+8KmXh+f9RRdILg==",
  "core_rev": 1797665230,
  "core_sha": "33a8e753fc17754e99b0ca24ac928d361d492f9777fb2c1d3e958b33a14c1a6e",
  "core_bytes": 115825,
  "core_sig": "d3wTy1fYwbuYNs+E3XcHmZG/0oSR67F/IZoUQ1KE5u9Lvg1CgMU6UHmYkfvF8BVTJ2dgwEA+yYe3sFBOpc01AsOKuK9K3QW7Ejqxe5hmzikcvx1igtDtrFBlYV5Lyb9GbGf0ZYwa1d3GCz28/MBTbAeywlCg3bZqUdfxd6+33hhi0iqiU3AtORZ9+VFLxIJSYleUiP6AAlHJ01/99duCixyGhnjlwSgwbhSRwjVSOYRDldQNeKh5L/6iTLT16xGasPOY+Yr56and7SYMKwNW21UvQoSX5+0bLV3ecHTnRzLC/AqhPYPIr1QAJs/bX2TlEAnLdD7E72lYqQvpCYlFpw==",
  "cfg_v": "50399d204c5e",
  "cfg_rev": 1797815082,
  "cfg_sha": "49ef8a7f75d0ae64fb8bd379b7a9b8c84fd2c97dc596967b72e6a1ea30105e95",
  "cfg_adc": 4,
  "cfg_sites": 74,
  "cfg_sig": "GV5SWpJ5BfuL4cSg1F4nQwJfHn1JG5wBGYbAoYGjl6iV0os4L+0ZJNsQcyWYrzRxVhDIez/XnwXJFkoOTd2T5VkqJB9o91rL3zRDwTSyeYnfIkycNe9rkkERPj2NQkt+YmNIOUDZbDdbJALBTbUusQZjiDgvLJr5BKciE2+lAm0eqKGSFeONrTFI36+iYDjW77vlgoCbQA5LAo5Gi1HdjZEXbSS7xixRJstevSC+Lb8YuwqpMDB6/3RtSPsF4rOtSWgD90HqTNiuImfn1LKNgPiNVtlHpCjz0lLFlZgsAXh2v878Da+Sy5Vg8HSYpDqzh6XahTeXUAWW7C2VaTAVAA==",
  "sig": "KB23QKJFCZa/M4EmJaGdJaxA6TSRtuxirGdIEsb8myrtsFjeyPsPXZNBWjmBIgKXsd+eKdUJr/7I/rslzZyQafjuN1O6cFEPMcENjIWMwUMD2taVops+G84IX4yb40qP+AqEJMGJgTTbFO8hVGoT979vFFBKOA5Lx6fjV8YqjOh5tHB/pv9/Uu4PbLmudA7hRurHCdQbIF2Q4IdmqMX3FQu7Ynp6IuDZCLk89DH6vS9yaTkYtkihWualZMbaVLdRdBN5TIXswJPecZ7dHImcdydeQRvB7iwSHsBqvVY9qNUrYtoK1ZH6wKv6IDAeu8PKNAOv2ieVpw5fS10aZgCLGg=="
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
