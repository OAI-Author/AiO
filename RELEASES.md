# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `2.3.0`
- **Loader revision (`loader_rev`):** `1798111339`
- **Core revision (`core_rev`):** `1798171416`
- **Config version (`cfg_v` / `cfg_rev`):** `946c9d7854c8` / `1798171344` (`79` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 28532 | `4b4ce2f59a01b42e60104ac6aa0712676eaa083b2aa7d5da128c7a3ec5cee86f` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 142820 | `8d790bbea50689b5cadf4671c187fd10ea3fa855bd25bb74351ea5cd6d1a05c2` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 76167 | `e5ae33dc0fd6a6a0d4996ceb5676d20b2984ce80f7862c2cb4faff402cac4e40` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "2.3.0",
  "loader_rev": 1798111339,
  "loader_sha": "4b4ce2f59a01b42e60104ac6aa0712676eaa083b2aa7d5da128c7a3ec5cee86f",
  "loader_bytes": 28532,
  "loader_sig": "XbVPWgOFJ9ffy7F/lViI8uTgeKL4yZi21qhMk6SHOmQdEfJ6DaPKq/2Sg2PNc8rEmFul3cyttOCQdPBIL0vRgbMkMLB+9qY51ljxvrEUJVGDJx7srnYA+hPjTzParfRIbYwUGnsCJ17syRbpD62N/85qN+96Li47eAyrBNcr71mlT+95wp9OULVaPT/7GF07JoEfvc0xpMSenwdxbY2KYZYhGjSuum9S++q77zoMdtRa+RsWqeZYbLIWEMl0ITUJyvGX+ExuVAXRffkhopy6R44qkQo579WsrlqQHb0XwvhAp9v6E8zXAhSDNvIdIZn+bP56hUOnPCaGAmYlL27yMg==",
  "core_rev": 1798171416,
  "core_sha": "8d790bbea50689b5cadf4671c187fd10ea3fa855bd25bb74351ea5cd6d1a05c2",
  "core_bytes": 142820,
  "core_sig": "VkUy33yf6r9Fu3k2uJxxPx1cQbU/kXt9578Z82ujE7W6syIM1d1DpmQ/TMjbjz1Y8HT5OAviNgN99FLZKFHOgmyA8L4ke2nhnbsvmiuErG/TyqFrsR2ri2ObrrKRaicGNior0bznDPPlSH7fU17MSkeOxVcbwNwYNgTST6DBwD6PWdno+LgPvPf7C5TQo1zgqcKfeB2Rs9Ul2HA6ERezjkUAIW9yetVrHTy0fTgOCfU5R0Z7vw5f8CWzbsXcP8bTjxXsIcplcFQvVht1BEsReZ9DtcNicS0r7NSaGf0EY1Vm3L66p9A/Ma6esY08IfAdBNvFblyWl9YbyobAxLAq5Q==",
  "cfg_v": "946c9d7854c8",
  "cfg_rev": 1798171344,
  "cfg_sha": "e5ae33dc0fd6a6a0d4996ceb5676d20b2984ce80f7862c2cb4faff402cac4e40",
  "cfg_adc": 4,
  "cfg_sites": 79,
  "cfg_sig": "sFsqMw2Y43eYJgopMLu//nFW4FeH8nMq3wI+w3vh/d3O1StnegPTM+4I0zkoJel3dV1NN9Ys9VQCrSzH96i2/FiAPn3ClC+n+tsApzmJ1Ci80nSYbr6D7o+1UmWMrS/7OT3sSdSUUIM4jUZaV5VmOzfv90f8dCjkm9+EIkKJmAPjiBGdcSeGL3akVngfSotyrXdLByXx/tVjsVD1gOKgvlMEWep+aVXVNhDQXrNWjP6i92VNwEJmc0sVb4vNqMkHjtmQVOD6xtxe/8RYRF5xMvQgkdl3bLEbSrVQmK3NmWqw4RqcG50feFLigJLU1CWOWUuqW9pH+zH7chmNLSi3wQ==",
  "sig": "ZKrqcYBwknsg9gfcVWXul3aRZPejBrzD8JFhcz10diaczeox77C1vK1btqRK5M09ikz6nWMta1PruKJuz1unygJe7KRdODVp+12VBCAlnqmXavK7esmZgvA7QArfMP6THL1aOyUl3516A5OKAMTKIOmaFQqjaJKrowLzWbQfmua6wdzMybub7AFUZ8ORs0Piznf3OlzPRTYLFnYRyQ8EXTO7iDgAoEXMEXUBZdZvAu4gviaO17jtZItVE8u74GkQ16BGSxvUlTWEH0kukiWvYI4mDTqWbNUcGqomRgYbKKKC1OQ0wTwXDe6SUdy6mfY71W1SKLn4Tx+bnMsU7EO75Q=="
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
