# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `1.4.0`
- **Loader revision (`loader_rev`):** `1797415553`
- **Core revision (`core_rev`):** `1797562386`
- **Config version (`cfg_v` / `cfg_rev`):** `96c37e9ba665` / `1797442522` (`72` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 27453 | `bb8a2164c7cd533318e5a90928c24937353aad0454d4453eadcfc4023d5e0131` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 115383 | `3ac4f9052251bed262be567058c55799816acab52d710d2035915ebe7a27338c` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 70620 | `1399fd7d1d6e9bc3ba292ea2c7675f0b36fd83940b76254da01037d90d61ead4` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "1.4.0",
  "loader_rev": 1797415553,
  "loader_sha": "bb8a2164c7cd533318e5a90928c24937353aad0454d4453eadcfc4023d5e0131",
  "loader_bytes": 27453,
  "loader_sig": "a4Mc1fDXuXrU0UXlfSbZk4OalYycPfQ68763AjkbXRJCDeFhiXdnw5H11s0LtgD83/CoLxVUgUePG36nmS/Mv2P1jNkRO/0Wr1KsrXz9MyYvXfyiZM38QXURTFxo3mEjs9WNocehidGcfhfGHUKA9T4rPG2A/YjtR+68vMAUXkBIH6u2W9JUO2ou2scWLd8i0F/RaZTNEga3qcEDbnn8+RdijPIJyckWinchWRj/iz0IYoORcwMDO2HRKooTle5RG2R7Z05Rfa+YOrPIp6cFLH5zAB5pY0i+IjO8HUMv4buNm4+O9hVuxBbUjd2mzpCvpmkgvTxGELnDVXV8pLnXVw==",
  "core_rev": 1797562386,
  "core_sha": "3ac4f9052251bed262be567058c55799816acab52d710d2035915ebe7a27338c",
  "core_bytes": 115383,
  "core_sig": "dPxvByUUJTemew+zHml6IQ2OZnor9E/vTt+VygMMqzWZmAd5FcdLs+Ji7SWHhd5EajaqTLuzKnVdVSiNzQjGGvMp7uPZwJ8Aj76KJ2M4EA9Mwfd9D+04UN348NiwICDL7Z57z6RBPs+7LAy3rqsZnFlgEksUOSr0jTyh/0SvhEypa0Fp2XQ8OjyDEUkBgGNU/h/tH7sDk84duNUApEmkybQMQFDeUnc366TrUPQBncoK0fUhXQVffNEeSHb6KCNcf28k556rekpkzvO889Ekz+U1Ao2upep+YOoN5IF8A7TJOOuohiRGO/amYjXOmZbxDY89dMJNIGYK4ZycIcsFXA==",
  "cfg_v": "96c37e9ba665",
  "cfg_rev": 1797442522,
  "cfg_sha": "1399fd7d1d6e9bc3ba292ea2c7675f0b36fd83940b76254da01037d90d61ead4",
  "cfg_adc": 4,
  "cfg_sites": 72,
  "cfg_sig": "SARAgSM8CvPAugoUahw8CDpiGiIsqL2xu6a3TfqMavNFZcoWrZkrYOheeQppXLHbQZpECHkLQCcq7C57oHr9GeW559w+t5EfcWMituJj3373PM9zyW18ROICYfBXSb0N52KN3ZXh3gO3X034FWCk1wcnWWWHLBhlb7yBk1KVctflRGy15DnmfnxY7cmQ2KAt0zotGcMpuOtXoXjJoDgiIk7zsbZSDWsOlb1FNpzE19lrYIcSREMQS2ysyoh0KOMIvuvj9MeeUFg/QgML3RZGhXOXfGIHDEI5B3sAkw7b8mFwFxx+ZHHrKdN9o14GebVfF7yFD34Eo+lzlKC+mMuq/w==",
  "sig": "UIK9mdYZmW/KDnTEo7v+m8zjXdXqrvXk2jUGTI3sqOtdnICsROsQfLi/C7sM+bxVg834nhVkVQXMVsOvOW1DTCapE9q5aKdhJehMiTqNIh0KteKVxgTx6PmOVhtUfag+7WzSoKu4BsRa/jMNYGtZQ2SIGAeXZAmUWJITyRAt84GmPRkoDYdre3UifYGoWd4b8m8u+OQOs4Tr+50f6OyfVd6Wx9adovlbTUhQP6uxAmnowVAf2sWoAKfHUXa9HjHbA/Poq8jaOv6boSyvhlpFjk1Y71SVXfXCkxLL19gRXfnxn+WBkgOr5oaM3RhD55FWXXR9/db22lvBARJF+SKs/g=="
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
