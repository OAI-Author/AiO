# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `1.0.0` (1.0.0 RC)
- **Loader revision (`loader_rev`):** `1797049936`
- **Core revision (`core_rev`):** `1797049936`
- **Config version (`cfg_v` / `cfg_rev`):** `648c1c97691a` / `1797029957` (`68` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 24179 | `9b62dcf840f09351b7f4ac243b801d00a0aa1c06ca758a9934ebec40dcfa5a4d` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 104832 | `a2e3640a3974d715ac77c4621a9de14c9e380eb5aa3c12fcbf68166e703c59b8` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 65906 | `2026a04814bc6417bdc864d4e1329f023d4c48e90170085301badb6133602aa0` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "1.0.0",
  "loader_rev": 1797049936,
  "loader_sha": "9b62dcf840f09351b7f4ac243b801d00a0aa1c06ca758a9934ebec40dcfa5a4d",
  "loader_bytes": 24179,
  "loader_sig": "p3SBUZ2ekyKpDZ1/bAPpdeFkgFFhnfNXwp9AZ8pCNHccBgomNEYe5RknRzX07uppeb8JK1pqj4WewzYd3XQw54VAC3cfMnFFmJDROHBtRLXt0VlmMfC87COry/FQAVomgcAVJjZZL5anjZhGJ/+sQgBg4snAxBi4EvQd63qvq/XeELZSYU8i90kaa+iNzF394Cn8hcQaYXdDuC/iixHOP/r+QZVYgDtJsNalLs5W1gKn7kceb3CedhjCLzjdmBNy2bVO6IVzQOkoivGr2hzW/tDKeUueM+m6syhEpHeaF3n9nTNrOtRqQj7wZ2Nm7MBcJJS1oJ2w+YdzZtzRoGZH7Q==",
  "core_rev": 1797049936,
  "core_sha": "a2e3640a3974d715ac77c4621a9de14c9e380eb5aa3c12fcbf68166e703c59b8",
  "core_bytes": 104832,
  "core_sig": "R+VXCmSVtjGakf/kuMHOR4WKX99Ym/hb+Z1KyMqrAdTzlZgksQjYykiEsCu1tfLrzztUBooFYs4/Qk/MLtGR0xljw3llDeS9VFQwwGpsRhD77W6v3K1KU9g7Ei5XCb1hfCKKNTy7tT9AUu1MFc2RzIH4U0O0C+h890/EtmAR0wyL52u5KW/O52qLXrNQrMQHpQbOBz/YYpHkU9NT9xDhyn3FORQcOM/l0+Xt9Q0xev2UZG3PKqATaCSagE6KP8HyauvRAairaRv66NROY3NSvVzPrR9HaNkwXZuNkMiClr3JfcMvM6A/DRNgCSEzy+dKKUnKeUZkE4P0aR+fwhS13Q==",
  "cfg_v": "648c1c97691a",
  "cfg_rev": 1797029957,
  "cfg_sha": "2026a04814bc6417bdc864d4e1329f023d4c48e90170085301badb6133602aa0",
  "cfg_adc": 4,
  "cfg_sites": 68,
  "cfg_sig": "EnIhUf9+HE9Npvi8ivbXxh0UC+q82OO7VruRC/jfyL8HofzaJFS2lrBpDVAXqcMr9fICeUkXqwK+AjeRsYsdqdOmOI39RDe9SOKi2FJlw44LcFQV8V6yidjIiJuLKAXfZkTUIobz7huNIg9VebhP459YCOazeH8N6hhptcm9yNNwXZaCnRU0CVbJ1rdgwOMnJzWHHSNdNXfMYR+iIILXdLifokTRHcOERo0ngw8W95kMA7vTiBxgAIUOLmqjNiPNm0RsJMj+zp+eKohRSasUNkFhenKRV4U+ZyFhAXYzHazYgXPk6c3BvcpQWfY0OiDLRK3RZE/dom20iDcZw66sEQ==",
  "sig": "T9iPSMbq8ydTL0mmWJDdvLp+vobQzlZPaBloDfnDvTALqGDrJpnN2W9uKkPZclA2xzxKWf/iZLOI1k3G8NBZfcUVQtnleh4iFnwoH1ds8WHtmSrz7huMxvsis9aT0Oq8A9Jna3jynp3Yod4ZZ8ZHFGFGPNfE5aIs4PyYKUhvgLgjGyGPrqg/oFq4Z9g4m0wNkuIxm3Ub+lKfPIT0bjY9tN4FJTTNeYo43g26a+DoeFhENJ7iTAtXADzOVXJTeLCSVy2QvHUqYvcDAnKFg87GF0p9O3MEGQzgFCyO+MT0LYjsO4Z2Xchx25N2vrpjGa6E2atJCPssXclTnKLbkEIYfQ=="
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
