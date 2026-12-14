# Releases & Reproducible Builds

Every plugin release distributed through `worker2` (`/plugin/*`) is built from the exact open client files in this repository (`aio.py`, `__aio/core.py`, `Config.aio`) and signed with the maintainer's RSA-2048 private key.

## Current Release

- **Plugin version (`pv`):** `1.2.0`
- **Loader revision (`loader_rev`):** `1797049936`
- **Core revision (`core_rev`):** `1797230700`
- **Config version (`cfg_v` / `cfg_rev`):** `0718d0eba158` / `1797080074` (`71` sites)

| File | Bytes | SHA-256 | Signature |
| --- | ---: | --- | --- |
| `aio.py` | 24179 | `a255bb40c85cb9526fcdcf38faec990803384471ac902b0fe9a55f88897fa89d` | `aio.py.sig` / `manifest.json:loader_sig` |
| `__aio/core.py` | 115049 | `4a2dc25efae442cb9dd5ae68839feccdba2633b4a23eb750bed1ab4a25263696` | `__aio/core.py.sig` / `manifest.json:core_sig` |
| `Config.aio` | 69227 | `8ec6df07fa56fdee1f29d22dcb786ef00a4a026b4da10a0afc03e91b3cd50518` | `__aio/Config.aio.sig` / `manifest.json:cfg_sig` |

## Manifest (`GET /plugin/manifest.json`)

```json
{
  "format": "aio-pkg/1",
  "pv": "1.2.0",
  "loader_rev": 1797049936,
  "loader_sha": "a255bb40c85cb9526fcdcf38faec990803384471ac902b0fe9a55f88897fa89d",
  "loader_bytes": 24179,
  "loader_sig": "eNOLbBOygmOQ3am0JP3soVjQZ590EQhOgsB0EhxAAEltuisgtOHrYOIdHHEdWq2z2wthOFinPURb1QH2JuwT6vwOjdThryyd9odtTkxK4N4IPBJ06zSckw8eryN+t572s4KJyUup60EIxRpkdv3Xe4MRZDj3fzyHG+grOBinWA0UeR2zR6Yan6mWckvnWJzl959bacgu1xXO6Rq1YWpKgql7LoIqUqrlS52d8RX+1k2nvtmLvt8Kq1MXFjZZftZNlMUZH3WXolfQ2SKqj+NiUfNFOMQ9V4ysTHsQR7LxnHh/BeVsaKL+rXR4ehS5Y7talyF30G3esglxFpy/OILNcg==",
  "core_rev": 1797230700,
  "core_sha": "4a2dc25efae442cb9dd5ae68839feccdba2633b4a23eb750bed1ab4a25263696",
  "core_bytes": 115049,
  "core_sig": "dFam3AixSD+mMUnGmS69DOIUXgw/DVY47qS64VFFPdXCrHxVFUHYBpkK1zk+UFcJHl5E1SGiCGSzTjGZWEv5n3z7Tu2JDqIOiLUNXnq2N24um2dUJdIMcIJ1gdXAJYca1eMSmVz+RiMcnyjggJBo1HxeUGX3IL7HvlywsezXSFRd/nfTwZ/lJHgJHIjKdEa7EyQXri8SWdLKyqInDkHPG62HaK40tpppMrmAvQ6qPjsEiQIqcZ3vkobW61yAxjEeNTxjVV43Jpjzx5qib+ZVe8lOBSobv/jSjMCF06oZNh4C5x56ZhqJN6L+/Bn0+1+z8IRqBhobYpQhLygbppp0ug==",
  "cfg_v": "0718d0eba158",
  "cfg_rev": 1797080074,
  "cfg_sha": "8ec6df07fa56fdee1f29d22dcb786ef00a4a026b4da10a0afc03e91b3cd50518",
  "cfg_adc": 4,
  "cfg_sites": 71,
  "cfg_sig": "oe8shm521fYAyaXqwgDKmab4oh0iHVwl552TG8JjpfwsZYvmJbzmQSQ1GweXMsXY31osyhxKPvug9CkDHxxrm8bAosllyy4Got8t9DPoCBILfSCKBJ0AdZ2lBLNQF4eHal+++0yNrIOuVb7JN8ELKzYd67rygA9ksXE6gtO60tunY1wufOb9PqQCQGkCHMaGBu+ig0E5xEbho7XXerbHa7OxXeFT12ab+6n2urao2sptLJGmOAx6AOAF7udqygkkyf6OSamzdgxR7C2BHSiLaBrWNG938MSijlQvo0mAN3WNI2IQs8kev30UWOUNbCSOcbNY94+Bh3LnfQERNe+wxQ==",
  "sig": "RTlHy5Zo8Nfmm1xVneSzM6X7r0sXkYAkaketnKaQtEFsb9b2XRsUHgqhlA3zsI/Qd0Wmq3+1Erh8lAbInVFqoe2vrLrSAxbSGX4aIIzQhuwkujWqa8QiTQus8ZuHGEk2FHxT3RvUvpX+aJuMOMqjP5/ypXUZSgU9QUFdLeuLvpJDGUuDNB0p4b0QCxV1tLXFmUTN9Q0P5NmYhshRYtc60WIjRLD2pZwViY39zWDPBPyQN0kj4AM5nYkS28x5IfuGwenud2gyTrOJbWk/hyq4M5CsZWFP6nIU+jah6HEOuGJeHlyzAPDdhxc9k5jEaKGRh/jtLfYOdjukNKShO5adpA=="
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
