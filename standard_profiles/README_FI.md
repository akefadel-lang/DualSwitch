# DualSwitch CPU-standardin profiilit

DualSwitch CPU-standardissa on kaksi virallista profiilia:

- `portable_scalar`: arkkitehtuuririippumaton oikeellisuus- ja fallback-baseline.
  Sen tuloksia ei saa esittää CPU-standardin varsinaisena suorituskykylupauksena.
- `cpu_accelerated`: virallinen CPU-suorituskykyprofiili. Se käyttää turvallista
  runtime-dispatchia järjestyksessä Batch32 → Batch16 → SHA-NI single → scalar.
  AES-GCM käyttää VAES/VPCLMUL MB16 -polkua, kun tarkka käskykoe sallii sen,
  muuten OpenSSL EVP -fallbackia.

Molemmissa profiileissa seuraavat ovat lukittuja invariantteja:

- täsmälleen 338 tavun wire-formaatti
- commitment sekä itsenäiset HMAC A ja HMAC B
- AES-256-GCM/AAD ja replay-commit vasta autentikoinnin jälkeen
- transport-riippumattomuus
- C/Python/Go/Rust 4×4 byte-for-byte -interop, 16/16 strict

`cpu_accelerated`-gateway vaatii lisäksi:

- immutable session ownership
- lockless worker-per-core Batch32-polun
- CPU-affinityn ja NUMA/domain-routingin
- predictive admissionin
- rajatun overflow-lanen ja FIFO-järjestyksen säilyttävän reinjectin
- passiivisen host-health-observerin
- pitkän sustained-ajon p20-hyväksyntäluvun

Tarkistus:

```sh
python3 tools/validate_cpu_standard_profiles.py standard_profiles
```
