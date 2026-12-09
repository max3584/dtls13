# NIST ACVP vectors (ML-KEM-768)

Source: NIST ACVP-Server, <https://github.com/usnistgov/ACVP-Server>,
`gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json`
(branch `master`, downloaded on 2026-12-09; the file header in each vector
file records the vsId and revision). Only the ML-KEM-768 groups were kept:

| File | Function | Use |
|---|---|---|
| `mlkem768_encap.txt` | `encapsulation` (AFT) | The decapsulation key holds `ek` and decapsulates `c` to `k` |
| `mlkem768_decap.txt` | `decapsulation` (VAL) | Valid and modified ciphertexts (implicit rejection) |
| `mlkem768_ek_check.txt` | `encapsulationKeyCheck` (VAL) | The FIPS 203 §7.2 modulus check |
| `mlkem768_dk_check.txt` | `decapsulationKeyCheck` (VAL) | The FIPS 203 §7.3 hash check (recorded, not required) |

Licence: the ACVP-Server README states that "the software developed by NIST
employees is not subject to copyright protection within the United States";
the vectors are such a work.
