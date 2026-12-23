# 008: A check of bcrypt hashes made elsewhere

Status: done (2026-12-23)

Waddle's basic auth (its task 011) must accept the bcrypt hashes a Caddy deployment
holds, which `caddy hash-password` and `htpasswd -B` make. The package checks them and
makes none, since bcrypt reads only 72 bytes of a password
([decisions](../docs/decisions.md)), decided 2026-12-23.

## Steps

1. `hash::bcrypt_verify(password, stored)` and `hash::bcrypt_cost(stored)` in
   `bcrypt.goose`: `$2a$`, `$2b$`, and `$2y$` as OpenBSD's `$2b$`; `$2x$` and any other
   form refused; a password over 72 bytes or with a NUL refused; the hash compared with
   `equal`, and the state wiped with `wipe`.
2. `test/bcrypt/`: Openwall's and jBCrypt's vectors, and the strings `bcrypt_cost`
   refuses; `scripts/against_python.py` against libxcrypt's `crypt_rn`.
3. `bcrypt-10`, `bcrypt-12`, and `bcrypt-14` in `bench/`, against libxcrypt, measured
   on the Ryzen 7 5800X3D.
4. The README, `AGENTS.md`, and the docs.

## Acceptance criteria

- [x] Openwall's and jBCrypt's vectors pass at `-O0` and `-O2`, but jBCrypt's at cost
      12, left out for their time
- [x] `bcrypt_cost` and `bcrypt_verify` refuse malformed strings without deriving
      anything
- [x] `bcrypt_verify` agrees with libxcrypt on random passwords and salts
- [x] The time at cost 10, 12, and 14 measured and recorded in `docs/results.md`
- [x] The decision recorded, with the second exception to indexing memory on secret
      data; `scripts/test.sh` passes on Linux in WSL2
