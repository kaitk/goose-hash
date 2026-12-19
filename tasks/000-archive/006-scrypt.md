# 006: scrypt, and a password's hash as a PHC string

Status: done (2026-12-20)

An application on Plod needs to store passwords, and has scrypt hashes to import
(Plod's task 067). PBKDF2 costs a GPU almost no memory per guess; scrypt (RFC 7914)
costs it the table. scrypt is PBKDF2-HMAC-SHA-256, which the package has, around the
Salsa20/8 core, so it belongs here rather than in each application
([decisions](../docs/decisions.md)), decided 2026-12-20.

## Steps

1. `hash::scrypt(out, password, salt, n, r, p)` in `scrypt.goose`, from RFC 7914 §3
   to §6, aborting on parameters §2 doesn't allow.
2. `hash::scrypt_hash(out, password, ln = 16, r = 8, p = 2)`, which appends
   `$scrypt$ln=16,r=8,p=2$<salt>$<key>` with a random 16-byte salt and a 32-byte key,
   and `hash::scrypt_verify(password, phc) -> bool`, which bounds what the string asks
   for before deriving, and compares with `equal`.
3. `test/scrypt/`: RFC 7914's vectors from §8 to §12, PHC strings accepted and
   refused, and the abort; scrypt in `scripts/against_python.py` against
   `hashlib.scrypt`.
4. A `scrypt-16` case in `bench/`, against `EVP_PBE_scrypt`, measured on the M1 Pro.
5. The README, `AGENTS.md`, and the docs.

## Acceptance criteria

- [x] RFC 7914's vectors pass at `-O0` and `-O2`, on both rounds, but §12's fourth,
      which needs 1 GiB and is left out
- [x] `scrypt_verify` refuses malformed strings and parameters past its limits
      without deriving a key
- [x] scrypt matches `hashlib.scrypt` on random inputs
- [x] The default's time measured and recorded in `docs/results.md`
- [x] The decision recorded, with the exception it makes to indexing memory on
      secret data; `scripts/test.sh` passes on macOS on arm64
