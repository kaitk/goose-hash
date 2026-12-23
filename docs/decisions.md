# Decisions

The record of goose-hash's design decisions, for contributors and agents: each dated,
with its reason and the trade-off that matters.

## Settled

- **A package of its own, in Goose (2026-10-19).** WebSocket's handshake needs SHA-1,
  goose-postgres's SCRAM-SHA-256 login needs SHA-256, HMAC, and PBKDF2, and a JWT
  verifier needs HMAC-SHA-256. Goose's stdlib has none of them (checked at `v2026.2`
  and master `dcc2747`, 2026-10-19: only `hash` and `hash_combine`, for dictionaries).
  Rejected: taking them from OpenSSL through goose-tls, which would make every
  WebSocket server and Postgres client link OpenSSL and need CMake, what goose-tls is a
  package of its own to avoid; and a copy in each package, which would test the same
  security code three times. A hash is bounded, table-driven byte work, the kind Goose
  is measured on, as goose-compress's CRC-32, Adler-32, and XXH64 are.
- **Hashes and MACs only (2026-10-19).** Ciphers, signatures, and key generation stay
  in OpenSSL, through goose-tls, so the package never becomes a cryptography library
  of its own.
- **Benchmarked against the installed OpenSSL (2026-10-19).** `bench/ref.c` links the
  machine's OpenSSL, 3 or later, and `bench/run.sh` runs its `openssl speed`, the
  reference task 001 names; each result records the version. Rejected: building
  OpenSSL at a pinned tag, as goose-compress builds its libraries, which takes minutes
  and Perl on each machine, for code whose speed comes mostly from the CPU's SHA
  instructions. The trade-off: two machines' results may name
  different OpenSSL versions.
- **The CPU's SHA instructions, in C for now (2026-10-19).** This replaces "Goose, with
  no C" for one purpose: the package may carry C for what Goose can't express yet,
  the CPU's SHA instructions. `shim/sha.c` holds SHA-1's and SHA-256's compression
  functions on ARMv8's SHA instructions and x86-64's SHA-NI, and `hash.build` compiles
  it with the program, as goose-sqlite's and goose-tls's sidecars do. Goose keeps its
  portable rounds as the fallback where the CPU lacks the instructions, and they stay
  tested. Reason: the instructions are most of the gap to OpenSSL, 8 times on SHA-256
  of 1 MB and 4 times on SCRAM's PBKDF2 ([results](results.md)), and goose-http's
  WebSocket and goose-postgres's SCRAM login shouldn't wait for Goose's stdlib to
  offer them (task 003). The C goes away when Goose's stdlib has SHA on the
  instructions, and serves as task 003's prototype meanwhile. Rejected: waiting for
  Goose, which leaves the package 4 to 8 times slower than OpenSSL for an unknown
  time; and taking SHA from OpenSSL through goose-tls, rejected above. The trade-off:
  a program that imports the package now needs a C compiler for its C, which
  `goose build` needs anyway, and the C is the package's to keep correct on each CPU.
- **The SHA instructions' C in the program's own C (2026-12-11).** `shim/sha.h`
  holds the compression functions, and `hash.build` lists it in `c_headers`, so
  `goose build` compiles them as static functions into the program's C and the C
  compiler inlines them into the Goose code that calls them. `shim/sha.c` includes
  the same header once more as external functions, for the library `goose run`
  loads: TinyCC, which compiles a program run in process, has no intrinsics, so
  there the header defines nothing. Reason: through a separately compiled object,
  each call is opaque to the compiler, which then keeps the caller's state in memory
  around it; inlined, PBKDF2-HMAC-SHA-256 at 4,096 iterations runs 19% faster on an
  M1 Pro, and 60- and 64-byte hashes 2 to 4%
  ([measurements](results-history.md#the-sha-instructions-inlined-against-9479dac)).
  goose-crypto's `bignum/src/cpu.h` and `cpu.c` take the same shape. Rejected:
  keeping the object file, which leaves that time on every login. The trade-off: the
  header shares the program's C, so all its names start with `gh_` or `GH_` and it
  declares the one Windows function it calls instead of including `windows.h`; and
  a native build still compiles and links `shim/sha.c`, whose copy it doesn't call.
- **The OS's secure random source, in C for now (2026-10-19).** This extends the C
  allowance above to a second purpose that Goose can't reach on every platform: the
  OS's cryptographically secure random bytes. `hash::random_bytes(out)` fills a slice
  through `shim/random.c`: `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` on
  Windows, linked through `hash.build`'s `c_libs_windows`, and `getentropy` elsewhere,
  256 bytes a call. Reason: goose-postgres's SCRAM-SHA-256 login needs a client nonce that can't be
  predicted, and Goose's `random_seed()` is for seeding `rng`, not for secrets. At
  `v2026.2` (`3ee3871`) and on master at `4c58784`, the runtime's `gs_os_random_u64`
  reads 8 bytes from `/dev/urandom` on POSIX, and on Windows, or where that file can't
  be read, returns a mix of the clocks, the process id, and an address. If the OS's
  source fails, `random_bytes` aborts the program, as `pbkdf2_sha256` does on a count
  below 1, rather than return an error: no caller can do anything safe with fewer or
  weaker bytes, and the sources it uses don't fail on a supported OS once it has
  booted.
  Random bytes are a primitive that nonces and keys are taken from, not the key
  generation that "Hashes and MACs only" leaves to OpenSSL. The C goes away when
  Goose's stdlib has secure random bytes that follow the next decision (task 007).
  Rejected: `random_seed()`, which is weak on Windows; reading `/dev/urandom` from
  Goose, which has no Windows equivalent; and leaving each caller to bring its own C.
  The trade-off: one more C file for the package to keep correct on each OS, and
  `bcrypt.lib` linked into every Windows program that imports the package.
- **No `/dev/urandom` fallback; Linux 3.17 or later (2026-10-19).** This replaces the
  part of the decision above that read `/dev/urandom` where `getentropy` fails with
  `ENOSYS`, on a Linux kernel before 3.17, which lacks `getrandom`. `ENOSYS` now fails
  like any other error, and `random_bytes` aborts. Reason: early in boot,
  `/dev/urandom` can return bytes from a pool not yet seeded, without saying so, where
  `getrandom` blocks until it is seeded (a security review, 2026-10-19). So
  `random_bytes` needs Linux 3.17 or later, with glibc 2.25 or musl 1.1.20 or later
  for `getentropy`. Rejected: keeping the fallback and polling `/dev/random` first to
  wait for the seed, which is more C, for kernels long out of support. The trade-off:
  a program that calls `random_bytes` on a kernel before 3.17 aborts.
  It holds against the stdlib too: `random_bytes` in `v2026.6` reads `/dev/urandom`
  where `getentropy` fails, and returns `true` if that gives enough bytes, so
  `shim/random.c` stays until a pinned release's fails instead (2026-12-20).

- **scrypt for stored passwords, as a PHC string (2026-12-20).** An application on
  Plod needs a password hash that costs a GPU memory as well as time, and existing
  hashes to import are scrypt. scrypt (RFC 7914) is PBKDF2-HMAC-SHA-256, which the
  package has, around Salsa20/8 and a table, so it adds about 200 lines of Goose.
  `scrypt_hash` writes `$scrypt$ln=16,r=8,p=2$<salt>$<key>` with a 16-byte random
  salt and a 32-byte key, and `scrypt_verify` reads that form back. The defaults are
  among OWASP's scrypt settings. Before deriving anything, `scrypt_verify` refuses a
  string asking for a table over 256 MiB (128 × r × N bytes), blocks and scratch over
  16 MiB (128 × r × (p + 2) bytes), or over 1 GiB of table passes, so one call holds
  at most 272 MiB and runs a few seconds whatever a damaged or hostile database
  holds. The table limit admits `ln=18,r=8,p=1`, which hashes made elsewhere use. The
  bound is per call: a server must limit how many verifications run at once. It also
  refuses a string longer than its grammar allows, 218 bytes, before splitting it,
  and an empty salt, as the PHC format requires. This changes "Nothing branches or indexes memory on secret data"
  for scrypt alone: ROMix reads its table at an index taken from data that depends on
  the password, which is how scrypt is memory hard. A process sharing the CPU's
  caches might learn something of that pattern; an attacker who already runs code
  beside the server is outside what a password hash can defend. Rejected: Argon2id,
  OWASP's first choice and free of that pattern in its first pass, which needs
  BLAKE2b and several times the code, with no user yet; bcrypt, which cuts a password
  at 72 bytes, for new hashes (a check of hashes made elsewhere came later, below);
  PBKDF2 alone, which needs almost no memory. The trade-off: a hash takes 64 MiB and about a quarter of a second of one
  core ([results](results.md#scrypt-at-n--216-r--8-p--2)), which a server must
  schedule, one hash at a time per core it gives them.

- **Wiping scrypt's buffers, in C (2026-12-20).** This extends the C allowance to a
  third purpose: `hash::wipe` zeroes a `u8[:]` or `u32[:]` slice through
  `shim/wipe.c`, a `memset` in a function that isn't inlined, followed by an empty
  `asm` that may read the memory, and a loop of `volatile` stores where the compiler
  lacks GNU `asm` (MSVC, TinyCC). `scrypt` wipes its blocks, table, and scratch as it
  returns, `scrypt_hash` its key, and `scrypt_verify` the key it derived and the
  stored one it decoded; HMAC wipes its copy of the key, the padded key, and its
  keyed states, and PBKDF2 its states and each block's `u` and `t`. Reason: the
  table holds 64 MiB derived from the password, and freed memory goes back to the
  allocator as it is; Goose has no store the C compiler must keep, and dead stores
  before a free are what the C compiler removes
  ([findings](goose-findings.md#goose-has-no-erasure-the-c-compiler-keeps)). The C
  goes away when Goose has such an erasure. Rejected: zeroing in Goose, which `-O2`
  may drop without a sign. The trade-off: one more C file, and a C call for each
  wipe. What stays behind: an abort skips the wipes; the SHA-256 state that hashes a
  key longer than 64 bytes isn't wiped; and the 16-word working copies inside
  Salsa20/8 and BlockMix stay in their stack frames, since they run millions of
  times a hash and a C call for each would cost more than they hold. No test shows
  that a wipe ran: it would need a hook on the hash's path, which the package keeps
  free of code for one test.

- **scrypt gives its memory back itself (2026-12-23).** `scrypt` calls `os`'s
  `trim_memory` once its buffers have ended. A Goose thread keeps the pages its stacks
  once used, so a server that hashed a password held 64 MiB for good, and 64 MiB more
  after a hash from a deeper call: 75 MB before and 140 MB after its first sign-in on
  Linux, against 10 MB with the trim. OpenSSL's scrypt frees its table, and callers
  expect the same here. The trade-off: the trim takes the unused pages of all the calling
  thread's stacks, not only scrypt's, and the next hash faults its pages in again; at
  the defaults that made no difference beyond the noise, 370 ms a sign-in either way
  (arm64 in Docker on an Apple M1 Pro, Goose `v2026.6`). Rejected: a comment that tells each
  caller to trim, which one forgets without a sign; and a thread for each hash, whose
  stacks go with it, which costs the same page faults and a queue for the answer.

- **bcrypt, checked but never made (2026-12-23).** `hash::bcrypt_verify(password,
  stored)` checks a password against a bcrypt hash made elsewhere, and
  `hash::bcrypt_cost(stored)` reads a hash's cost; nothing in the package makes a
  bcrypt hash, so its own stored passwords stay scrypt's, and Blowfish stays inside
  the check, not a cipher the package offers. Reason: Waddle's basic auth
  (its task 011) must accept the hashes a Caddy deployment already holds, and Caddy's
  `basic_auth` and `caddy hash-password` make bcrypt, as `htpasswd -B` does. The
  decision above rejected bcrypt for new hashes because it reads no more than 72 bytes
  of a password, so a longer one passes for its first 72; a check that makes no hash
  adds no such hash, and it refuses the case: a password over 72 bytes, or with a NUL,
  which bcrypt would also stop at, is `false` rather than cut. `$2a$`, `$2b$`, and
  `$2y$` are read as one algorithm, OpenBSD's `$2b$`. OpenBSD takes `$2a$` and `$2b$`,
  one algorithm below 255 bytes, and refuses `$2y$`; the package reads `$2y$` as the
  same on purpose, since `htpasswd -B` and PHP write it and crypt_blowfish computes it
  as OpenBSD's `$2b$`. Go's `x/crypto/bcrypt`, which Caddy uses, writes `$2a$` with
  OpenBSD's algorithm. crypt_blowfish's `$2a$` (libxcrypt, PHP, Apache's `htpasswd`)
  is the same but for a few passwords with 8-bit bytes, `\xff` among them, whose
  hashes its 2011 safety measure changes: those don't verify here. `$2x$`, its mark for hashes
  made with its old sign-extension bug, and any other form are refused. A string must
  be the 60 bytes every bcrypt writes, with the bits past the salt's and the hash's
  last bytes zero; OpenBSD, which compares the string it computes with the stored one,
  refuses any other too. Blowfish's S-boxes are read at indexes taken from data that
  depends on the password, as in every bcrypt: a second exception to "Nothing branches
  or indexes memory on secret data", for the reason scrypt's table is one. The key
  schedule's state, the key's words, and the hash computed are wiped with `wipe`.
  Each step of the cost doubles a check's time, and cost 31 takes days, so
  `bcrypt_verify` has no limit of its own: the caller bounds the cost with
  `bcrypt_cost` before it checks, as Waddle does at 4 to 14. Rejected: the system's
  `crypt()`, which nginx and HAProxy call, which needs C and has no bcrypt on macOS or
  Windows; and a bcrypt that makes hashes too, which would put the 72-byte cut in the
  package's own. The trade-off: about 200 lines of Goose, with Blowfish's tables of
  pi's digits, for one user to keep; and a check at cost 14, Caddy's default, takes
  about 0.7 s of one core ([results](results.md#bcrypt-at-cost-10-12-and-14)), which a
  server must schedule as it does scrypt's.

## Open

- Whether to offer the package to Goose's stdlib, beside `base64` and `json`, once it
  has users. That's the maintainer's call.
