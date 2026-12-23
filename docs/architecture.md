# Architecture

How goose-hash works and why, for its users. The decisions behind it, each with its
reason and what was weighed against it, are in [decisions](decisions.md); measurements
are in [results](results.md).

## A package of its own, in Goose

goose-hash is imported as `hash` and imports nothing but Goose's stdlib, so any Goose
program can use it: goose-http for WebSocket's handshake, goose-postgres for
SCRAM-SHA-256, goose-rest for verifying a JWT, and Waddle for checking basic auth's
bcrypt hashes. It holds hashes, MACs, and the OS's random bytes only. Ciphers,
signatures, and key generation stay in OpenSSL, through goose-tls.

The functions are Goose, not bindings to OpenSSL. Three parts are in C, for what Goose
can't reach yet: SHA-1's and SHA-256's compression function on the CPU's SHA
instructions ([SHA instructions](#the-sha-instructions)), the OS's secure random
source ([random bytes](#random-bytes)), and a wipe the C compiler can't drop
([scrypt](#scrypt)). Bytes go in as `u8[:]` slices and
digests come out as fixed arrays, `u8[20]` or `u8[32]`, which need no allocation and
can be compared with `==` or sliced to a `u8[:]`.

## The API

- `hash::sha1(data) -> u8[20]`: SHA-1 (FIPS 180-4 §6.1), one-shot. It's there for
  WebSocket's `Sec-WebSocket-Accept` (RFC 6455 §4.2.2), which requires it. SHA-1 is
  broken for collision resistance; don't use it for anything that needs security.
- `hash::sha256(data) -> u8[32]`: SHA-256 (FIPS 180-4 §6.2), one-shot.
- Both take a message shorter than 2^61 bytes, as FIPS 180-4 allows. A longer one,
  whether one-shot or a stream whose total reaches 2^61 bytes, aborts the program
  before it is hashed.
- `hash::Sha256`: a SHA-256 computation in pieces. `var s = hash::Sha256 { .. };`
  starts one.
  - `hash::sha256_update(s, data)` adds `data`. How the input is split across calls
    doesn't change the digest.
  - `hash::sha256_finish(s) -> u8[32]` returns the digest of everything added so far
    and leaves `s` as it was, so more input can follow.
  - `hash::sha256_reset(s)` starts `s` over.
  - A `Sha256` is a fixed-size value of 112 bytes with no heap storage, so it fits in a
    slot of a per-connection array, and copying it forks the computation.
- `hash::hmac_sha256(key, data) -> u8[32]`: HMAC-SHA-256 (RFC 2104), one-shot. A key
  longer than 64 bytes is hashed first, as RFC 2104 says.
- `hash::HmacSha256`: an HMAC-SHA-256 computation in pieces, 224 bytes.
  - `hash::hmac_sha256_start(key) -> HmacSha256` hashes the key's two padded blocks
    once. A copy of the result made before any input is the key's state: copy it for
    each message to MAC many messages under one key without hashing the key again.
  - `hash::hmac_sha256_update(m, data)` and `hash::hmac_sha256_finish(m) -> u8[32]`
    work as for `Sha256`; `finish` leaves `m` as it was.
- `hash::pbkdf2_sha256(out, password, salt, iterations)`: PBKDF2-HMAC-SHA-256 (RFC
  8018 §5.2). It fills the `u8[:]` slice `out`, up to (2^32 − 1) × 32 bytes long,
  with the derived key, and `out` may overlap `salt`. `iterations` must be at least
  1. A lower count, or a longer `out`, aborts the program before anything is
  derived. The time it takes grows with `iterations`, which has no upper limit: a
  caller that takes the count from an untrusted source, such as a server's SCRAM
  challenge, must cap it. SCRAM-SHA-256's `SaltedPassword` (RFC 7677) is 32 bytes of
  it.
- `hash::scrypt(out, password, salt, n, r, p)`: scrypt (RFC 7914). It fills the `u8[:]`
  slice `out` with the key derived at cost `n`, block size `r`, and parallelism `p`.
  RFC 7914 §2's bounds hold: `n` a power of 2 above 1 and below 2^(16`r`), and `r`
  and `p` positive with `r` × `p` below 2^30. Other values abort the program before
  anything is derived. `out` must be 1 to (2^32 − 1) × 32 bytes, as RFC 7914 §2 has
  it; another length aborts before anything is allocated. It holds 128 × `r` × `n`
  bytes for its table, 128 × `r` × `p` for its blocks, and 256 × `r` of scratch while
  it runs, and its time grows with `n` × `r` × `p`; a caller that takes them from an
  untrusted source must cap them, as `scrypt_verify` does. `salt` may be empty.
- `hash::scrypt_hash(out, password, ln = 16, r = 8, p = 2)`: appends to the `u8[>..]`
  `out` a PHC string for `password`, `$scrypt$ln=16,r=8,p=2$<salt>$<key>`: scrypt at
  `n` = 2^`ln`, a 16-byte salt from `random_bytes`, and a 32-byte key, both in
  base64 without padding, as the PHC string format has them. Parameters that
  `scrypt_verify` would refuse abort, since nothing could verify the string.
- `hash::scrypt_verify(password, phc) -> bool`: whether `password` is the one the PHC
  string `phc` was made from ([below](#scrypt)).
- `hash::bcrypt_verify(password, stored) -> bool`: whether `password` is the one the
  bcrypt hash `stored`, made elsewhere, was made from ([below](#bcrypt)). The package
  makes no bcrypt hash.
- `hash::bcrypt_cost(stored) -> i64`: the cost of a hash `bcrypt_verify` reads, 4 to
  31, or -1 for any other string, so a caller can bound a check's time before it runs.
- `hash::equal(a, b) -> bool`: whether two byte slices hold the same bytes, in a time
  that depends on their lengths only. Compare a received MAC with the expected one
  with it, not with `==`, which returns at the first difference.
- `hash::wipe(s)`: zeroes the `u8[:]` or `u32[:]` slice `s` through `shim/wipe.c`, so
  the C compiler can't drop the stores as dead ([below](#scrypt)).
- `hash::random_bytes(out)`: fills the `u8[:]` slice `out`, of any length, with bytes
  from the OS's cryptographically secure random source, for a nonce, a salt, or a key.
  An empty slice is no error. If the source fails, the program aborts with a message
  rather than go on with weaker bytes; it returns nothing to check. libpq's SCRAM
  client nonce is 18 such bytes, base64-encoded.
- `hash::sha_instructions() -> bool`: whether SHA-1 and SHA-256 run on the CPU's SHA
  instructions in this process ([below](#the-sha-instructions)).

## SHA-1 and SHA-256

Both run FIPS 180-4's compression function on 64-byte blocks: `sha1_blocks` and
`sha256_blocks` take any whole number of blocks, on the CPU's SHA instructions where it
has them ([below](#the-sha-instructions)), and on the package's Goose rounds where it
doesn't. The Goose rounds keep the message schedule 16 words at a time in a ring
rather than expanded to 64 or 80 words. Every index into the ring and the round
constants is a round number masked to the array's size, so the Goose compiler removes
the bounds checks from the rounds. One function pads the end of a message for both
hashes: the last partial block, a `0x80` byte, and the length in bits, in one block or
two.

The streaming state holds the eight hash words, the byte count, and up to 63 bytes
that don't yet fill a block. `update` fills the held block first, then hashes whole
blocks straight from the caller's slice, and holds the rest. `finish` pads a copy of
the state, which is why the state can go on.

## The SHA instructions

ARMv8 and x86-64 have instructions that run four rounds of SHA-256, or of SHA-1, at
once, and update the message schedule. Goose can't express them
([findings](goose-findings.md#goose-has-no-sha-instructions)), so the package carries
them in C until Goose's stdlib does ([decisions](decisions.md)). `shim/sha.h` holds
SHA-1's and SHA-256's compression functions on ARMv8's `SHA1*` and `SHA256*`
instructions and on x86-64's SHA-NI, which `sha1_blocks` and `sha256_blocks` call
through `extern fn` with all of a call's blocks at once. `hash.build` lists the header
in `c_headers`, so `goose build` compiles it into the program's own C, where the C
compiler inlines it into those calls; `shim/sha.c` compiles it once more for a
program that `goose run` runs in process. Each C function that uses the instructions
is compiled for them by a target attribute of its own, so the program needs no
`-march` flag and runs on any CPU of its architecture.

Whether the CPU has the instructions is checked once per process, on the first block
hashed:

| Platform | Check |
|---|---|
| macOS on arm64 | None: every Apple Silicon CPU has SHA-1 and SHA-256. |
| Linux on arm64 | `getauxval(AT_HWCAP)` has `HWCAP_SHA1` and `HWCAP_SHA2`. |
| Windows on arm64 | `IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)`. |
| x86-64 | `cpuid` leaf 7 has SHA (EBX bit 29), and leaf 1 has SSSE3 and SSE4.1. |
| Anything else | None: the Goose rounds run. |

Where the CPU lacks them, or the environment variable `GOOSE_HASH_PORTABLE` is set to
anything but `0` when the process first hashes, the C returns at once and the Goose
rounds run. `hash::sha_instructions()` says which, for the life of the process. The
two give the same digests; the tests run on both ([development](development.md#test)).

The C, like the Goose rounds, has no branch or memory index that depends on the data
or a key.

## Random bytes

Goose's `random_seed()` is entropy for seeding `rng`, and at `v2026.2` Goose had
nothing for secrets. So `random_bytes` calls `shim/random.c`, which asks the OS
directly. The pinned `v2026.6` has `random_bytes`, in `os`, but it reads
`/dev/urandom` where `getentropy` fails
([finding](goose-findings.md#random_bytes-falls-back-to-devurandom)), so the C stays
until it doesn't; task 007 then drops it.

| Platform | Source |
|---|---|
| Windows | `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`, from `bcrypt.lib`, which `hash.build` links. |
| macOS, Linux, and other POSIX systems | `getentropy`, 256 bytes a call. On Linux it blocks until the kernel's pool is first seeded, early in boot, and never after. |

Any failure makes the C return `false`, and `random_bytes` aborts. Nothing falls back
to `/dev/urandom`, which early in boot can return bytes from a pool not yet seeded, or
to a clock or a PRNG. On Linux, `random_bytes` needs kernel 3.17 or later, for
`getrandom`, and glibc 2.25 or musl 1.1.20 or later, for `getentropy`; on an older
kernel, `getentropy` fails with `ENOSYS`, and the program aborts.

## HMAC and PBKDF2

`hmac_sha256_start` XORs the key, padded to 64 bytes, with `0x36` and `0x5C` and hashes
each into its own `Sha256`: the inner and outer states. A message then costs its own
blocks plus two blocks for the outer hash.

PBKDF2 calls HMAC once per iteration on the previous iteration's 32 bytes. After the
first iteration, each one is exactly one block for the inner hash and one for the
outer, so `pbkdf2_sha256` runs the compression function on copies of the key's two
states directly, with the padding for a 96-byte message written once: two
compression calls an iteration, and no buffering or length counting. The salt is
hashed once, into a copy of the key's inner state, before any of `out` is written;
each 32-byte block of `out` starts from a copy of that state, adds its index, and is
derived on its own. So `out` may overlap `salt`, and a shorter `out` is a prefix of a
longer one.

## scrypt

`scrypt` follows RFC 7914 §3 to §6 as written: PBKDF2 with one iteration spreads the
password and salt over `p` blocks of 128 × `r` bytes, ROMix mixes each block through
a table of `n` copies of it, and PBKDF2 with one iteration again, salted with the
mixed blocks, gives the key. The blocks are mixed as 32-bit little-endian words, in
a table of `u32`s, and read back to bytes once at the end. One table serves each of
the `p` blocks in turn, so the table doesn't grow with `p`; the blocks, 128 × `r`
bytes each, and the time do.

Each buffer, the blocks, the table, and the scratch, is sized once before use, so no
reallocation leaves a copy behind, and `scrypt` wipes all three with `wipe` as it
returns, then gives their pages back to the OS with `trim_memory`, since the thread would
keep them. `scrypt_hash` wipes its key once it is written out, and `scrypt_verify` the
key it derived and the stored one it decoded. HMAC wipes its copy of the key, the
padded key, and its keyed states, and PBKDF2 its states and each block's `u` and
`t`, so the password's pads don't outlive a call. Goose can't zero memory in a way the
C compiler must keep, since stores to memory nothing reads again are dead to it, so
`wipe` is C ([decisions](decisions.md)). What stays behind: an abort skips the
wipes; the SHA-256 state that hashes a key longer than 64 bytes isn't wiped; and the
16-word working copies inside Salsa20/8 and BlockMix, which run millions of times a
hash, are left in the stack frames they used.

`scrypt_verify` refuses a string longer than 218 bytes, the longest its grammar
takes, before it splits it. It then accepts only
`$scrypt$ln=<ln>,r=<r>,p=<p>$<salt>$<key>`: the parameters in that order, as
decimals of at most 9 digits with no sign or leading zero, and the salt and key in
base64 without padding, at most 86 characters each, which it checks before decoding.
Before it derives anything it checks what the string asks for: `ln` from 1 to 20, a
table of at most 256 MiB (128 × `r` × 2^`ln` bytes), blocks and scratch of at most
16 MiB (128 × `r` × (`p` + 2) bytes), `p` times the table at most 1 GiB, RFC 7914's
own bounds, a salt of 1 to 64 bytes, as the PHC string format requires, and a key of
16 to 64 bytes. `ln=18,r=8,p=1`, which hashes made elsewhere use, fits. No product
of the parameters can overflow: `r` is at most 2^17 before any is formed, and `p` is
compared by division. So one call to `scrypt_verify` holds at most 272 MiB and makes
at most 1 GiB of table passes, a few seconds of one core, whatever the string says,
and a key too short to resist a guess never matches. The bound is per call: a
server that verifies passwords concurrently must limit how many run at once, or
those bounds multiply. It then derives a key as long as the stored one and
compares the two with `equal`. `scrypt_hash` checks its parameters against the same
limits, so every string it makes can be verified.

The defaults, N = 2^16, r = 8, p = 2, are among OWASP's choices for scrypt: 64 MiB a
hash, two passes over it.

## bcrypt

`bcrypt_verify` checks a password against a hash that another program made, such as
Caddy's `caddy hash-password` or `htpasswd -B`; the package makes none, since bcrypt
reads only 72 bytes of a password ([decisions](decisions.md)). It follows OpenBSD's
`$2b$`: Blowfish's key schedule from the digits of pi, keyed with the password and its
NUL repeated to 72 bytes and with the 16-byte salt; then 2^cost rounds that key it with
the password, then with the salt; then `OrpheanBeholderScryDoubt` enciphered 64 times,
of which 23 bytes are the hash. It writes those in bcrypt's base64 and compares them
with the stored hash's 31 characters with `equal`.

`bcrypt_cost` reads only `$2a$`, `$2b$`, or `$2y$`, two digits of cost from 04 to 31,
`$`, and 53 characters of bcrypt's base64 (`./A-Za-z0-9`), 60 bytes in all. The salt's
22nd character holds 4 bits past the salt, and the hash's 31st 2 bits past the hash;
bcrypt writes them zero, and a string with any of them set is refused, as OpenBSD's
check refuses it. `bcrypt_verify` is `false` for any string `bcrypt_cost` refuses, and
for a password over 72 bytes or with a NUL in it, which bcrypt would cut and so take
for a shorter password, before it derives anything.

The three forms are one algorithm here. Most bcrypt implementations agree: OpenBSD's
`$2a$` and `$2b$` for passwords under 255 bytes (OpenBSD refuses `$2y$`, which the
package reads on purpose), Go's `x/crypto/bcrypt`, which writes `$2a$`, and
crypt_blowfish's `$2y$`. crypt_blowfish's `$2a$`, in libxcrypt, PHP, and Apache's
`htpasswd`, differs for a few passwords with `\xff` bytes: its 2011 safety measure,
against collisions with hashes made with its old sign-extension bug, changes their
hash, and those hashes don't verify here. That bug's own hashes are marked `$2x$`, which
is refused.

A check's time doubles with each step of the cost: about 45 ms at 10 and 0.7 s at 14 on
a desktop core ([results](results.md#bcrypt-at-cost-10-12-and-14)), and days at 31.
`bcrypt_verify` sets no limit of its own: a caller that takes a hash from a source it
doesn't trust bounds `bcrypt_cost` first, and a server limits how many checks run at
once. The check holds 4 KiB of state, on the stack, and `wipe` zeroes it, the key's
words, and the hash computed before it returns; the block in the rounds stays in their
stack frames, as Salsa20/8's working copy does in scrypt.

## No branch on secret data

Nothing in the package branches on, or indexes memory with, the bytes it hashes or a
key, except scrypt's table and Blowfish's S-boxes. Only lengths steer the code, and a
length isn't treated as secret: `equal` returns `false` at once for slices of
different lengths, and HMAC takes a different path for a key longer than 64 bytes.
`bcrypt_verify` returns `false` at once for a password over 72 bytes or with a NUL.

ROMix's second loop reads the table at an index taken from the block it is mixing,
which depends on the password. That's scrypt's design, the source of its memory
hardness, and every implementation does it: a process that shares the CPU's caches
could learn something of the access pattern
([decisions](decisions.md)). `scrypt_verify` compares the key with `equal`. Blowfish,
and so bcrypt, reads its S-boxes at indexes taken from the block it enciphers, which
depends on the password, for the same reason and with the same exposure;
`bcrypt_verify` compares the hash with `equal`.

`equal` ORs together the XOR of each pair of bytes and tests the result once, after
the loop. Goose emits that loop to C as it is. Compiled with Apple clang 21 at `-O2`
for arm64, it becomes vector XORs and ORs whose only branches count the length
(2026-10-19); other C compilers haven't been checked.
