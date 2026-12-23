# Development

The package is Goose and C for three purposes: `shim/sha.h`, which `goose build`
compiles into the program's own C, with `shim/sha.c` compiling it for `goose run`;
`shim/random.c`; and `shim/wipe.c`. `hash.build` names them, so the package builds wherever the Goose
compiler and a C compiler do.

## Where it has run

`scripts/test.sh` runs every test on the SHA instructions and on the Goose rounds
([Test](#test)). As of 2026-10-19:

| Platform | Compiler | SHA instructions | Result |
|---|---|---|---|
| macOS 26.3.1 on an Apple M1 Pro | Apple clang 21.0.0 | yes | passes |
| Linux on arm64, Docker's `python:3.12` on the same Mac | gcc 14.2.0, clang 19.1.7 | yes | passes |
| Linux on x86-64, Docker's `python:3.12` under Rosetta on the same Mac | gcc 14.2.0, clang 19.1.7 | no: Rosetta has no SHA-NI | passes, on the Goose rounds |
| The same, each test program and `build/digest` under QEMU 10.0.13's `qemu-x86_64 -cpu max` | gcc 14.2.0 | yes: QEMU emulates SHA-NI | passes |
| Windows 11 (10.0.26300) on an AMD Ryzen 7 5800X3D, in Git Bash | MSVC 19.51, clang-cl 22.1.3, clang 22.1.3, from the Visual Studio 2026 Build Tools | yes: SHA-NI | passes |
| Ubuntu 26.04 in WSL2 (kernel 6.18.54.1) on the same PC | gcc 15.2.0, clang 21.1.8 | yes: SHA-NI | passes |

On Windows, `CC=msvc` builds the shim through its MSVC branches (`__cpuid`,
`__cpuidex`, no target attributes, `/std:c11`), and `CC=clang-cl` and `CC=clang`
through its clang ones; all three compile it without a warning at `/W4` or `-Wall
-Wextra` (2026-10-19). `scripts/against_python.py` can't tell from Windows what the CPU
has, so there it prints the rounds unchecked; `--expect instructions` checks them on a
CPU with SHA-NI.

`random_bytes` and its test have run on macOS and on Linux on arm64 above, with
glibc 2.41 (2026-10-19); the x86-64, Windows, and WSL2 rows predate them.

What hasn't been checked:

- Windows on arm64. MSVC declares the ACLE SHA intrinsics in its own `arm64_neon.h`,
  and whether it takes them as the shim calls them, and the shim's
  `IsProcessorFeaturePresent` check, are untested.
- `random_bytes` on Windows. `shim/random.c`'s Windows branch, `BCryptGenRandom`
  linked through `c_libs_windows`, has been compiled and linked into a small C program
  by `zig cc` 0.17.0 for `x86_64-windows-gnu`, and compiled for `aarch64-windows-gnu`,
  against MinGW-w64's headers, but not run, and not compiled by MSVC.
- `random_bytes`'s abort when the OS's source fails, which no supported OS gives a
  way to cause. On Linux, `random_bytes` needs kernel 3.17 or later, with glibc 2.25
  or musl 1.1.20 or later; an older kernel makes it abort
  ([architecture](architecture.md#random-bytes)).
- `shim/sha.h`'s MSVC branch of the cached CPU check, `_InterlockedCompareExchange`
  and `_InterlockedExchange`, which only review has checked: MSVC hasn't compiled it
  since (2026-10-19). Nor has anything compiled its declaration of
  `IsProcessorFeaturePresent`, for Windows on arm64 (2026-12-11).
- Linux on arm64 without the SHA instructions, where the check must fall back; the
  fallback itself is tested with `GOOSE_HASH_PORTABLE=1`.

Linux on arm64 has no Goose release archive, so there `scripts/goose.sh` builds Goose
from source, which needs CMake. The benchmark has run on macOS, on Linux in WSL2, and,
the package's side and `openssl speed` only, natively on Windows
([results](results.md)): `bench/ref.c` needs OpenSSL's headers and `libcrypto`, and
`clock_gettime`, which MSVC lacks.

## Toolchain

Use the Goose pin in [README.md](../README.md#pins). The scripts also need:

| Tool | Requirement | Purpose |
|---|---|---|
| C compiler | what `goose build` finds: clang or gcc; on Windows, clang-cl, MSVC, or clang from the Visual Studio Build Tools | `goose build` and `bench/ref.c` |
| Python | 3, standard library alone | `test/run_tests.py` and `scripts/against_python.py` |
| OpenSSL | 3 or later, headers and `libcrypto`, and its `openssl` command | the benchmark's reference |
| libxcrypt | `libcrypt.so.1`, as Linux distributions install it; no headers | bcrypt's reference, in `scripts/against_python.py` and the benchmark; without it, bcrypt goes unchecked against it |
| POSIX shell, curl, shasum or sha256sum | on `PATH` | test and benchmark scripts |

macOS's own `/usr/bin/openssl` is LibreSSL, and macOS has no OpenSSL headers:
`bench/build.sh` uses Homebrew's `openssl` when `brew` is on `PATH`. Exact hardware,
OS, compiler, and library versions for measured runs belong in [results](results.md).

## Set up the Goose compiler

The scripts use the Goose release pinned in `scripts/goose.sh` (`v2026.6`, 2026-12-08)
unless told otherwise. The first script that needs the compiler downloads the release's
archive for the platform from
[the releases page](https://github.com/aardappel/goose/releases), checks its SHA-256,
and unpacks it into `build/goose-v2026.6-<platform>/`; later runs reuse it. Run
`scripts/goose.sh` to fetch it and print the compiler's path. The release needs the Xcode
command line tools on macOS and the C library's headers on Linux
([Goose's README](https://github.com/aardappel/goose#install-a-release)). Linux on arm64
has no release archive, so there the script builds the release's tag from source, as
`GOOSE_COMMIT` does below.

Use another compiler only when the release can't do the job, such as a Goose fix not
yet released. Two settings choose one, and the first set wins:

| Setting | Compiler |
|---|---|
| `GOOSE` | The binary it names, such as a checkout's build or a release unpacked elsewhere. |
| `GOOSE_COMMIT` | That commit of `aardappel/goose`, cloned into `build/goose-<commit>/` and built with CMake (and Ninja if installed) on first use. Give the full 40-hex hash; a shallow fetch can't resolve an abbreviated one. |

`GOOSE_ASSET` picks another platform's release archive, such as `linux-x64` for a
container on macOS that shares the checkout.

To build a checkout by hand, clone it anywhere and point `GOOSE` at its build. Don't edit
it (`AGENTS.md`):

```sh
git clone -o upstream https://github.com/aardappel/goose.git ../goose
cmake -S ../goose -B ../goose/build-macos -DCMAKE_BUILD_TYPE=Release
cmake --build ../goose/build-macos -j
export GOOSE=$PWD/../goose/build-macos/goose
```

### Move the pin

The pin is a Goose release. At the start of a session, check for a newer one:

```sh
gh release list -R aardappel/goose --limit 3
```

To move to a new release, update `goose_release` and the four archives' SHA-256 sums in
`scripts/goose.sh`. GitHub lists each asset's digest:

```sh
gh api repos/aardappel/goose/releases/tags/<tag> -q '.assets[] | "\(.name) \(.digest)"'
```

Then run `scripts/test.sh`, and update the pin in `README.md` and this page's release
paths, in its own commit with the tests and results that still hold. Packages imported
by the same program must use a compatible Goose pin, since the program builds with one
compiler.

Pin a commit only when a Goose fix that this repository needs isn't in a release yet:
set `GOOSE_COMMIT` in the scripts' environment, record the commit in the README's Pins
table with the reason, and return to a release once one includes the fix.

## Test

`scripts/test.sh` first runs `goose format --check`, which lists the files not in the
standard layout; `goose format .` rewrites them.

`git config blame.ignoreRevsFile .git-blame-ignore-revs` makes local `git blame` skip the
formatting commit; GitHub reads the file by itself.

`scripts/test.sh` runs everything, and stops at the first step that fails. Steps 2 and
4 run every check twice: on the rounds the package picks for the CPU, which are the
SHA instructions where it has them, and with `GOOSE_HASH_PORTABLE=1`, on the Goose
rounds, so the fallback stays tested wherever the instructions run.

1. `goose check` of each root file under `test/` and `bench/`.
2. `test/run_tests.py`: the tests under `test/<area>/` ([Run the tests](#run-the-tests)).
   `test/sha/` checks SHA-1 and SHA-256 against NIST's examples, `"abc"`, the 448-bit
   message, and a million `a`; SHA-1 against RFC 6455's handshake example, through
   stdlib's `base64`; and streaming SHA-256 against one-shot, with the million `a` fed
   in pieces of 1 to 4,096 bytes, and inputs of 0 to 200 bytes split in two at every
   offset and fed a byte at a time; SHA-256 and HMAC-SHA-256 states that sit
   unaligned after a byte in a struct ([sanitizers](#run-the-tests)); and the abort
   at 2^61 bytes, on a stream state set just below it and on the check `sha1` calls.
   `test/hmac/` checks RFC 4231's cases 1 to 7, and case 7 split at every offset from
   one keyed state. `test/pbkdf2/` checks RFC 7914's two PBKDF2-HMAC-SHA-256 vectors;
   that a 40-byte key is a prefix of a 64-byte one; that an output whose first bytes
   are the salt gives the key a salt of its own does; and the abort on a key longer
   than (2^32 − 1) × 32 bytes, through the length check. `test/scrypt/` checks RFC
   7914's vectors for the Salsa20/8 core, BlockMix, ROMix, and scrypt's first three;
   the fourth, at N = 2^20 and r = 8, needs 1 GiB and is left out. It checks
   `scrypt_verify` against the second vector written as a PHC string and against a
   string from Python's `hashlib.scrypt`, a hash from `scrypt_hash` verified, and
   strings it must refuse: another form, a malformed decimal or base64, parameters past
   its limits, and a key or salt of the wrong length; and the abort on an N that isn't
   a power of 2. `test/bcrypt/` checks `bcrypt_verify` against Openwall's crypt_blowfish
   1.3 vectors and those Damien Miller made with OpenBSD's bcrypt for jBCrypt, at costs
   5 to 10: `$2a$`, `$2b$`, and `$2y$` as one, `$2x$` refused, crypt_blowfish's own `$2a$`
   hashes that its safety measure changed refused beside OpenBSD's that match, and a
   password over 72 bytes refused where its first 72 match; and a NUL, another
   password, another salt, hash, or cost. It checks `bcrypt_cost` at 4, 5, 10, and 31,
   and on strings it and `bcrypt_verify` must refuse: another version, a cost outside 4
   to 31 or not two digits, another length, trailing bytes, characters outside bcrypt's
   base64, and a salt or hash whose last character has its spare bits set.
   `test/compare/` checks `equal` on equal slices, a difference at either end,
   and different lengths. `test/random/` checks that `random_bytes` fills exactly the
   slice given, that two draws of 32 bytes differ, that 1,000 draws of 64 bytes and
   one of 70,000 bytes each hold all 256 byte values, that the 70,000 bytes have no
   all-zero 256-byte piece, and that an empty slice is no error: a check that the
   bytes come from somewhere, not a statistical test, which fails by chance with odds
   below 2^-200.
3. `goose build` of `test/digest.goose` into `build/digest`, a command that answers
   each line of its input: an operation and its arguments in hexadecimal.
4. `scripts/against_python.py`: 300 random cases of each operation through
   `build/digest`, checked against Python's `hashlib` and `hmac`. The cases are SHA-1,
   SHA-256, and HMAC-SHA-256 one-shot; SHA-256 and HMAC-SHA-256 streamed, with the input
   cut at up to 4 random offsets; PBKDF2 at 1 to 99 iterations and 1 to 99 bytes, and
   once at 4,096; `equal` on slices that are equal, differ in one bit, or differ in
   length; and scrypt at N from 2 to 256, r from 1 to 4, and p from 1 to 3, against
   `hashlib.scrypt`. Input lengths cluster around one and two 64-byte blocks, and some run to
   100 KB; key lengths cluster around 32 and 64 bytes, and run to 200. Then, where the
   system has libxcrypt, as Linux does, 300 bcrypt hashes it makes through `ctypes`
   (`crypt_rn`) at cost 4 or 5, `$2a$`, `$2b$`, `$2x$`, or `$2y$`, from random salts and
   passwords of 0 to 99 bytes, many with the top bit set or all `\xff`: each checked
   with its password, with another or a long one's first 72 bytes, and now and then
   with the salt's spare bits set. A `$2a$` hash must match where libxcrypt's `$2b$`
   hash of the same password and salt is the same. Elsewhere, macOS and Windows among
   them, it says that bcrypt goes unchecked. The seed is 0;
   `--cases N` and `--seed S` change them. Each run first asks `build/digest` which
   rounds it is on (`hash::sha_instructions()`), and fails if the answer isn't what
   the CPU should give: the instructions on macOS on arm64, and on Linux where
   `/proc/cpuinfo` lists `sha1` and `sha2` (arm64) or `sha_ni`, `sse4_1`, and `ssse3`
   (x86-64). Elsewhere, Windows among them, it prints the answer unchecked. `--expect instructions` sets
   it for an emulator whose `/proc/cpuinfo` isn't the CPU it emulates:

   ```sh
   printf '#!/bin/sh\nexec qemu-x86_64 -cpu max build/digest\n' > /tmp/digest-qemu
   chmod +x /tmp/digest-qemu
   scripts/against_python.py /tmp/digest-qemu --expect instructions
   ```

```sh
scripts/test.sh
```

`GOOSE`, `GOOSE_COMMIT`, and `CC` pass through to `test/run_tests.py`. It took about
5 s on an M1 Pro (2026-10-19).

### Run the tests

Each test is a program, `test/<area>/<name>.goose`, that prints what it checks and
asserts it; `test/expected/<name>.out` holds what it must print. Each digest a test
checks is written in the test as the published value, and `check::digest` prints it
with what was expected when they differ. The shared helpers are `test/check.goose`,
which a test imports with `import check from "../";`. Names are unique across areas,
since `test/expected/` is one directory. `test/run_tests.py` is Python 3 with its
standard library alone:

```sh
python3 test/run_tests.py                 # every test
python3 test/run_tests.py sha             # one area
python3 test/run_tests.py hmac_sha256     # one test; names and areas can be mixed
python3 test/run_tests.py -O0 pbkdf2      # one level only
python3 test/run_tests.py --bless sha1    # rewrite test/expected/sha1.out from its output
```

Every test links the package's C, so the runner builds each with `goose build` at
`-O0` and `-O2` (`CC` chooses the C compiler, as for `goose build --cc`), into
`build/test/`, as Goose's own runner builds a fixture with C of its own; the tests
build in parallel (`-j N`), and each test's levels one after another
([traps](#traps)). It runs each twice, as a process of its own: once as the
environment leaves it, labelled `-O2`, and once with `GOOSE_HASH_PORTABLE=1`, labelled `-O2 portable`.
Both must print the same `.out` file. A run passes when its stdout is the `.out` file,
and it exits 0. Where
`test/expected/<name>.aborts` exists, the run must exit nonzero instead, and each
nonblank line of `test/expected/<name>.stderr` must occur in its stderr. A file with
`// error: <message>` lines is a fixture that must not compile: `goose --check` must
exit 1, with each message in its diagnostics. The runner reports every failure, with a
diff for a changed output, then a count per area, and exits 1 if any test failed; `-v`
lists the passes too.

After a change that alters what a test prints, run it with `--bless`, and read the diff
of `test/expected/` before committing it: blessing writes whatever the program printed
at the first level it ran, provided it exited as expected. A digest in a golden file
must be the published one, never only what the code printed.

`goose build` has no option for C flags, so to run the tests under AddressSanitizer
and UBSan, give `CC` a wrapper that adds them to every compile and link. With clang:

```sh
printf '#!/bin/sh\nexec clang -fsanitize=address,undefined -fno-sanitize-recover=all "$@"\n' > /tmp/cc-san
chmod +x /tmp/cc-san
CC=/tmp/cc-san python3 test/run_tests.py
```

`test/sha/sha256_unaligned.goose` hashes through states that sit unaligned in a packed
struct, which a misaligned access in `shim/sha.h` makes such a run abort. All tests
passed this way on macOS on arm64 and on Linux on arm64 (2026-10-19).

To try one case by hand:

```sh
echo "sha256 616263" | build/digest   # SHA-256 of "abc"
```

To try one case by hand on the Goose rounds, and to see which rounds run:

```sh
echo "sha256 616263" | GOOSE_HASH_PORTABLE=1 build/digest
echo path | build/digest             # instructions, or portable
```

`hash.build` excludes `build/`, where `scripts/goose.sh` unpacks the release: its
`stdlib/` would otherwise count as the package's Goose files.

## Continuous integration

`.github/workflows/ci.yml` runs on GitHub Actions. On a push to `main`, nightly, and by
manual dispatch (`gh workflow run CI`), it runs `scripts/test.sh` on Ubuntu 26.04,
macOS 26 (arm64), and Windows Server 2025 in Git Bash, each with the C compiler
`goose build` finds there. A pull request gets only `test/run_tests.py` on Linux. The
runners fetch Goose through `scripts/goose.sh`, and cache it under a key made from that
script's hash, so moving the pin needs no change to the workflow. The Windows runner
checks out with `core.autocrlf` off, so the files are as committed. No benchmark runs
there: shared runners' timings aren't comparable (2026-12-10).

Every push to `main` gets a complete run of its own: only a pull request's runs share a
concurrency group, where a newer push cancels the older run. One group for `main`
would leave a single run pending behind the running one and cancel it when the next
push came, so quick pushes would leave commits with no result (2026-12-10).

## Benchmark

`bench/build.sh` builds, into `build/bench/`:

- `bench`, from `bench/bench.goose`, which times one case with the package.
- `ref`, from `bench/ref.c`, which times the same case with OpenSSL's libcrypto through
  the same loop: `EVP_Digest` with the digest fetched once, as `openssl speed` does,
  `PKCS5_PBKDF2_HMAC`, and `EVP_PBE_scrypt`. `OPENSSL` names the prefix it builds against.
  OpenSSL has no bcrypt, so for the bcrypt cases `ref` loads libxcrypt's
  `libcrypt.so.1`, or `libcrypt.so.2`, when it runs and checks the same hash with `crypt_rn`.
- `openssl`, a link to that prefix's `openssl` command.

`bench/run.sh` then prints a Markdown table: for each case, the package's, `ref`'s, and
for the hashes `openssl speed -evp`'s nanoseconds a call, median and best of `RUNS`
runs (default 10), and the median as MB/s. The cases are SHA-1 of 60 bytes, SHA-256 of
64 bytes and of 1 MB, 32 bytes of PBKDF2-HMAC-SHA-256 at 4,096 iterations, and 32
bytes of scrypt at N = 2^16, r = 8, p = 2 (`scrypt-16`), 4 calls a run; `CASES` picks
some. `CASES` also takes `bcrypt-10`, `bcrypt-12`, and `bcrypt-14`, an 8-byte password
checked against its `$2b$` hash at that cost, 4 calls a run at 10 and 1 at 12 and 14,
whose reference runs where libxcrypt does, on Linux.

```sh
bench/build.sh
bench/run.sh
GOOSE_HASH_PORTABLE=1 OPENSSL_armcap=0 bench/run.sh   # both without the SHA instructions
CASES=pbkdf2-4096 RUNS=20 bench/run.sh
CASES="bcrypt-10 bcrypt-12 bcrypt-14" RUNS=3 bench/run.sh
```

`GOOSE_HASH_PORTABLE=1` runs the package on its Goose rounds, and `OPENSSL_armcap=0`
turns off OpenSSL's use of the CPU's SHA instructions on arm64, so both run
general-purpose code. On x86-64, `OPENSSL_ia32cap=':~0x20000000'` turns off SHA-NI
alone, and `OPENSSL_ia32cap='~0x10000A0000000000:~0x20000128'` also SSSE3, AVX, XOP,
AVX2, BMI1, and BMI2, every vector path OpenSSL 3 has for SHA-1 and SHA-256, so it runs
its scalar code as the package's Goose rounds do:

```sh
GOOSE_HASH_PORTABLE=1 OPENSSL_ia32cap='~0x10000A0000000000:~0x20000128' bench/run.sh
```

`bench/build.sh` ends by naming the Goose compiler, the
OpenSSL, and the C compiler it built with. Record them with the results, with what
`agents/benchmarks.md` asks for, under the machine's own section of [results](results.md). When a
new run replaces a machine's latest, move the old one to
[results-history.md](results-history.md).

## Traps

- Two `goose build`s that compile the same C file at once fail under MSVC with `fatal
  error C1083: Cannot open compiler generated file: ... Permission denied`: a program's
  C and object file go to the same paths under `~/.goose/build/prog/` at every level,
  and the package's to the same path under `~/.goose/build/pkg/local/` for every
  program. The paths are shared on every platform; MSVC is the compiler that fails.
  `test/run_tests.py` builds each test's levels one after another, and builds a hash
  test first and alone, so the package's C is compiled once before the rest start;
  `goose build` compiles it only for a program that calls it, which `test/compare`'s
  don't (2026-10-19).
- OpenSSL 3 and later fetch the digest again on every `EVP_Digest` call given
  `EVP_sha256()` or `EVP_sha1()`: that made `ref` 50 to 70 percent slower than
  `openssl speed` on 60 and 64 bytes. Fetch it once with `EVP_MD_fetch`, as
  `bench/ref.c` does.
- `bench/run.sh` sets `LC_ALL=C`: under a locale with a decimal comma, such as
  `et_EE`, awk prints `10,2` and the table's numbers break.
- `args()`, `read_line`, `clock_ns`, and the other `os` functions need `import os;`
  even though their names are global.
- An `as` the compiler finds redundant, such as `x as f64` where an `i64` converts
  implicitly, is a warning; the scripts don't fail on it, so read `goose build`'s
  output.
