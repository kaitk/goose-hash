# Goose findings

Gaps, bugs, and surprises in the pinned Goose compiler and stdlib, found while building
this package. Each entry has a minimal program that shows it, the Goose commit it was
found on, the workaround used here, and whether it has been reported upstream.

The entries come in two parts: [bugs](#bugs), where Goose does something wrong or other
than its spec says, then [feature requests](#feature-requests), for what it lacks. Each
part runs from the least work a fix is expected to take to the most, so the cheap fixes
come first. The order is an estimate from reading the compiler. Place a new entry where
its expected work puts it, and delete an entry once the pin has its fix: git keeps it.

## Bugs

None yet.

## Feature requests

### `random_bytes` falls back to `/dev/urandom`

Found on `v2026.6` (`052dc6f`), 2026-12-20, task 007. Status: open; not reported
upstream, a candidate issue.

On POSIX, `random_bytes` in `os` reads `/dev/urandom` after any failure of
`getentropy`, not only `ENOSYS` from a Linux kernel before 3.17, and returns `true` if
the device gives enough bytes (`gs_os_entropy` in `src/runtime/runtime_os.h`;
`docs/stdlib.md` documents it for such kernels). Early in boot that device can return
bytes from a pool not yet seeded, so a caller that takes a key from them can't tell.
Expected: `false` when `getentropy` fails, or a variant that never falls back.

```goose
// On a kernel before Linux 3.17 this prints true. Expected: false.
import std;
import os;

fn main() {
    var key: u8[32] = [0; 32];
    print(random_bytes(key));
}
```

Workaround: `shim/random.c`, which returns `false` when `getentropy` fails, so that
`hash::random_bytes` aborts ([decisions](decisions.md)). A fix returns 0 there instead
of opening the device; `random_seed`, which shares the function, has a fallback of its
own.

### Goose has no erasure the C compiler keeps

Found on `v2026.6` (`052dc6f`), 2026-12-20. Status: open; not reported upstream, a
candidate issue.

A key or a password's derivative should be zeroed before its memory is freed or goes
out of scope. In Goose that is a loop or `fill` of zeros on memory nothing reads
again, and Goose emits it to C as it is, where such stores are dead: clang and GCC
remove them at `-O2`, and nothing in the spec or the stdlib promises they stay. No
`volatile`, no `explicit_bzero`, no barrier. Expected: a stdlib function that zeroes
a slice and that no optimization removes, as C11's `memset_s`, `explicit_bzero`, and
Rust's `zeroize` do.

```goose
// The table is dead after the loop, so the C compiler may drop the zeroing.
import std;

fn derive(out: u8[:]) {
    var table: u8[>..] = [];
    table.push_n(7, 1 << 20);
    out[0] = table[out.len];
    for i in table.len { table[i] = 0; }
}

fn main() {
    var k: u8[8] = [0; 8];
    derive(k);
    print(k[0]);
}
```

Workaround: `hash::wipe`, in `shim/wipe.c`, a `memset` followed by an empty `asm`
that may read the memory, or `volatile` stores where the compiler has no GNU `asm`
([decisions](decisions.md)). A fix is one small runtime function, the same few lines.

### Goose has no SHA instructions

Found on `v2026.2` (`3ee3871`), task 001. Status: open; not reported upstream.

SHA-256 of 1 MB runs at 287 MB/s on an Apple M1 Pro, on general-purpose integer
instructions. OpenSSL runs it at 2,343 MB/s with the ARMv8 SHA-256 instructions
(`SHA256H`, `SHA256H2`, `SHA256SU0`, `SHA256SU1`), and at 375 MB/s with them turned off
([results](results.md)). x86-64 has the same kind of instructions (`SHA256RNDS2` and
its kin). Goose has no such operation and no way to ask for one: `simd fn` builds wider
versions on x86-64 only (spec §7.12), and C compilers don't turn a SHA round into
those instructions. Expected: the instructions as operations, or SHA-1 and SHA-256 in
the stdlib that use them where the CPU has them.

```goose
// Each of the 64 rounds of a block, as sha256.goose runs them: about 20
// integer operations, where SHA256H and SHA256H2 do 4 rounds each.
let t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + (g ^ (e & (f ^ g))) + k[t & 63] + x;
let t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & bb) | (c & (a | bb)));
```

Workaround: `shim/sha.h` runs the rounds on the instructions in C, through
`hash.build` and `extern fn` ([decisions](decisions.md)), with the package's Goose
rounds as the fallback. On the M1 Pro, SHA-256 of 1 MB then runs at 2,146 MB/s, and a
SCRAM login's PBKDF2 takes 0.36 ms, where the Goose rounds take 1.79 ms
([results](results.md)). The finding stays open until Goose can reach the
instructions itself (task 003), when the C goes.
