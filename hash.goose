// The package's entry: SHA-1, SHA-256, HMAC-SHA-256, PBKDF2-HMAC-SHA-256,
// scrypt, a bcrypt check, a constant-time compare, and the OS's secure random
// bytes. Bytes in, digests out as fixed arrays.
//
// Nothing here branches on, or indexes memory with, the bytes it hashes or a
// key: only lengths, which aren't secret, steer the code. scrypt's table and
// Blowfish's S-boxes are the exceptions, by their design (scrypt.goose,
// bcrypt.goose).
namespace hash;

import std;
import .sha1;
import .sha256;
import .hmac;
import .random;
import .scrypt;
import .bcrypt;

// Whether SHA-1 and SHA-256 run on the CPU's SHA instructions rather than on
// the package's own rounds: true where the CPU has them, unless the
// environment variable GOOSE_HASH_PORTABLE is set to anything but 0 when the
// process first hashes. The answer holds for the life of the process.
extern fn sha_instructions() -> bool = "gh_sha_instructions";

// Whether a and b hold the same bytes, taking a time that depends on their
// lengths and not on where they differ: for checking a MAC against the one
// expected. Slices of different lengths are unequal at once.
fn equal(a: const u8[:], b: const u8[:]) -> bool {
    guard a.len == b.len else { return false; }
    var diff: u8 = 0;
    for x, i in a { diff |= x ^ b[i]; }
    return diff == 0;
}

// Zeroes `s` with stores the C compiler can't drop as dead (shim/wipe.c): for
// a key or a password's derivative that is about to go out of scope.
extern fn wipe(s: u8[:]) = "gh_wipe8";
extern fn wipe(s: u32[:]) = "gh_wipe32";

fn rotr(x: u32, n: u32) -> u32 { x >> n | x << (32 - n) }

fn rotl(x: u32, n: u32) -> u32 { x << n | x >> (32 - n) }

fn load_be32(s: const u8[:], i: i64) -> u32 {
    let c = s[i..i + 4];
    return (c[0] as u32) << 24 | (c[1] as u32) << 16 | (c[2] as u32) << 8 | c[3];
}

fn store_be32(s: u8[:], i: i64, v: u32) {
    let c = s[i..i + 4];
    c[0] = (v >> 24) as! u8;
    c[1] = (v >> 16) as! u8;
    c[2] = (v >> 8) as! u8;
    c[3] = v as! u8;
}

// The padded end of a message of `total` bytes whose last `tail.len` bytes,
// fewer than 64, are `tail`, as SHA-1 and SHA-256 both pad it (FIPS 180-4
// §5.1.1): the blocks, and their length, 64 or 128.
fn final_blocks(tail: const u8[:], total: u64) -> u8[128], i64 {
    var out: u8[128] = [0; 128];
    copy_from(out[..tail.len], tail);
    out[tail.len] = 0x80;
    let n = if tail.len < 56 { 64 } else { 128 };
    let bits = total << 3;
    for j in 8 { out[n - 1 - j] = (bits >> (8 * j)) as! u8; }
    return out, n;
}

// SHA-1 and SHA-256 take a message shorter than 2^64 bits (FIPS 180-4 §5.1.1):
// 2^61 bytes.
let SHA_MAX_BYTES: u64 = 0x2000000000000000;

// Aborts unless a message of `total` bytes, fewer than SHA_MAX_BYTES, can take
// `more` bytes and stay below it, before anything is hashed.
fn sha_check_length(total: u64, more: i64) {
    guard (more as! u64) < SHA_MAX_BYTES - total else {
        abort("hash: a SHA-1 or SHA-256 message must be shorter than 2^61 bytes");
    }
}
