// scrypt (RFC 7914), and the PHC string a password's hash is stored as.
//
// ROMix reads its table at an index taken from the data it mixes, so which
// memory scrypt touches depends on the password: scrypt's design, and the one
// exception to the package's rule of no memory indexed by secret data.
namespace hash;

import std;
import os;
import base64;

fn load_le32(s: const u8[:], i: i64) -> u32 {
    let c = s[i..i + 4];
    return c[0] | (c[1] as u32) << 8 | (c[2] as u32) << 16 | (c[3] as u32) << 24;
}

fn store_le32(s: u8[:], i: i64, v: u32) {
    let c = s[i..i + 4];
    c[0] = v as! u8;
    c[1] = (v >> 8) as! u8;
    c[2] = (v >> 16) as! u8;
    c[3] = (v >> 24) as! u8;
}

// The Salsa20/8 core (RFC 7914 §3) on 16 little-endian words, in place.
fn salsa20_8(b: u32[16]&) {
    var x = b;
    for round in 4 {
        x[4] ^= rotl(x[0] + x[12], 7);
        x[8] ^= rotl(x[4] + x[0], 9);
        x[12] ^= rotl(x[8] + x[4], 13);
        x[0] ^= rotl(x[12] + x[8], 18);
        x[9] ^= rotl(x[5] + x[1], 7);
        x[13] ^= rotl(x[9] + x[5], 9);
        x[1] ^= rotl(x[13] + x[9], 13);
        x[5] ^= rotl(x[1] + x[13], 18);
        x[14] ^= rotl(x[10] + x[6], 7);
        x[2] ^= rotl(x[14] + x[10], 9);
        x[6] ^= rotl(x[2] + x[14], 13);
        x[10] ^= rotl(x[6] + x[2], 18);
        x[3] ^= rotl(x[15] + x[11], 7);
        x[7] ^= rotl(x[3] + x[15], 9);
        x[11] ^= rotl(x[7] + x[3], 13);
        x[15] ^= rotl(x[11] + x[7], 18);
        x[1] ^= rotl(x[0] + x[3], 7);
        x[2] ^= rotl(x[1] + x[0], 9);
        x[3] ^= rotl(x[2] + x[1], 13);
        x[0] ^= rotl(x[3] + x[2], 18);
        x[6] ^= rotl(x[5] + x[4], 7);
        x[7] ^= rotl(x[6] + x[5], 9);
        x[4] ^= rotl(x[7] + x[6], 13);
        x[5] ^= rotl(x[4] + x[7], 18);
        x[11] ^= rotl(x[10] + x[9], 7);
        x[8] ^= rotl(x[11] + x[10], 9);
        x[9] ^= rotl(x[8] + x[11], 13);
        x[10] ^= rotl(x[9] + x[8], 18);
        x[12] ^= rotl(x[15] + x[14], 7);
        x[13] ^= rotl(x[12] + x[15], 9);
        x[14] ^= rotl(x[13] + x[12], 13);
        x[15] ^= rotl(x[14] + x[13], 18);
    }
    for v, i in x { b[i] += v; }
}

// scryptBlockMix (RFC 7914 §4) of the 32r words in `b` into `out`, which must
// not overlap it.
fn scrypt_block_mix(b: const u32[:], out: u32[:], r: i64) {
    assert(b.len == 32 * r && out.len == 32 * r);
    var x: u32[16] = [0; 16];
    copy_from(x, b[b.len - 16..]);
    for i in 2 * r {
        let bi = b[16 * i..16 * i + 16];
        for k in 16 { x[k] ^= bi[k]; }
        salsa20_8(x);
        // Even blocks go to the first half, odd ones to the second.
        let at = 16 * (i / 2 + (i & 1) * r);
        copy_from(out[at..at + 16], x);
    }
}

// scryptROMix (RFC 7914 §5) of the 128r bytes in `b`, in place, with `v`, of
// 32rN words, for its table and `xy`, of 64r, for scratch.
fn scrypt_romix(b: u8[:], r: i64, n: i64, v: u32[:], xy: u32[:]) {
    let w = 32 * r;
    assert(b.len == 4 * w && v.len == n * w && xy.len == 2 * w);
    let x = xy[..w];
    let y = xy[w..];
    for i in w { x[i] = load_le32(b, 4 * i); }
    for i in n {
        let vi = v[i * w..i * w + w];
        copy_from(vi, x);
        scrypt_block_mix(vi, x, r);
    }
    // Integerify: the last 64-byte block's first 8 bytes, little-endian.
    let last = w - 16;
    let mask = (n - 1) as! u64;
    for i in n {
        let j = ((x[last] | (x[last + 1] as u64) << 32) & mask) as! i64;
        let vj = v[j * w..j * w + w];
        for k in w { y[k] = x[k] ^ vj[k]; }
        scrypt_block_mix(y, x, r);
    }
    for k in w { store_le32(b, 4 * k, x[k]); }
}

// Whether RFC 7914 §2 allows N, r, and p: N a power of 2 above 1 and below
// 2^(16r), r and p positive, and p at most (2^32 - 1) * 32 / (128r), which
// is r * p below 2^30. N is also kept to 128rN bytes below 2^62, so no size
// overflows.
fn scrypt_valid(n: i64, r: i64, p: i64) -> bool {
    guard r >= 1 && p >= 1 && p <= ((1 << 30) - 1) / r else { return false; }
    guard n > 1 && (n & (n - 1)) == 0 && n <= (1 << 55) / r else { return false; }
    return r >= 4 || n < 1 << (16 * r);
}

// Fills `out`, 1 to (2^32 - 1) * 32 bytes, with the key scrypt derives from
// password and salt at cost N, block size r, and parallelism p. It holds
// 128r(N + p + 2) bytes for as long as it runs, wipes them, and gives them back
// to the OS before it returns; its time grows with rNp.
fn scrypt(out: u8[:], password: const u8[:], salt: const u8[:], n: i64, r: i64, p: i64) {
    scrypt_derive(out, password, salt, n, r, p);
    // A thread keeps the pages its stacks once used, so a server would hold
    // 64 MB for good after one hash, and again for a hash from a deeper call.
    // Only here, once scrypt_derive's buffers have ended, are they unused.
    // The next hash takes fresh pages, so a refusal by the OS costs memory only.
    trim_memory();
}

fn scrypt_derive(out: u8[:], password: const u8[:], salt: const u8[:], n: i64, r: i64, p: i64) {
    guard out.len >= 1 else { abort("hash::scrypt: the key must be at least 1 byte"); }
    pbkdf2_sha256_check_length(out.len);
    guard scrypt_valid(n, r, p) else {
        abort("hash::scrypt: N must be a power of 2 above 1 and below 2^(16r), and r * p below 2^30");
    }
    // Each buffer is sized once, so no reallocation leaves an unwiped copy.
    let size = 128 * r;
    var b: u8[>..] = [];
    b.push_n(0, size * p);
    defer wipe(b);
    pbkdf2_sha256(b, password, salt, 1);
    var v: u32[>..] = [];
    v.push_n(0, 32 * r * n);
    defer wipe(v);
    var xy: u32[>..] = [];
    xy.push_n(0, 64 * r);
    defer wipe(xy);
    for i in p { scrypt_romix(b[i * size..i * size + size], r, n, v, xy); }
    pbkdf2_sha256(out, password, b, 1);
}

// The most a PHC string may ask of scrypt_verify, checked before it derives
// anything: 128rN bytes of table, 128r(p + 2) for the p blocks and the
// scratch, and p times the table of work. The defaults, ln=16, r=8, p=2, take
// a 64 MiB table, 4 KiB of blocks, and 128 MiB of work; ln=18, r=8, p=1, a
// common setting elsewhere, takes the whole table limit.
let SCRYPT_PHC_MAX_TABLE:  i64 = 1 << 28;
let SCRYPT_PHC_MAX_BLOCKS: i64 = 1 << 24;
let SCRYPT_PHC_MAX_WORK:   i64 = 1 << 30;

// A PHC string's salt is 1 to 64 bytes, and its key 16 to 64: at most 86
// characters of base64 each.
let SCRYPT_PHC_MIN_KEY:  i64 = 16;
let SCRYPT_PHC_MAX_TEXT: i64 = 86;

// The longest string scrypt_verify's grammar takes, refused before it is
// split: "$scrypt$ln=,r=,p=$$", 19 bytes, three parameters of at most 9
// digits, and two fields of at most 86 characters.
let SCRYPT_PHC_MAX_LEN: i64 = 19 + 3 * 9 + 2 * 86;

fn scrypt_phc_allows(ln: i64, r: i64, p: i64) -> bool {
    guard ln >= 1 && ln <= 20 && r >= 1 && r <= SCRYPT_PHC_MAX_BLOCKS / 128 && p >= 1 else {
        return false;
    }
    // With r at most 2^17 and N at most 2^20, the table's size fits; p is
    // compared by division, so it can't overflow.
    let n = 1 << ln;
    let table = 128 * r * n;
    guard table <= SCRYPT_PHC_MAX_TABLE && p <= SCRYPT_PHC_MAX_BLOCKS / (128 * r) - 2 else {
        return false;
    }
    return p <= SCRYPT_PHC_MAX_WORK / table && scrypt_valid(n, r, p);
}

// Appends a PHC string for `password`, `$scrypt$ln=16,r=8,p=2$<salt>$<key>`:
// scrypt at N = 2^ln, with a 16-byte salt from random_bytes and a 32-byte key,
// both in base64 without padding. Parameters beyond what scrypt_verify accepts
// abort, since such a string could never be verified.
fn scrypt_hash(out: u8[>..]&, password: const u8[:], ln: i64 = 16, r: i64 = 8, p: i64 = 2) {
    guard scrypt_phc_allows(ln, r, p) else {
        abort("hash::scrypt_hash: the parameters are beyond what scrypt_verify accepts");
    }
    var salt: u8[16] = [0; 16];
    random_bytes(salt);
    var key: u8[32] = [0; 32];
    defer wipe(key);
    scrypt(key, password, salt, 1 << ln, r, p);
    format(out, "$scrypt$ln=", ln, ",r=", r, ",p=", p, "$");
    phc_base64(out, salt);
    out.push('$');
    phc_base64(out, key);
}

// Whether `password` is the one `phc`, a string scrypt_hash made, was made
// from. The key is compared with `equal`. A string that isn't of that form,
// or asks for more than the limits above, is false, without deriving anything.
fn scrypt_verify(password: const u8[:], phc: const u8[:]) -> bool {
    guard phc.len <= SCRYPT_PHC_MAX_LEN else { return false; }
    let f = split(phc, '$');
    guard f.len == 5 && f[0].len == 0 && f[1] == "scrypt" else { return false; }
    let params = split(f[2], ',');
    guard params.len == 3 else { return false; }
    let ln, lok = phc_param(params[0], "ln=");
    let r, rok = phc_param(params[1], "r=");
    let p, pok = phc_param(params[2], "p=");
    guard lok && rok && pok && scrypt_phc_allows(ln, r, p) else { return false; }
    guard f[3].len <= SCRYPT_PHC_MAX_TEXT && f[4].len <= SCRYPT_PHC_MAX_TEXT else { return false; }
    // 86 characters decode to at most 64 bytes. Malformed base64 leaves key empty
    // after decoding into it, and growing an array never moves it, so growing
    // key to 64 bytes before the wipe covers whatever was decoded.
    var salt: u8[>..] = [];
    var key:  u8[>..] = [];
    defer {
        key.resize(64, 0);
        wipe(key);
    }
    guard phc_unbase64(salt, f[3]) && phc_unbase64(key, f[4]) else { return false; }
    guard salt.len >= 1 && key.len >= SCRYPT_PHC_MIN_KEY else { return false; }
    var got: u8[64] = [0; 64];
    defer wipe(got);
    let dk = got[..key.len];
    scrypt(dk, password, salt, 1 << ln, r, p);
    return equal(dk, key);
}

// The value of `s`, `name` followed by a decimal of 1 to 9 digits with no
// leading zero, and whether it is one.
fn phc_param(s: const u8[:], name: const u8[:]) -> i64, bool {
    guard starts_with(s, name) else { return 0, false; }
    let d = s[name.len..];
    guard d.len >= 1 && d.len <= 9 && (d[0] != '0' || d.len == 1) else { return 0, false; }
    var v = 0;
    for c in d {
        guard c >= '0' && c <= '9' else { return 0, false; }
        v = v * 10 + (c - '0');
    }
    return v, true;
}

// PHC's B64: standard base64 without its '=' padding.
fn phc_base64(out: u8[>..]&, data: const u8[:]) {
    base64::encode(out, data);
    var end = out.len;
    while end > 0 && out[end - 1] == '=' { end -= 1; }
    out.resize(end);
}

// Appends the bytes PHC's B64 `text` holds, and returns whether it is valid.
fn phc_unbase64(out: u8[>..]&, text: const u8[:]) -> bool {
    guard text.len % 4 != 1 && find(text, "=") < 0 else { return false; }
    var padded: u8[>..] = [];
    padded.append(text);
    padded.push_n('=', (4 - text.len % 4) % 4);
    return base64::decode(out, padded);
}
