// scrypt against RFC 7914's vectors: the Salsa20/8 core (§8), scryptBlockMix
// (§9), scryptROMix (§10), and scrypt itself (§12). §12's fourth vector, at
// N = 2^20 and r = 8, needs 1 GiB and is left out.
import std;
import hash from "../../";
import check from "../";

fn unhex(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i = 0;
    while i + 1 < s.len {
        let hi = find("0123456789abcdef", s[i..i + 1]);
        let lo = find("0123456789abcdef", s[i + 1..i + 2]);
        out.push((hi * 16 + lo) as! u8);
        i += 2;
    }
    return out;
}

fn le_words(s: const u8[:]) -> u32[>..] {
    let b = unhex(s);
    var out: u32[>..] = [];
    for i in b.len / 4 { out.push(hash::load_le32(b, 4 * i)); }
    return out;
}

fn bytes(w: const u32[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.push_n(0, 4 * w.len);
    for v, i in w { hash::store_le32(out, 4 * i, v); }
    return out;
}

let BLOCKMIX_IN = "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad89f68f4811d1e87bcc3bd7400a9ffd29094f0184639574f39ae5a1315217bcd7894991447213bb226c25b54da86370fbcd984380374666bb8ffcb5bf40c254b067d27c51ce4ad5fed829c90b505a571b7f4d1cad6a523cda770e67bceaaf7e89";

fn main() {
    var x: u32[16] = [0; 16];
    copy_from(x, le_words("7e879a214f3ec9867ca940e641718f26baee555b8c61c1b50df846116dcd3b1dee24f319df9b3d8514121e4b5ac5aa3276021d2909c74829edebc68db8b8c25e"));
    hash::salsa20_8(x);
    check::digest("Salsa20/8 core (§8)", bytes(x),
                  "a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f81");

    let b = le_words(BLOCKMIX_IN);
    var y: u32[32] = [0; 32];
    hash::scrypt_block_mix(b, y, 1);
    check::digest("scryptBlockMix, r = 1 (§9)", bytes(y),
                  "a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f8120edc975323881a80540f64c162dcd3c21077cfe5f8d5fe2b1a4168f953678b77d3b3d803b60e4ab920996e59b4d53b65d2a225877d5edf5842cb9f14eefe425");

    var mixed = unhex(BLOCKMIX_IN);
    var v:  u32[512] = [0; 512];
    var xy: u32[64]  = [0; 64];
    hash::scrypt_romix(mixed, 1, 16, v, xy);
    check::digest("scryptROMix, r = 1, N = 16 (§10)", mixed,
                  "79ccc193629debca047f0b70604bf6b62ce3dd4a9626e355fafc6198e6ea2b46d58413673b99b029d665c357601fb426a0b2f4bba200ee9f0a43d19b571a9c71ef1142e65d5a266fddca832ce59faa7cac0b9cf1be2bffca300d01ee387619c4ae12fd4438f203a0e4e1c47ec314861f4e9087cb33396a6873e8f9d2539a4b8e");

    var dk: u8[64] = [0; 64];
    hash::scrypt(dk, "", "", 16, 1, 1);
    check::digest("\"\", \"\", N = 16, r = 1, p = 1", dk,
                  "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906");
    hash::scrypt(dk, "password", "NaCl", 1024, 8, 16);
    check::digest("\"password\", \"NaCl\", N = 1024, r = 8, p = 16", dk,
                  "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640");
    hash::scrypt(dk, "pleaseletmein", "SodiumChloride", 16384, 8, 1);
    check::digest("\"pleaseletmein\", \"SodiumChloride\", N = 16384, r = 8, p = 1", dk,
                  "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887");
    // Each 32-byte block of the final PBKDF2 stands alone.
    var short: u8[20] = [0; 20];
    hash::scrypt(short, "pleaseletmein", "SodiumChloride", 16384, 8, 1);
    check::that("its first 20 bytes alone", short == dk[..20]);

    var w: u8[5] = [1; 5];
    hash::wipe(w[1..4]);
    check::that("wipe zeroes its slice, and nothing past it",
                w[0] == 1 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 1);
    var words: u32[3] = [0xffffffff; 3];
    hash::wipe(words[..2]);
    check::that("and slices of words", words[0] == 0 && words[1] == 0 && words[2] == 0xffffffff);
}
