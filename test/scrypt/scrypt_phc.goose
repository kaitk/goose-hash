// scrypt's PHC strings: RFC 7914's second vector written as one, a hash made
// and checked, and strings scrypt_verify must refuse without deriving a key.
import std;
import hash from "../../";
import check from "../";

// RFC 7914 §12's "password", "NaCl", N = 1024, r = 8, p = 16, 64-byte key.
let RFC = "$scrypt$ln=10,r=8,p=16$TmFDbA$/bq+HJ00cgB4VucZDQHp/nxq18vII3gw53N2Y0s3MWIurzDZLiKjiG/xCSedmDDaxyevuUqD7m2DYMvfoswGQA";

// "correct horse" at ln=4, r=8, p=1, with the salt bytes 0 to 15, from
// Python's hashlib.scrypt, as are the keys below of other lengths and salts.
// Each string refused below differs from it in one part.
let SALT = "AAECAwQFBgcICQoLDA0ODw";
let KEY = "Q7EcH175P/kcU7JE2HRU+qTRrq/BS6UbCRYPdBaC5y8";
let KEY15 = "Q7EcH175P/kcU7JE2HRU";
let KEY16 = "Q7EcH175P/kcU7JE2HRU+g";
let KEY64 = "Q7EcH175P/kcU7JE2HRU+qTRrq/BS6UbCRYPdBaC5y+H4rrRy8VEsWROWmDcRVDYoZP9PplwgGixxiWEFlQPNg";
let KEY65 = "Q7EcH175P/kcU7JE2HRU+qTRrq/BS6UbCRYPdBaC5y+H4rrRy8VEsWROWmDcRVDYoZP9PplwgGixxiWEFlQPNmU";
// The salt bytes 0 to 63 and 0 to 64, with their 32-byte keys, and the key
// with an empty salt.
let SALT64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw";
let KEY_SALT64 = "MhNFjv7ZHLwjkq+7BMVJsKBTrn5AFxlWNjQ/dgn5LTc";
let SALT65 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A";
let KEY_SALT65 = "zsX+ZQeXzCtrVyq4eYj/Juh3SKrAp5bXpZPaJtCcFHY";
let KEY_NO_SALT = "7qHhIOVNMjHfZ1BvDhkOe/R6v2kPJotSAJNwYOwepEs";

fn rejects(label: const u8[:], phc: const u8[:]) {
    check::that(label, !hash::scrypt_verify("correct horse", phc));
}

fn main() {
    check::that("RFC 7914's vector as a PHC string", hash::scrypt_verify("password", RFC));
    check::that("the same, another password", !hash::scrypt_verify("Password", RFC));
    var flipped: u8[>..] = [];
    flipped.append(RFC);
    flipped[flipped.len - 1] = 'Q';
    check::that("the same, a bit of the key flipped", !hash::scrypt_verify("password", flipped));

    var a: u8[>..] = [];
    hash::scrypt_hash(a, "correct horse", 4, 8, 1);
    check::that("a hash at ln=4, r=8, p=1 has the PHC form",
                starts_with(a, "$scrypt$ln=4,r=8,p=1$") && a.len == 21 + 22 + 1 + 43 &&
                    a[43] == '$');
    check::that("it verifies its password", hash::scrypt_verify("correct horse", a));
    check::that("and no other", !hash::scrypt_verify("correct horsf", a));
    var b: u8[>..] = [];
    hash::scrypt_hash(b, "correct horse", 4, 8, 1);
    check::that("a second hash of it has another salt", a[21..43] != b[21..43]);

    check::that("hashlib's hash of \"correct horse\"",
                hash::scrypt_verify("correct horse", str("$scrypt$ln=4,r=8,p=1$", SALT, "$", KEY)));
    rejects("another algorithm", str("$scrypt2$ln=4,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("no leading $", str("scrypt$ln=4,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("a field more", str("$scrypt$v=1$ln=4,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("the parameters in another order", str("$scrypt$r=8,ln=4,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("a leading zero", str("$scrypt$ln=04,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("a sign", str("$scrypt$ln=+4,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("ln=0", str("$scrypt$ln=0,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    // Asked of the limits themselves: KEY is another setting's, so scrypt_verify
    // would be false without them.
    check::that("512 MiB of table, ln=19, r=8", !hash::scrypt_phc_allows(19, 8, 1));
    rejects("ln=21, r=1", str("$scrypt$ln=21,r=1,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    check::that("more than 2^30 bytes of work, ln=16, r=8, p=17",
                !hash::scrypt_phc_allows(16, 8, 17) && hash::scrypt_phc_allows(16, 8, 16));
    rejects("N not below 2^(16r), ln=16, r=1", str("$scrypt$ln=16,r=1,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("padding", str("$scrypt$ln=4,r=8,p=1$AAECAwQFBgcICQoLDA0ODw==$", KEY));
    rejects("a character outside base64", str("$scrypt$ln=4,r=8,p=1$AAECAwQFBgcICQoLDA0OD*$", KEY));
    rejects("base64 one character past a group", str("$scrypt$ln=4,r=8,p=1$AAECA$", KEY));

    // hashlib's keys and salts at the bounds, so a refusal can't be the key's.
    let H = "$scrypt$ln=4,r=8,p=1$";
    check::that("a key of 16 bytes", hash::scrypt_verify("correct horse", str(H, SALT, "$", KEY16)));
    check::that("a key of 64 bytes", hash::scrypt_verify("correct horse", str(H, SALT, "$", KEY64)));
    check::that("a salt of 64 bytes", hash::scrypt_verify("correct horse", str(H, SALT64, "$", KEY_SALT64)));
    rejects("a key of 15 bytes", str(H, SALT, "$", KEY15));
    rejects("a key of 65 bytes", str(H, SALT, "$", KEY65));
    rejects("a key whose last character is outside base64", str(H, SALT, "$", KEY[..KEY.len - 1], "*"));
    rejects("a salt of 65 bytes", str(H, SALT65, "$", KEY_SALT65));
    rejects("an empty salt", str(H, "$", KEY_NO_SALT));

    // N = 2, r = 2^20, p = 4: a 256 MiB table, within the work limit, but 768
    // MiB of blocks and scratch.
    rejects("768 MiB of blocks, ln=1, r=1048576, p=4", str("$scrypt$ln=1,r=1048576,p=4$", SALT, "$", KEY));
    check::that("the same, by the blocks limit alone",
                !hash::scrypt_phc_allows(1, 1 << 20, 4) && hash::scrypt_phc_allows(1, 1 << 20 >> 7, 4));
    // A 256 MiB table and 3 KiB of blocks, as hashes made elsewhere may ask.
    check::that("ln=18, r=8, p=1", hash::scrypt_phc_allows(18, 8, 1));
    // 128 * 2^15 * (2 + 2) bytes is 16 MiB exactly.
    check::that("16 MiB of blocks, ln=1, r=2^15, p=2", hash::scrypt_phc_allows(1, 1 << 15, 2));
    check::that("a block more, p=3", !hash::scrypt_phc_allows(1, 1 << 15, 3));
    check::that("the defaults", hash::scrypt_phc_allows(16, 8, 2));
    check::that("ln=0, -1, 21", !hash::scrypt_phc_allows(0, 8, 1) && !hash::scrypt_phc_allows(-1, 8, 1) &&
                                    !hash::scrypt_phc_allows(21, 1, 1));
    check::that("r=0, -8, 2^62", !hash::scrypt_phc_allows(4, 0, 1) && !hash::scrypt_phc_allows(4, -8, 1) &&
                                     !hash::scrypt_phc_allows(4, 1 << 62, 1));
    check::that("p=0, -1, 2^62", !hash::scrypt_phc_allows(4, 8, 0) && !hash::scrypt_phc_allows(4, 8, -1) &&
                                     !hash::scrypt_phc_allows(4, 8, 1 << 62));

    let longest = str("$scrypt$ln=999999999,r=999999999,p=999999999$", check::repeat('A', 86), "$",
                      check::repeat('A', 86));
    check::that("the longest string the grammar takes is the length limit",
                longest.len == hash::SCRYPT_PHC_MAX_LEN);
    // No longer string parses, so the limit only spares the split.
    rejects("a string past the limit", str(longest, "$"));
}
