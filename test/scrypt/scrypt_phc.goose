// scrypt's PHC strings: RFC 7914's second vector written as one, a hash made
// and checked, and strings scrypt_verify must refuse without deriving a key.
import std;
import hash from "../../";
import check from "../";

// RFC 7914 §12's "password", "NaCl", N = 1024, r = 8, p = 16, 64-byte key.
let RFC = "$scrypt$ln=10,r=8,p=16$TmFDbA$/bq+HJ00cgB4VucZDQHp/nxq18vII3gw53N2Y0s3MWIurzDZLiKjiG/xCSedmDDaxyevuUqD7m2DYMvfoswGQA";

// "correct horse" at ln=4, r=8, p=1, with the salt bytes 0 to 15, from
// Python's hashlib.scrypt. Each string refused below differs from it in one
// part.
let SALT = "AAECAwQFBgcICQoLDA0ODw";
let KEY = "Q7EcH175P/kcU7JE2HRU+qTRrq/BS6UbCRYPdBaC5y8";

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
    rejects("512 MiB of table, ln=19, r=8", str("$scrypt$ln=19,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("ln=21, r=1", str("$scrypt$ln=21,r=1,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("more than 2^30 bytes of work, ln=16, r=8, p=17",
            str("$scrypt$ln=16,r=8,p=17$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("N not below 2^(16r), ln=16, r=1", str("$scrypt$ln=16,r=1,p=1$AAECAwQFBgcICQoLDA0ODw$", KEY));
    rejects("padding", str("$scrypt$ln=4,r=8,p=1$AAECAwQFBgcICQoLDA0ODw==$", KEY));
    rejects("a character outside base64", str("$scrypt$ln=4,r=8,p=1$AAECAwQFBgcICQoLDA0OD*$", KEY));
    rejects("base64 one character past a group", str("$scrypt$ln=4,r=8,p=1$AAECA$", KEY));
    rejects("a key of 15 bytes", "$scrypt$ln=4,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$AAECAwQFBgcICQoLDA0O");
    rejects("a salt of 65 bytes", str("$scrypt$ln=4,r=8,p=1$", check::repeat('A', 87), "$", KEY));
}
