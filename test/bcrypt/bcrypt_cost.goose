// bcrypt_cost on hashes it reads and on strings it refuses, each of which
// bcrypt_verify then refuses without deriving anything. Each refused string
// differs in one part from Openwall's vector for "U*U".
import std;
import hash from "../../";
import check from "../";

let GOOD = "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
let SALT = "CCCCCCCCCCCCCCCCCCCCC.";
let HASH = "E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";

fn cost(label: const u8[:], stored: const u8[:], want: i64) {
    let got = hash::bcrypt_cost(stored);
    if got == want { print(label, ": ", got); }
    else { print(label, ": ", got, ", expected ", want, ": FAILED"); }
    assert(got == want);
}

fn refuses(label: const u8[:], stored: const u8[:]) {
    check::that(label, hash::bcrypt_cost(stored) == -1 && !hash::bcrypt_verify("U*U", stored));
}

// GOOD with the character at `at` replaced by `c`.
fn with(at: i64, c: u8) -> u8[>..] {
    var s: u8[>..] = [];
    s.append(GOOD);
    s[at] = c;
    return s;
}

fn main() {
    cost("$2a$05$", GOOD, 5);
    cost("$2b$05$", str("$2b$05$", SALT, HASH), 5);
    cost("$2y$05$", str("$2y$05$", SALT, HASH), 5);
    cost("cost 4, the least", str("$2b$04$", SALT, HASH), 4);
    cost("cost 10", str("$2b$10$", SALT, HASH), 10);
    cost("cost 31, the most", str("$2b$31$", SALT, HASH), 31);
    check::that("the vector verifies", hash::bcrypt_verify("U*U", GOOD));

    refuses("$2x$", with(2, 'x'));
    refuses("$2c$", with(2, 'c'));
    refuses("$2A$", with(2, 'A'));
    refuses("$3a$", with(1, '3'));
    refuses("$2$, without a letter", str("$2$05$", SALT, HASH));
    refuses("no leading $", GOOD[1..]);
    refuses("another character for the leading $", with(0, '#'));
    refuses("another character for the $ after the version", with(3, '_'));
    refuses("another character for the $ after the cost", with(6, '_'));
    refuses("cost 3", str("$2b$03$", SALT, HASH));
    refuses("cost 32", str("$2b$32$", SALT, HASH));
    refuses("cost 99", str("$2b$99$", SALT, HASH));
    refuses("cost 00", str("$2b$00$", SALT, HASH));
    refuses("one digit of cost", str("$2b$5$", SALT, HASH));
    refuses("three digits of cost", str("$2b$005$", SALT, HASH)[..60]);
    refuses("a sign in the cost", str("$2b$+5$", SALT, HASH));
    refuses("a space in the cost", str("$2b$ 5$", SALT, HASH));
    refuses("a letter in the cost", str("$2b$0a$", SALT, HASH));
    refuses("the byte after 9 in the cost, 0:", str("$2b$0:$", SALT, HASH));
    refuses("the byte before 0 in the cost, 1/", str("$2b$1/$", SALT, HASH));

    refuses("59 bytes", GOOD[..59]);
    refuses("61 bytes, a character after the hash", str(GOOD, "e"));
    refuses("a newline after the hash", str(GOOD, "\n"));
    refuses("a NUL after the hash", str(GOOD, "\0"));
    refuses("a $ after the hash", str(GOOD, "$"));
    refuses("empty", "");
    refuses("the salt alone", str("$2b$05$", SALT));
    refuses("a $ between the salt and the hash", str("$2b$05$", SALT, "$", HASH[..30]));

    refuses("standard base64's + in the salt", with(7, '+'));
    refuses("standard base64's = at the hash's end", with(59, '='));
    refuses("a - in the hash", with(40, '-'));
    refuses("a * in the salt", with(10, '*'));
    refuses("a NUL in the salt", with(10, 0));
    refuses("a byte above 0x7F in the hash", with(45, 0xC3));
    refuses("a space in the hash", with(45, ' '));

    // The salt's 22nd character holds 2 bits of the salt and 4 that must be
    // zero; the hash's 31st holds 4 bits and 2 that must be zero. bcrypt
    // writes them zero, and OpenBSD, which compares the string it computes
    // with the stored one, refuses a string with any of them set.
    refuses("the salt's last character with spare bits set, / for .", with(28, '/'));
    refuses("the salt's last character with spare bits set, D for .", with(28, 'D'));
    refuses("the salt's last character with the top spare bit alone set, 2 for .", with(28, '2'));
    cost("the salt's last character another with spare bits clear, O for .", with(28, 'O'), 5);
    check::that("which doesn't match", !hash::bcrypt_verify("U*U", with(28, 'O')));
    refuses("the hash's last character with spare bits set, X for W", with(59, 'X'));
    refuses("the hash's last character with spare bits set, Z for W", with(59, 'Z'));
    cost("the hash's last character another with spare bits clear, S for W", with(59, 'S'), 5);
    check::that("which doesn't match", !hash::bcrypt_verify("U*U", with(59, 'S')));
}
