// scrypt aborts on a key of no bytes, which RFC 7914 §2 doesn't allow, before
// it derives anything.
import std;
import hash from "../../";
import check from "../";

fn main() {
    var dk: u8[1] = [0; 1];
    hash::scrypt(dk, "password", "NaCl", 16, 1, 1);
    check::that("a key of 1 byte", true);
    hash::scrypt(dk[..0], "password", "NaCl", 16, 1, 1);
    check::that("a key of no bytes: unreachable", false);
}
