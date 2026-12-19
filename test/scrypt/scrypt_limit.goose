// scrypt aborts on parameters RFC 7914 §2 doesn't allow, before it derives
// anything: N = 1000, not a power of 2.
import std;
import hash from "../../";
import check from "../";

fn main() {
    var dk: u8[32] = [0; 32];
    hash::scrypt(dk, "password", "NaCl", 1024, 1, 1);
    check::that("N = 1024", true);
    hash::scrypt(dk, "password", "NaCl", 1000, 1, 1);
    check::that("N = 1000: unreachable", false);
}
