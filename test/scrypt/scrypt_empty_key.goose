// scrypt aborts on a key of no bytes, which RFC 7914 §2 doesn't allow, before
// it allocates anything: here N = 2^30 at r = 8, whose 1 TiB table would
// otherwise come first. A key longer than (2^32 - 1) * 32 bytes, the other
// bound, is too long for a test to hold.
import std;
import hash from "../../";
import check from "../";

fn main() {
    var dk: u8[1] = [0; 1];
    hash::scrypt(dk, "password", "NaCl", 16, 1, 1);
    check::that("a key of 1 byte", true);
    hash::scrypt(dk[..0], "password", "NaCl", 1 << 30, 8, 1);
    check::that("a key of no bytes: unreachable", false);
}
