// A thread doesn't keep the memory scrypt worked in. Read from Linux's
// /proc/self/statm; elsewhere there is no such file, and nothing to compare.
import std;
import os;
import hash from "../../";
import check from "../";

// The resident pages, statm's second number, or -1 without the file.
fn resident() -> i64 {
    var text: u8[>..] = [];
    guard read_file("/proc/self/statm", text) else { return -1; }
    let f = split(text, ' ');
    var pages = 0;
    for c in f[1] { pages = pages * 10 + (c - '0'); }
    return pages;
}

fn main() {
    let before = resident();
    var dk: u8[32] = [0; 32];
    // A table of 64 MiB: 16,384 pages of 4 KiB, or 1,024 of 64 KiB.
    hash::scrypt(dk, "password", "NaCl", 1 << 16, 8, 1);
    check::that("the table goes back to the OS", before < 0 || resident() - before < 512);
}
