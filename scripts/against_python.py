#!/usr/bin/env python3
"""Checks the package against Python's hashlib and hmac on random inputs.

Writes N random cases of each operation to build/digest (test/digest.goose) in
one run, and fails on the first answer that differs from Python's: SHA-1,
SHA-256, and HMAC-SHA-256 one-shot, SHA-256 and HMAC-SHA-256 streamed with the
input cut at random offsets, PBKDF2-HMAC-SHA-256 at random iteration counts and
lengths, the compare on equal slices, slices that differ in one byte, and
slices of different lengths, and scrypt at N up to 256, r up to 4, and p up to
3. Lengths cluster around the 64-byte block, where
padding takes one block or two and an HMAC key is hashed first; a few inputs run
to 100 KB. Seeded for repeatability.

bcrypt_verify is checked against hashes from libxcrypt's crypt_rn, through
ctypes, where the system has a libcrypt that makes them, as Linux's does;
elsewhere it says so and goes on without them.

The cases run twice: on the rounds the package picks for this CPU, then with
GOOSE_HASH_PORTABLE=1, on its own rounds. Each run first asks digest which
rounds it is on, and fails if that isn't what the CPU should give: the SHA
instructions on macOS on arm64, and on Linux where /proc/cpuinfo lists them.
Elsewhere the answer is printed but not checked; --expect sets it, for an
emulator whose CPU differs from the one /proc/cpuinfo describes.

    scripts/against_python.py [DIGEST] [--cases N] [--seed S] [--expect ROUNDS]
"""

import argparse
import ctypes
import ctypes.util
import hashlib
import hmac
import os
import platform
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def length(r):
    return r.choice((0, 1, r.randrange(54, 74), r.randrange(118, 138),
                     r.randrange(300), r.randrange(100_000)))


def key_length(r):
    return r.choice((0, 1, r.randrange(30, 34), r.randrange(60, 68), r.randrange(200)))


def h(b):
    return b.hex() or "-"


def cuts(r, n):
    return sorted(r.randrange(n + 1) for _ in range(r.randrange(5)))


def cases(r, n):
    """Yields each case's line for digest and the answer Python gives."""
    for _ in range(n):
        data = r.randbytes(length(r))
        yield f"sha1 {h(data)}", hashlib.sha1(data).hexdigest()
        yield f"sha256 {h(data)}", hashlib.sha256(data).hexdigest()
        c = ",".join(map(str, cuts(r, len(data)))) or "-"
        yield f"sha256-stream {h(data)} {c}", hashlib.sha256(data).hexdigest()

        key = r.randbytes(key_length(r))
        mac = hmac.new(key, data, "sha256").hexdigest()
        yield f"hmac {h(key)} {h(data)}", mac
        yield f"hmac-stream {h(key)} {h(data)} {c}", mac

        password = r.randbytes(key_length(r))
        salt = r.randbytes(r.randrange(40))
        iterations = r.choice((1, 2, r.randrange(1, 100)))
        size = r.choice((1, 31, 32, 33, 64, r.randrange(1, 100)))
        dk = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, size)
        yield f"pbkdf2 {h(password)} {h(salt)} {iterations} {size}", dk.hex()

        a = r.randbytes(r.randrange(65))
        b = bytearray(a)
        kind = r.randrange(3)
        if kind == 1 and b:
            b[r.randrange(len(b))] ^= 1 << r.randrange(8)
        elif kind == 2:
            b = b + b"\x00" if r.random() < 0.5 or not b else b[:-1]
        yield f"equal {h(a)} {h(bytes(b))}", "1" if a == bytes(b) else "0"

        n = 1 << r.randrange(1, 9)
        br = r.randrange(1, 5)
        p = r.randrange(1, 4)
        size = r.choice((16, 32, 33, 64, r.randrange(1, 100)))
        dk = hashlib.scrypt(password, salt=salt, n=n, r=br, p=p, dklen=size)
        yield f"scrypt {h(password)} {h(salt)} {n} {br} {p} {size}", dk.hex()
    # Postgres's default iteration count, as SCRAM-SHA-256 uses it.
    yield ("pbkdf2 70656e63696c 41a4ca9ce7b39d9ef3b1 4096 32",
           hashlib.pbkdf2_hmac("sha256", b"pencil", bytes.fromhex("41a4ca9ce7b39d9ef3b1"),
                               4096, 32).hex())


BCRYPT64 = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def bcrypt64(data):
    """data in bcrypt's base64: its alphabet, the standard bit order, no padding,
    and the bits past the last byte zero."""
    n = (8 * len(data) + 5) // 6
    bits = int.from_bytes(data, "big") << (6 * n - 8 * len(data))
    return bytes(BCRYPT64[(bits >> 6 * (n - 1 - i)) & 63] for i in range(n))


def libxcrypt():
    """A function that hashes a password with libxcrypt's crypt_rn, or None
    where the system has no libcrypt that makes bcrypt hashes, as on macOS and
    Windows. Python's own crypt module is gone since 3.13."""
    try:
        f = ctypes.CDLL(ctypes.util.find_library("crypt") or "libcrypt.so.1").crypt_rn
    except (OSError, AttributeError):
        return None
    f.restype = ctypes.c_char_p
    f.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int)
    data = ctypes.create_string_buffer(32768)  # libxcrypt's struct crypt_data

    def crypt(password, setting):
        return f(password, setting, data, len(data))

    want = b"$2b$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"
    return crypt if crypt(b"U*U", want[:29]) == want else None


def bcrypt_cases(r, n, crypt):
    """Yields each bcrypt case's line for digest and the answer it must give,
    for hashes libxcrypt makes at cost 4 or 5 from random passwords and salts:
    the password, which matches unless it is over 72 bytes or the hash is $2x$
    or one of crypt_blowfish's $2a$ hashes that differ from $2b$'s; another
    password, or a long one's first 72 bytes; and now and then the hash with
    its salt's spare bits set, which never matches."""
    for _ in range(n):
        size = r.choice((0, 1, r.randrange(2, 72), 71, 72, 73, r.randrange(74, 100)))
        # Bytes with the top bit set, and \xff most of all, are where $2x$
        # and crypt_blowfish's $2a$ differ from $2b$.
        pool = r.choice((range(1, 256), range(0x20, 0x7F), b"\xffa\xa3"))
        password = bytes(r.choice(pool) for _ in range(size))
        if r.randrange(8) == 0:
            # 4m - 1 bytes, all \xff but the last, which has its top bit set:
            # with the NUL after them, crypt_blowfish's $2a$ safety measure
            # changes the hash.
            size = 4 * r.randrange(1, 19) - 1
            password = b"\xff" * (size - 1) + bytes([r.randrange(0x80, 0x100)])
        cost = r.choice((4, 4, 4, 5))
        variant = r.choice("abxy")
        tail = b"%02d$" % cost + bcrypt64(r.randbytes(16))
        stored = crypt(password, f"$2{variant}$".encode() + tail)

        def want(p):
            # libxcrypt cuts p at 72 bytes, as stored was made.
            same = crypt(p, b"$2b$" + tail)[7:] == stored[7:]
            return variant != "x" and len(p) <= 72 and same

        def line(p, s, ok):
            return f"bcrypt {h(p)} {h(s)}", "1" if ok else "0"

        yield line(password, stored, want(password))
        if size > 72:
            yield line(password[:72], stored, want(password[:72]))
        elif size > 0:
            other = bytearray(password)
            i = r.randrange(size)
            other[i] = other[i] % 255 + 1
            yield line(bytes(other), stored, False)
        else:
            yield line(b"x", stored, False)
        if r.randrange(4) == 0:
            spoiled = bytearray(stored)
            spoiled[28] = BCRYPT64[BCRYPT64.index(stored[28]) | r.randrange(1, 16)]
            yield line(password, bytes(spoiled), False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("digest", nargs="?", default=os.path.join(ROOT, "build", "digest"))
    ap.add_argument("--cases", type=int, default=300)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--expect", choices=("instructions", "portable"),
                    help="the rounds the first run must be on, in place of the CPU's check")
    args = ap.parse_args()
    r = random.Random(args.seed)
    all_cases = list(cases(r, args.cases))
    crypt = libxcrypt()
    if crypt:
        all_cases += bcrypt_cases(r, args.cases, crypt)
    else:
        print("against_python: no libxcrypt here, so bcrypt goes unchecked")
    lines, want = zip(*all_cases)
    lines, want = ("path",) + lines, (None,) + want
    for portable in (False, True):
        env = {k: v for k, v in os.environ.items() if k != "GOOSE_HASH_PORTABLE"}
        if portable:
            env["GOOSE_HASH_PORTABLE"] = "1"
        p = subprocess.run([args.digest], input="".join(l + "\n" for l in lines).encode(),
                           capture_output=True, env=env)
        if p.returncode != 0:
            sys.exit(f"digest exited {p.returncode}: {p.stderr.decode(errors='replace')}")
        got = p.stdout.decode().splitlines()
        if len(got) != len(want):
            sys.exit(f"digest answered {len(got)} cases of {len(want)}")
        path = got[0]
        expected = "portable" if portable else args.expect or cpu_path()
        if expected is not None and path != expected:
            sys.exit(f"FAIL digest runs on the {path} rounds, expected {expected}")
        for line, g, w in zip(lines[1:], got[1:], want[1:]):
            if g != w:
                shown = line if len(line) < 200 else line[:200] + "..."
                sys.exit(f"FAIL (seed {args.seed}, {path}) {shown}\n    got  {g}\n    want {w}")
        unchecked = "" if expected is not None else " (this platform's check is unknown)"
        print(f"against_python: {len(want) - 1} cases ok on the {path} rounds{unchecked}")


def cpu_path():
    """The rounds digest should run on with GOOSE_HASH_PORTABLE unset,
    "instructions" or "portable", or None where that isn't known here."""
    machine = platform.machine().lower()
    if sys.platform == "darwin":
        return "instructions" if machine == "arm64" else None
    if not sys.platform.startswith("linux"):
        return None
    if machine in ("aarch64", "arm64"):
        field, need = "Features", {"sha1", "sha2"}
    elif machine in ("x86_64", "amd64"):
        field, need = "flags", {"sha_ni", "sse4_1", "ssse3"}
    else:
        return "portable"
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            info = f.read()
    except OSError:
        return None
    for line in info.splitlines():
        name, _, value = line.partition(":")
        if name.strip() == field:
            return "instructions" if need <= set(value.split()) else "portable"
    return None


if __name__ == "__main__":
    main()
