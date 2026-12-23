# Credits

The package's Goose implements the standards below from their text, and its C follows
one public-domain implementation; this page names what it takes from each. OpenSSL is
the benchmark's reference ([results](results.md)), and libxcrypt bcrypt's, in the
benchmark and in `scripts/against_python.py`; when the package takes an idea from
it or another implementation, this page names it.

| Source | What the package takes |
|---|---|
| [SHA-Intrinsics](https://github.com/noloader/SHA-Intrinsics), by Jeffrey Walton, public domain; itself based on code from Arm and from mbed TLS (Johannes Schneiders, Skip Hovsmith, Barry O'Rourke) for ARMv8, and from Intel and Sean Gulley's for miTLS for x86-64 | `shim/sha.h`'s rounds: `sha256-arm.c`, `sha1-arm.c`, `sha256-x86.c`, and `sha1-x86.c`'s block loops, taken as they are, with the blocks loaded a byte vector at a time and the state copied in and out, since it may be unaligned |
| FIPS 180-4, *Secure Hash Standard* | SHA-1 and SHA-256: constants, initial values, rounds, and padding |
| RFC 2104, *HMAC* | HMAC's inner and outer pads, and hashing a key longer than a block |
| RFC 8018, *PKCS #5 v2.1*, §5.2 | PBKDF2: its blocks, their index, and the XOR of every iteration |
| NIST's *Examples with Intermediate Values* for FIPS 180 | SHA-1 and SHA-256 test vectors, the million-`a` input among them |
| RFC 4231 | HMAC-SHA-256 test cases 1 to 7 |
| RFC 7914, *The scrypt Password-Based Key Derivation Function*, §2 to §6 | scrypt: its parameter bounds, the Salsa20/8 core, BlockMix, ROMix, and Integerify |
| RFC 7914, §8 to §12 | Test vectors for the Salsa20/8 core, BlockMix, ROMix, PBKDF2-HMAC-SHA-256, and scrypt |
| The [PHC string format](https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md) | The `$scrypt$ln=…,r=…,p=…$<salt>$<key>` string, its decimals, and its base64 without padding |
| RFC 6455, §1.3 | The WebSocket handshake example |
| Bruce Schneier, *Description of a New Variable-Length Key, 64-Bit Block Cipher (Blowfish)*, FSE 1993 | Blowfish's round function, its 16 rounds, and its initial P-array and S-boxes, the hexadecimal digits of pi's fraction, which the package's tables were computed from and checked against |
| Niels Provos and David Mazières, *A Future-Adaptable Password Scheme*, USENIX 1999 | bcrypt: EksBlowfish's key schedule, salted and keyed 2^cost times, and `OrpheanBeholderScryDoubt` enciphered 64 times |
| OpenBSD's `lib/libc/crypt/bcrypt.c` | The `$2b$` form: the password and its NUL as the key, at most 72 bytes; the 23 bytes of the hash; bcrypt's base64; and a check that compares the whole string, so a salt with spare bits set never matches |
| Openwall's [crypt_blowfish](https://www.openwall.com/crypt/) 1.3, by Solar Designer, `wrapper.c` | Test vectors, `$2x$` and `$2y$`, and the `$2a$` hashes its 2011 safety measure changes |
| [jBCrypt](https://www.mindrot.org/projects/jBCrypt/)'s `TestBCrypt.java`, by Damien Miller | Test vectors made with OpenBSD's bcrypt, at costs 6, 8, and 10 |

Two techniques are common practice rather than any one library's:

- The message schedule kept as a ring of 16 words, rather than expanded to 64 or 80
  first, as FIPS 180-4 §6.1.3 describes for SHA-1.
- In PBKDF2, the key's inner and outer HMAC states hashed once, and each later
  iteration run as two compression calls on copies of them, which RFC 2104 §4 suggests
  in its note on precomputing the pads.
