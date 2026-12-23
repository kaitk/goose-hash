// bcrypt_verify against published vectors: Openwall's crypt_blowfish 1.3 tests
// (wrapper.c), and those Damien Miller made with OpenBSD's bcrypt for jBCrypt
// (TestBCrypt.java). A `$2x$` vector, crypt_blowfish's mark for its old sign
// bug, is refused; `$2a$` is read as OpenBSD's `$2b$`, so crypt_blowfish's own
// `$2a$` hashes of the few passwords its 2011 safety measure changes don't
// match, and OpenBSD's hash of the same password does.
import std;
import hash from "../../";
import check from "../";

fn matches(label: const u8[:], password: const u8[:], stored: const u8[:]) {
    check::that(label, hash::bcrypt_verify(password, stored));
}

fn refuses(label: const u8[:], password: const u8[:], stored: const u8[:]) {
    check::that(label, !hash::bcrypt_verify(password, stored));
}

fn main() {
    // Openwall's, in the order wrapper.c lists them.
    matches("U*U", "U*U", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW");
    matches("U*U*", "U*U*", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK");
    matches("U*U*U", "U*U*U", "$2a$05$XXXXXXXXXXXXXXXXXXXXXOAcXxm9kjPGEMsLznoKqmqw7tc8WCx4a");
    let long = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789chars after 72 are ignored";
    let long_hash = "$2a$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui";
    refuses("98 bytes, which bcrypt cuts to 72", long, long_hash);
    matches("their first 72", long[..72], long_hash);
    refuses("$2x$, \\xa3", "\xa3", "$2x$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e");
    refuses("$2x$, \\xff\\xff\\xa3", "\xff\xff\xa3", "$2x$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e");
    matches("$2y$, \\xff\\xff\\xa3", "\xff\xff\xa3", "$2y$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e");
    refuses("crypt_blowfish's $2a$, \\xff\\xff\\xa3", "\xff\xff\xa3",
            "$2a$05$/OK.fbVrR/bpIqNJ5ianF.nqd1wy.pTMdcvrRWxyiGL2eMz.2a85.");
    matches("OpenBSD's $2a$, \\xff\\xff\\xa3", "\xff\xff\xa3", "$2a$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e");
    matches("$2b$, \\xff\\xff\\xa3", "\xff\xff\xa3", "$2b$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e");
    matches("$2y$, \\xa3", "\xa3", "$2y$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq");
    matches("$2a$, \\xa3", "\xa3", "$2a$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq");
    matches("$2b$, \\xa3", "\xa3", "$2b$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq");
    refuses("$2x$, 1\\xa3345", "1\xa3345", "$2x$05$/OK.fbVrR/bpIqNJ5ianF.o./n25XVfn6oAPaUvHe.Csk4zRfsYPi");
    refuses("$2x$, \\xff\\xa3345", "\xff\xa3345", "$2x$05$/OK.fbVrR/bpIqNJ5ianF.o./n25XVfn6oAPaUvHe.Csk4zRfsYPi");
    let mixed = "\xff\xa334\xff\xff\xff\xa3345";
    refuses("$2x$, \\xff\\xa334\\xff\\xff\\xff\\xa3345", mixed,
            "$2x$05$/OK.fbVrR/bpIqNJ5ianF.o./n25XVfn6oAPaUvHe.Csk4zRfsYPi");
    matches("$2y$, \\xff\\xa334\\xff\\xff\\xff\\xa3345", mixed,
            "$2y$05$/OK.fbVrR/bpIqNJ5ianF.o./n25XVfn6oAPaUvHe.Csk4zRfsYPi");
    refuses("crypt_blowfish's $2a$, \\xff\\xa334\\xff\\xff\\xff\\xa3345", mixed,
            "$2a$05$/OK.fbVrR/bpIqNJ5ianF.ZC1JEJ8Z4gPfpe1JOr/oyPXTWl9EFd.");
    matches("OpenBSD's $2a$, \\xff\\xa334\\xff\\xff\\xff\\xa3345", mixed,
            "$2a$05$/OK.fbVrR/bpIqNJ5ianF.o./n25XVfn6oAPaUvHe.Csk4zRfsYPi");
    matches("$2y$, \\xff\\xa3345", "\xff\xa3345", "$2y$05$/OK.fbVrR/bpIqNJ5ianF.nRht2l/HRhr6zmCp9vYUvvsqynflf9e");
    matches("$2a$, \\xff\\xa3345", "\xff\xa3345", "$2a$05$/OK.fbVrR/bpIqNJ5ianF.nRht2l/HRhr6zmCp9vYUvvsqynflf9e");
    matches("$2a$, \\xa3ab", "\xa3ab", "$2a$05$/OK.fbVrR/bpIqNJ5ianF.6IflQkJytoRVc1yuaNtHfiuq.FRlSIS");
    refuses("$2x$, \\xa3ab", "\xa3ab", "$2x$05$/OK.fbVrR/bpIqNJ5ianF.6IflQkJytoRVc1yuaNtHfiuq.FRlSIS");
    matches("$2y$, \\xa3ab", "\xa3ab", "$2y$05$/OK.fbVrR/bpIqNJ5ianF.6IflQkJytoRVc1yuaNtHfiuq.FRlSIS");
    refuses("$2x$, \\xd1\\x91", "\xd1\x91", "$2x$05$6bNw2HLQYeqHYyBfLMsv/OiwqTymGIGzFsA4hOTWebfehXHNprcAS");
    refuses("$2x$, \\xd0\\xc1\\xd2\\xcf\\xcc\\xd8", "\xd0\xc1\xd2\xcf\xcc\xd8",
            "$2x$05$6bNw2HLQYeqHYyBfLMsv/O9LIGgn8OMzuDoHfof8AQimSGfcSWxnS");
    let aa = str(check::repeat(0xAA, 72), "chars after 72 are ignored as usual");
    let aa_hash = "$2a$05$/OK.fbVrR/bpIqNJ5ianF.swQOIzjOiJ9GHEPuhEkvqrUyvWhEMx6";
    refuses("72 bytes of \\xaa and more", aa, aa_hash);
    matches("72 bytes of \\xaa", aa[..72], aa_hash);
    var aa55: u8[>..] = [];
    for i in 36 { aa55.append("\xaa\x55"); }
    matches("\\xaa\\x55, 72 bytes", aa55, "$2a$05$/OK.fbVrR/bpIqNJ5ianF.R9xrDjiycxMbQE2bp.vgqlYpW5wx2yy");
    var x55: u8[>..] = [];
    for i in 24 { x55.append("\x55\xaa\xff"); }
    matches("\\x55\\xaa\\xff, 72 bytes", x55, "$2a$05$/OK.fbVrR/bpIqNJ5ianF.9tQZzcJfm3uj2NvJ/n5xkhpqLrMpWCe");
    matches("the empty password", "", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy");

    // Damien Miller's, made with OpenBSD's bcrypt: costs 6, 8, and 10. Those at
    // 12 are left out for the time they take.
    matches("\"\", cost 6", "", "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.");
    matches("\"\", cost 8", "", "$2a$08$HqWuK6/Ng6sg9gQzbLrgb.Tl.ZHfXLhvt/SgVyWhQqgqcZ7ZuUtye");
    matches("a, cost 6", "a", "$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe");
    matches("a, cost 8", "a", "$2a$08$cfcvVd2aQ8CMvoMpP2EBfeodLEkkFJ9umNEfPD18.hUF62qqlC/V.");
    matches("abc, cost 6", "abc", "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    matches("abc, cost 8", "abc", "$2a$08$Ro0CUfOqk6cXEKf3dyaM7OhSCvnwM9s4wIX9JeLapehKK5YdLxKcm");
    let az = "abcdefghijklmnopqrstuvwxyz";
    matches("a to z, cost 6", az, "$2a$06$.rCVZVOThsIa97pEDOxvGuRRgzG64bvtJ0938xuqzv18d3ZpQhstC");
    matches("a to z, cost 8", az, "$2a$08$aTsUwsyowQuzRrDqFflhgekJ8d9/7Z3GV3UcgvzQW3J5zMyrTvlz.");
    let sym = "~!@#$%^&*()      ~!@#$%^&*()PNBFRD";
    matches("symbols, cost 6", sym, "$2a$06$fPIsBO8qRqkjj273rfaOI.HtSV9jLDpTbZn782DC6/t7qT67P6FfO");
    matches("symbols, cost 8", sym, "$2a$08$Eq2r4G/76Wv39MzSX262huzPz612MZiYHVUJe/OcOql2jo4.9UxTW");
    matches("\"\", cost 10", "", "$2a$10$k1wbIrmNyFAPwPVPSVa/zecw2BCEnBwVS2GbrmgzxFUOqW9dk4TCW");
    matches("a, cost 10", "a", "$2a$10$k87L/MF28Q673VKh8/cPi.SUl7MU/rWuSiIDDFayrKk/1tBsSQu4u");
    matches("abc, cost 10", "abc", "$2a$10$WvvTPHKwdBJ3uk0Z37EMR.hLA2W6N9AEBhEgrAOljy2Ae5MtaSIUi");
    matches("a to z, cost 10", az, "$2a$10$fVH8e28OQRj9tqiDXs1e1uxpsjN0c7II7YPKXua2NAKYvM6iQk7dq");
    matches("symbols, cost 10", sym, "$2a$10$LgfYWkbzEvQ4JakH7rOvHe0y8pHKF9OaFgwUZ2q7W2FFZmZzJYlfS");

    // The same as $2b$ and $2y$, and other passwords.
    matches("abc, cost 6, as $2b$", "abc", "$2b$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    matches("abc, cost 6, as $2y$", "abc", "$2y$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    refuses("abd", "abd", "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    refuses("abc and a NUL, which bcrypt reads as abc", "abc\0",
            "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    refuses("a NUL and abc", "\0abc", "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    // bcrypt's key repeats the password and its NUL, so these give abc's key.
    refuses("abc\\0abc", "abc\0abc", "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    refuses("abc\\0abc\\0abc", "abc\0abc\0abc",
            "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    var abc72: u8[>..] = [];
    for i in 18 { abc72.append("abc\0"); }
    refuses("abc\\0 18 times, 72 bytes", abc72, "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    refuses("abc, cost 6, the hash's first character changed", "abc",
            "$2a$06$If6bvum7DFjUnE9p2uDeDu1YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    refuses("abc, cost 6, the salt's first character changed", "abc",
            "$2a$06$Jf6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
    refuses("abc, as cost 7", "abc", "$2a$07$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i");
}
