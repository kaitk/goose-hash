// Times one of the benchmark's cases with OpenSSL's libcrypto, the way
// bench/bench.goose does with the package: RUNS runs, each of a fixed number of
// calls on the same input, timed together. The hashes go through EVP_Digest,
// the one-shot call `openssl speed -evp` times too, PBKDF2 through
// PKCS5_PBKDF2_HMAC, and scrypt through EVP_PBE_scrypt. Needs OpenSSL 3 or
// later. OpenSSL has no bcrypt: the bcrypt cases check the same hash as
// bench/bench.goose with libxcrypt's crypt_rn, loaded at run time, since a
// system that has the library may lack its headers.
//
//   ref CASE RUNS
//
// Prints the same line as bench/bench.goose, under the name openssl, or
// libxcrypt.
#include <openssl/evp.h>

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e9 + ts.tv_nsec;
}

static int by_value(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

// The hashes bench/bench.goose checks.
static const char *bcrypt_hash(const char *name) {
    if (!strcmp(name, "bcrypt-10")) return "$2b$10$a0DqbDL/RDPxWUvySyDKT.W7zung8BDNPbIIgx7CLv6CnUsKlweHW";
    if (!strcmp(name, "bcrypt-12")) return "$2b$12$a0DqbDL/RDPxWUvySyDKT.J5x6uCImu.12N7GDG2xHPIM1oo/7G1q";
    if (!strcmp(name, "bcrypt-14")) return "$2b$14$a0DqbDL/RDPxWUvySyDKT.vdvPUp0X3/UijcqNxuSgBsmEhBM4BP6";
    return NULL;
}

typedef char *crypt_rn_fn(const char *phrase, const char *setting, void *data, int size);

// libxcrypt's struct crypt_data.
static char crypt_data[32768];

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: ref sha1-60|sha256-64|sha256-1m|pbkdf2-4096|scrypt-16|"
                        "bcrypt-10|bcrypt-12|bcrypt-14 RUNS\n");
        return 2;
    }
    const char *name = argv[1];
    int runs = atoi(argv[2]);
    long size, calls;
    int scrypt = 0;
    const char *stored = bcrypt_hash(name);
    crypt_rn_fn *crypt_rn = NULL;
    const char *md_name = "SHA256";
    if (!strcmp(name, "sha1-60")) {
        size = 60, calls = 1000000, md_name = "SHA1";
    } else if (!strcmp(name, "sha256-64")) {
        size = 64, calls = 1000000;
    } else if (!strcmp(name, "sha256-1m")) {
        size = 1 << 20, calls = 200;
    } else if (!strcmp(name, "pbkdf2-4096")) {
        size = 8, calls = 100;
    } else if (!strcmp(name, "scrypt-16")) {
        size = 8, calls = 4, scrypt = 1;
    } else if (stored) {
        size = 8, calls = strcmp(name, "bcrypt-10") ? 1 : 4;
        // libxcrypt built without the old ABI installs only libcrypt.so.2.
        void *lib = dlopen("libcrypt.so.1", RTLD_NOW);
        if (!lib) lib = dlopen("libcrypt.so.2", RTLD_NOW);
        crypt_rn = lib ? (crypt_rn_fn *)dlsym(lib, "crypt_rn") : NULL;
        if (!crypt_rn) {
            fprintf(stderr, "no libxcrypt: %s\n", dlerror());
            return 1;
        }
    } else {
        fprintf(stderr, "unknown case\n");
        return 2;
    }
    if (runs <= 0) {
        fprintf(stderr, "bad RUNS\n");
        return 2;
    }
    // Fetched once, as `openssl speed` does: EVP_sha256() would be fetched
    // again on each call.
    EVP_MD *md = EVP_MD_fetch(NULL, md_name, NULL);
    // A NUL after the bytes, for crypt_rn, which takes a C string.
    unsigned char *data = calloc(size + 1, 1);
    for (long i = 0; i < size; i++) data[i] = (unsigned char)(i * 131 + 7);
    const char *salt = "saltSALTsaltSALT";
    unsigned char out[32];
    unsigned char sink = 0;
    double *times = malloc(runs * sizeof *times);
    for (int r = 0; r < runs; r++) {
        double t = now_ns();
        for (long i = 0; i < calls; i++) {
            if (crypt_rn) {
                const char *got = crypt_rn((const char *)data, stored, crypt_data, sizeof crypt_data);
                if (!got || strcmp(got, stored)) {
                    fprintf(stderr, "crypt_rn didn't give the hash\n");
                    return 1;
                }
                out[0] = (unsigned char)got[59];
            } else if (scrypt) {
                // maxmem above the 64 MiB table and the 2 KiB of blocks: its
                // default, 32 MiB, refuses N = 2^16 at r = 8.
                if (!EVP_PBE_scrypt((const char *)data, size, (const unsigned char *)salt,
                                    strlen(salt), 1 << 16, 8, 2, 128 << 20, out, 32)) {
                    fprintf(stderr, "EVP_PBE_scrypt failed\n");
                    return 1;
                }
            } else if (size == 8) {
                PKCS5_PBKDF2_HMAC((const char *)data, size, (const unsigned char *)salt,
                                  strlen(salt), 4096, md, 32, out);
            } else {
                EVP_Digest(data, size, out, NULL, md, NULL);
            }
            sink ^= out[0];
        }
        times[r] = (now_ns() - t) / calls;
    }
    qsort(times, runs, sizeof *times, by_value);
    printf("%s %s %ld %.1f %.1f\n", crypt_rn ? "libxcrypt" : "openssl", name, size,
           times[runs / 2], times[0]);
    if (sink == 0x5A) fputs("", stderr);
    return 0;
}
