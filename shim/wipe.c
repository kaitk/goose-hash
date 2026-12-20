/* The C under hash::wipe: zeroes a slice so that the C compiler can't drop the
   stores as dead, which Goose can't promise yet (docs/decisions.md, "Wiping
   scrypt's buffers, in C"). gh_wipe8 takes a u8[:], gh_wipe32 a u32[:]. */
#include <stdint.h>
#include <string.h>

#pragma pack(push, 1)
typedef struct { void *data; int64_t len; } gh_slice;
#pragma pack(pop)

#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
__attribute__((noinline)) static void gh_zero(void *p, size_t n) {
    memset(p, 0, n);
    /* An asm that may read the memory at p keeps the memset alive. */
    __asm__ __volatile__("" : : "r"(p) : "memory");
}
#else
static void gh_zero(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}
#endif

void gh_wipe8(gh_slice s) { if (s.len > 0) gh_zero(s.data, (size_t)s.len); }
void gh_wipe32(gh_slice s) { if (s.len > 0) gh_zero(s.data, (size_t)s.len * 4); }
