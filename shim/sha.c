/* sha.h's functions as ordinary external ones, for the library that a program
   run in process loads: TinyCC compiles that program's C, where sha.h defines
   nothing, so its calls come here. A native build inlines sha.h's own copy and
   doesn't call these. A separately compiled source doesn't see Goose's types,
   so they are spelled here as Goose spells them. */
#if defined(_MSC_VER)
#define _CRT_SECURE_NO_WARNINGS /* getenv */
#endif

#include <stdint.h>

#pragma pack(push, 1)
typedef struct { uint8_t *data; int64_t len; } sl_u8;
#pragma pack(pop)
_Static_assert(sizeof(sl_u8) == sizeof(void *) + 8, "a Goose slice is { data, len }, packed");
/* A reference to a u32[8] or a u32[5], which may sit unaligned. */
typedef void *r_a8_u32;
typedef void *r_a5_u32;

#define GH_EXTERNAL 1
#include "sha.h"
