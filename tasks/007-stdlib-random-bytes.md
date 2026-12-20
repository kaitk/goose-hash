# 007: Take random bytes from Goose's stdlib

Status: todo

Blocked on Goose since 2026-12-20: `shim/random.c` stays until the stdlib's
`random_bytes` can fail rather than read `/dev/urandom`
([finding](../docs/goose-findings.md#random_bytes-falls-back-to-devurandom)). Check it
again at each move of the pin.

The pinned Goose, `v2026.6`, has `random_bytes(out) -> bool` in `os`: `getentropy` on
macOS, Linux, and the BSDs, with the fallback above, and `ProcessPrng` on Windows 10
and later, looked up at run time. `shim/random.c` exists only because Goose lacks one
without the fallback ([decisions](../docs/decisions.md)). Once it has one,
`hash::random_bytes` can call it and abort on `false`, and the C and `bcrypt.lib` go.

## Acceptance criteria

- [ ] `hash::random_bytes` calls `os`'s `random_bytes` and aborts if it returns
      `false`; `shim/random.c` and `c_libs_windows` are gone
- [ ] On a Linux kernel before 3.17, or wherever else `getentropy` fails, the pinned
      stdlib's `random_bytes` returns `false`, as the decision "No `/dev/urandom`
      fallback" needs. `v2026.6`'s doesn't
- [ ] `scripts/test.sh` passes on macOS, Linux, and Windows
