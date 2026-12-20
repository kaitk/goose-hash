# 007: Take random bytes from Goose's stdlib

Status: todo

The pinned Goose, `v2026.6`, has `random_bytes(out) -> bool` in `os`, from the OS's
secure source on every platform: `getentropy` on macOS, Linux, and the BSDs, and
`ProcessPrng` on Windows 10 and later, looked up at run time. `shim/random.c` exists
only because Goose lacked it ([decisions](../docs/decisions.md)), so
`hash::random_bytes` can call it and abort on `false`, and the C and `bcrypt.lib` go.

## Acceptance criteria

- [ ] `hash::random_bytes` calls `os`'s `random_bytes` and aborts if it returns
      `false`; `shim/random.c` and `c_libs_windows` are gone
- [ ] Its behavior on a Linux kernel before 3.17 is checked against the decision
      "No `/dev/urandom` fallback", which the stdlib may not follow, and the decisions
      record the outcome
- [ ] `scripts/test.sh` passes on macOS, Linux, and Windows
