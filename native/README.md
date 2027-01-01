# devmon-runtime

`devmon-runtime` is the small native timing helper used by the subsecond
autorate controller. It exposes only:

- `mono-ms`: print the `CLOCK_MONOTONIC` clock in milliseconds.
- `sleep-ms <1..600000>`: wait until an absolute monotonic deadline. EINTR is
  resumed against the same deadline.
- `run-timeout <1..600000> <command> [args...]`: fork one direct child, wait on
  a monotonic deadline, send TERM when the deadline expires, wait up to one
  second, then send KILL and reap that same child if it remains alive.

The program is not a daemon. It does not open sockets or modify network state.
`run-timeout` supervises only the direct child it created. Callers that need a
shared lock to cover a command must leave the lock descriptor open across the
helper and command exec.
GitHub Actions builds both shipped router architectures and packages them under
`/usr/libexec/devmon/`.

The release job downloads checksum-pinned OpenWrt 24.10.0 musl toolchains and
links both helpers statically. MIPS target uses MIPS32r2 software floating point;
the Ubuntu MIPS glibc toolchain's hard-float libc cannot be made compatible by
adding `-msoft-float`. CI verifies each ELF architecture, MIPS soft-float ABI and
absence of an interpreter, then runs minimal timer checks under QEMU, including
a MIPS CPU without an FPU. No cross-toolchain is installed on the workstation.
