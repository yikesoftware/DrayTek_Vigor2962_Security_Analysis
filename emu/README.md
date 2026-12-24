# Shared Emulation Environments

This directory holds reusable emulation environments and launch instructions that can be shared by multiple cases.

Each environment should live in its own subdirectory under `emu/` and document:

- required firmware/rootfs and how it was obtained;
- dependencies and launch command;
- network setup and how a case reaches the target interface;
- which cases reference the environment.

## Current coverage boundary

No emulation artifacts are included yet.

The research workspace's `linux-then-drayos` QEMU environment (not included in
this repository) boots the outer ARM64 Linux guest and the DrayOS guest over
VirtIO; its DPDK init script is overridden to
print `Boot without DPDK (QEMU virt)` and return. QEMU `virt` does not provide the
Armada-3720 NETA/MUSDK devices, UIO drivers, or MUSDK hugepages, and `dray_dpdk`
is never started.

Therefore MUSDK/`dray_dpdk` cases such as
[`DRV2962-0001`](../cases/DRV2962-0001-MUSDK-ipv4-fragment-reassembly-oob/README.md)
are **not reproducible in the current emulation** and require physical
Vigor2962 hardware. Do not treat the QEMU environment as a reproduction
environment for that case.
