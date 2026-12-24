# Shared Emulation Environments

This directory holds reusable emulation environments and launch instructions that can be shared by multiple cases.

Each environment should live in its own subdirectory under `emu/` and document:

- required firmware/rootfs and how it was obtained;
- dependencies and launch command;
- network setup and how a case reaches the target interface;
- which cases reference the environment.

No emulation artifacts are included yet.
