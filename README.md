# DrayTek Vigor2962 Series Security Analysis

This repository collects independent security research on DrayTek Vigor2962-series devices: vulnerability reports, reproducible PoCs, and the shared artifacts needed to verify them. Each case is kept self-contained under `cases/`; reusable artifacts such as emulation environments live under `emu/` and may be referenced by multiple cases.

> Status: first case published — `DRV2962-0001` (MUSDK IPv4 fragment reassembly OOB write, real-device validated on firmware 4.4.6.4). Additional cases will be added incrementally.

## Layout

| Path | Purpose |
|---|---|
| `cases/` | One directory per confirmed case; each case is self-contained (report, PoC, evidence, reproduction notes). |
| `emu/` | Reusable emulation environments and launch instructions, shared across cases when possible. No MUSDK data-plane emulation is included; see [`emu/README.md`](emu/README.md). |
| `Firmwares/` | Firmware provenance: model, version, official download URL, SHA-256, extraction notes for the validated firmware. |
| `templates/` | Templates for case reports. |
| `CATALOG.md` | Case index: ID, title, affected versions, preconditions, impact, status, and report link. |

Vendor correspondence drafts are maintained outside this repository and are not part of the public materials.

## Current cases

| Case ID | Title | Firmware | Entry points | Validation environment | Report |
|---|---|---|---|---|---|
| `DRV2962-0001` | MUSDK IPv4 fragment reassembly OOB write leading to `dray_dpdk` crash | 4.4.6.4 | Default WAN NAT-T (UDP/4500) and GRE (proto47 / 0x880b) IPv4 fragments | Physical Vigor2962 (Armada 3720 MUSDK/NETA); no current QEMU emulation coverage | [README](cases/DRV2962-0001-MUSDK-ipv4-fragment-reassembly-oob/README.md) |

The case includes separate entry-point scripts for NAT-T and GRE, a real-device
validation guide, topology/dataflow diagrams, GDB logs, and compressed crash
cores. The current QEMU emulation boots Linux/DrayOS over VirtIO and explicitly
skips MUSDK/DPDK; it does not start `dray_dpdk` and cannot trigger this crash
path. See the case README for the environment boundary.

## Case organization

A case directory under `cases/<CASE_ID>/` is expected to contain:

- `README.md` — the public report, including affected firmware, root cause, impact, and mitigation.
- `poc/` — a minimal, reproducible PoC (or a documented reference to a shared PoC when applicable).
- `artifacts/` — small supporting files: packet captures, debugger logs, crash records, or diffs.
- Reproduction notes sufficient to reproduce the result from a clean environment.

Shared material (for example, an emulation environment used by several cases) belongs under `emu/` and should be referenced from each case instead of copied into every case directory.

## Evidence and severity conventions

- Not every case is high severity. The catalog records preconditions and impact so that parser robustness issues and denial-of-service cases are distinguishable from memory-corruption cases.
- A case marked **confirmed** must include reproducible evidence (crash record, debugger evidence, packet capture, observable effect, or equivalent).
- Static-only findings must be explicitly marked **static** and must not be presented as confirmed vulnerabilities.
- Affected and fixed firmware versions should be tied to concrete firmware files or release notes wherever possible.

## Status

`DRV2962-0001` is confirmed through physical-device validation; PoC scripts,
evidence, topology diagrams, and reproduction instructions are included in its
case directory. The case list is maintained in [`CATALOG.md`](CATALOG.md).

## License

To be determined before public release.
