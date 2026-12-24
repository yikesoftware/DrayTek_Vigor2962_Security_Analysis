# DrayTek Vigor2962 Series Security Analysis

This repository collects independent security research on DrayTek Vigor2962-series devices: vulnerability reports, reproducible PoCs, and the shared artifacts needed to verify them. Each case is kept self-contained under `cases/`; reusable artifacts such as emulation environments live under `emu/` and may be referenced by multiple cases.

> Status: repository initialization. Firmware provenance, case reports, and PoCs are being prepared and will be added incrementally.

## Layout

| Path | Purpose |
|---|---|
| `cases/` | One directory per confirmed case; each case is self-contained (report, PoC, evidence, reproduction notes). Currently empty. |
| `emu/` | Reusable emulation environments and launch instructions, shared across cases when possible. No artifacts are included yet. |
| `Firmwares/` | Firmware provenance: model, version, official download URL, SHA-256, extraction notes. |
| `templates/` | Templates for case reports. |
| `CATALOG.md` | Case index: ID, title, affected versions, preconditions, impact, status, and report link. |

Vendor correspondence drafts are maintained outside this repository and are not part of the public materials.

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

No cases or artifacts have been added yet. The current case list, when populated, will be maintained in [`CATALOG.md`](CATALOG.md).

## License

To be determined before public release.
