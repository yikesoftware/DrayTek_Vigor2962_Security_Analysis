# Firmware Provenance

Record the firmware used for analysis here. Each entry should include the model, firmware version, official download URL, SHA-256, and extraction notes.

Firmware binaries and large extracted images are not stored in this repository by default.

## Vigor2962 / Vigor2962P — firmware 4.4.6.4

| Field | Value |
|---|---|
| Applied models | Vigor2962, Vigor2962P |
| Firmware version | 4.4.6.4 |
| Official download URL | https://fw.draytek.com.tw/Vigor2962/Firmware/v4.4.6.4/Vigor2962_v4.4.6.4.zip |
| Release note | https://fw.draytek.com.tw/Vigor2962/Firmware/v4.4.6.4/DrayTek_Vigor2962_V4.4.6.4_release-note.pdf |
| Archive file | `Vigor2962_v4.4.6.4.zip` (60,603,827 bytes) |
| Archive SHA-256 | `51db38bed6da631e0a69294677fc9ac00b4059f8def588ce6112f0065f912b29` |
| Extracted `.all` file | `v2962_4464.all` (60,585,320 bytes) |
| `.all` SHA-256 / MD5 | `de4d5150573828efbd2c538d9e1dd3e43a41ddc1aa451575058c6e5a4289e85f` / `0a35925b7e0e7a4d284bd429e7206c57` |
| Release-note PDF SHA-256 | `13b88c586fe3c667448dc7d2069d3d38f5f14707726a9a6445fe74b6bd4e1650` |
| `dray_dpdk` (from 4.4.6.4 rootfs) | MD5 `6ad56a7fa8207212f6a60a7b72ef9ae3`; SHA-256 `c294f094ea20ee59f23c4aa991b74b84b7f45b2ee0b51716e6b7fd25a64b6594` |

Extraction notes:

- The `.all` image is built for Marvell Armada 3720 / Vigor2962 and contains the
  normal and MUSDK device trees, kernel, rootfs and bootloader parts.
- The rootfs contains `/draytek/drayapp/dray_dpdk` (ELF64 AArch64, stripped,
  dynamically linked); this is the binary analyzed in
  [`DRV2962-0001`](../cases/DRV2962-0001-MUSDK-ipv4-fragment-reassembly-oob/README.md).
- Firmware images are not redistributed in this repository by default; use the
  official DrayTek download URL above and verify the hashes.
- File hashes and extraction details are tied to the firmware package used for
  the physical-device validation of DRV2962-0001.
