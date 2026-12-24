# Case Catalog

| Case ID | Title | Model / Firmware | Entry point | Preconditions | Impact | Status | Report |
|---|---|---|---|---|---|---|---|
| [`DRV2962-0001`](cases/DRV2962-0001-MUSDK-ipv4-fragment-reassembly-oob/README.md) | MUSDK IPv4 fragment reassembly OOB write (NAT-T / GRE) leading to `dray_dpdk` crash | Vigor2962 / 4.4.6.4 | Default WAN IPv4 fragments: NAT-T UDP/4500 (no SA) or GRE proto47 + 0x880b | Unauthenticated WAN L2 access, default config; normal in-flight TX mbufs for single-datagram crash | Remote OOB write in `dray_dpdk`/MUSDK; `dray_dpdk` SIGSEGV (`Process Die`) and LAN DoS; RCE unproven | confirmed | [README](cases/DRV2962-0001-MUSDK-ipv4-fragment-reassembly-oob/README.md) |

Status values: `confirmed`, `static`, `candidate`, `fixed`.
