# Evidence artifacts — DRV2962-0001

All evidence in this directory was collected on a **physical Vigor2962 running
firmware 4.4.6.4** (dray_dpdk md5 `6ad56a7fa8207212f6a60a7b72ef9ae3`).

## Files

| File | Description |
|---|---|
| `gdb-natt-precise-oob.txt` | GDB `memcpy` readback for the controlled NAT-T precise OOB (`N=64`, len=68, marker at head+2176). |
| `gdb-gre-precise-oob.txt` | GDB `memcpy` readback for the controlled GRE precise OOB (`N=1462`, len=1466, marker at head+2176). |
| `gdb-natt-max-hit-summary.txt` | GDB hits for `maxlen` (len=65515) and `maxctrl` (len=63975) NAT-T wrap modes. |
| `gdb-natt-single-crash.txt` | GDB crash context for the NAT-T single-datagram crash core (`PC=0x7af300`, `x20/x27=0x5a...`). |
| `gdb-gre-single-crash.txt` | GDB crash context for the GRE single-datagram crash core (`PC=0x7af300`, `x20/x27=0x41...`). |
| `dray_dpdk-natt-single-crash.core.gz` | Gzip of the raw 4.4.6.4 NAT-T single-datagram crash core (35,106,816 B raw). |
| `dray_dpdk-gre-single-crash.core.gz` | Gzip of the raw 4.4.6.4 GRE single-datagram crash core (35,106,816 B raw). |
| `dray_dpdk-wan-arp-single-crash.core.gz` | Gzip of the raw 4.4.6.4 WAN-only ARP-groomed single-datagram crash core (35,106,816 B raw), captured via Web Debug Logs. |
| `gdb-wan-arp-single-crash.txt` | GDB crash context for the WAN-only single-datagram core (`PC=0x7af300`, `x20/x27=0x44...`). |
| `errorDetectedTimeLog-excerpt.txt` | Excerpt of 4.4.6.4 `dpdk_dies_Process Die` records from `/app/core/errorDetectedTimeLog`. |
| `wan-only-validation.txt` | WAN-only grooming validation: ARP-load NAT-T crashes vs control, GRE misses, plain IPv4/UDP, TCP SYN, HTTP load results, and Web Debug Logs confirmation. |
| `web-dbglog-single-oob.txt` | Web UI Diagnostics >> Debug Logs capture of a single WAN-only OOB crash: new Process Die/monitor lines, core manifest, LAN recovery, Syslog Explorer limitation, helper usage. |
| `rounds-validation.txt` | WAN-only, no-LAN repeated-attempt validation: single/no-ARP, shared-ARP batch, and per-round ARP + one OOB (10-round fresh-boot runs produced new Process Die 4/4). |
| `fresh-clone-closure.txt` | Fresh-clone README reproduction closure: one-run command, WAN only/no LAN, baseline latest 171708 → after 173302, Process Die 37→41, first run succeeded. |
| `third-party-repro-audit.txt` | Fresh-clone README reproduction audit: attempts/misses, persistent crash observation, transient-ping caveat, and environment-coupling checklist. |
| `SHA256SUMS` | SHA-256 for firmware/target binary, raw and compressed cores, and evidence text. |

## Decompressing the cores

```bash
gzip -dc artifacts/dray_dpdk-natt-single-crash.core.gz > /tmp/dray_dpdk_natt.core
gzip -dc artifacts/dray_dpdk-wan-arp-single-crash.core.gz > /tmp/dray_dpdk_wan.core
```

Raw core hashes are recorded in `SHA256SUMS` so the committed `.gz` files can be
verified against the originals. The `dray_dpdk` binary is extracted from
`Vigor2962_v4.4.6.4.zip` / `v2962_4464.all` (not stored in this repository).

## Web Debug Logs (authoritative crash confirmation)

With Web admin access, `Diagnostics >> Debug Logs >> Basic Logs >> Generate Log
>> Download` produces a `dbglog.tar` that includes `errorDetectedTimeLog`,
`current`, and the newest coredump. The optional `poc/web_crash_log.py` automates
the same Web admin flow and prints the latest Process Die/monitor line; it never
uses a CLI/console channel and takes credentials at run time only. For a one-run
at-least-once check without LAN, `poc/poc_natt_rounds.py` repeats the single-OOB
PoC (default 10 rounds); it does not read logs or control power.

## GDB commands used for crash context

```gdb
set pagination off
set confirm off
bt
info registers
x/12i $pc-32
x/16gx $sp
```

## GDB commands used for `memcpy` verification

```gdb
hbreak *0x4a31d0
continue
# read $x0 (dest), $x1 (src), $x2 (len)
hbreak *0x4a31d4
continue
x/32bx $x0
```

Addresses and heap pointers vary between runs; `x2` (length), `dest - head = 2172`
for precise OOB, `dest=head+1788` for `maxctrl`, and the crash PC `0x7af300` are
the stable values.
