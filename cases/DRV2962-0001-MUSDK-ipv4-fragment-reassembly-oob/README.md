# DrayTek Vigor2962 MUSDK IPv4 Fragment Reassembly OOB Write Leading to dray_dpdk Crash

- Product: DrayTek Vigor2962
- Firmware: 4.4.6.4
- Vulnerability Title: MUSDK IPv4 Fragment Reassembly OOB Write (NAT-T / GRE Entry Points) Leading to dray_dpdk Crash
- Case ID: DRV2962-0001
- Affected Models: Vigor2962 series (validated on Vigor2962 running 4.4.6.4)
- Fixed Firmware Version: none tested in this case
- Status: confirmed (dynamic validation on a physical device)

## 1. Executive Summary

`dray_dpdk` (MUSDK/NETA) on Vigor2962 4.4.6.4 has a length-validation flaw in
`M_ipv4_do_reassembly`: two IPv4 fragments can make `memcpy` write past the
2176-byte mbuf data room into adjacent `pktmbuf` objects.

Two default-config WAN entries reach the same vulnerable `memcpy`:

- **NAT-T** — IPv4 proto 17, UDP dst 4500, two fragments; no IPsec SA required
  (recommended entry). `poc/poc_natt_crash.py`.
- **GRE** — IPv4 proto 47 with GRE `0x880b`, two fragments; no PPTP session
  required. `poc/poc_gre_crash.py`.

Both call `M_ipv4_do_reassembly` `memcpy` at `0x4a31d0` and crash at the same
TX-completion instruction, `PC=0x7af300` (`ldrh w0,[x20,#18]`). This is one root
cause and one crash site, not two findings.

The trigger has two forms: a controlled precise write (`N=1..1462` bytes at
`head+2176`) and a `uint16` wrap that bypasses the `v5` length guard, allowing
`L=65515` and a single-datagram write end of `head+65763` (about 63 KB OOB).

For exploitation, the **precise mode is the relevant primitive**: a constructed
payload (`F1=64`, `T1=1964`, second-fragment offset `1944`, `PAD!` prefix) fixes
the controlled OOB start at `head+2176`, and `--oob-len N` selects exactly
`N=1..1462` fully controlled bytes with no `uint16` wrap and no source OOB read
(§4.2). Overflow length and content are therefore stable relative to the first
mbuf, enabling targeted corruption of adjacent pktmbuf metadata subject to pool
layout/grooming. PoCs: [`poc/poc_natt_precise_oob.py`](poc/poc_natt_precise_oob.py),
[`poc/poc_gre_precise_oob.py`](poc/poc_gre_precise_oob.py).

With normal in-flight WAN TX mbufs (groomed in the PoC by benign WAN ARP
request/reply traffic; the OOB trigger itself requires only the two WAN
fragments), one `maxctrl` NAT-T datagram can crash `dray_dpdk`: the monitor logs
`Process Die` and restarts it; LAN management may go offline or recover, WAN80
and the Web UI may stay reachable; power-cycle only if management does not
recover. Authoritative crash records are `dpdk_dies_Process Die` in
`errorDetectedTimeLog` and `[Monitor] dray_dpdk dies (Process Die)` in `current`,
downloadable with the core through Web `Diagnostics >> Debug Logs` (§3.1). RCE
is not demonstrated; confirmed impact is OOB write plus remote process DoS.

A single WAN-only OOB attempt is probabilistic because the ~63 KB write must
cover an active in-flight TX mbuf. For a one-run acceptance flow, §3.1's
`poc_natt_rounds.py` repeats single-OOB rounds (default 10) in one script
execution; four fresh-boot 10-round runs (including a fresh-clone README run)
each produced at least one new `Process Die`, followed by one Web Debug Log
check. The OOB write itself is deterministic; the single-datagram trigger remains
probabilistic.

Dynamic validation used physical 4.4.6.4 hardware; current QEMU emulation lacks
MUSDK/`dray_dpdk` and cannot reproduce this chain (see §5.4). Copy-paste
reproduction is in §3.1; the single-OOB demonstration is in §3.2.

## 2. Preconditions

- WAN1 reachable at Layer 2 from a Linux validation host with Python 3,
  `iproute2` (`ip`) and raw-socket privilege (`sudo`). `ping` is needed only for
  the optional LAN quick indicator.
- Current DUT WAN IPv4 address (DHCP; obtain it out-of-band and re-check after a
  power cycle). The repository intentionally contains no lab IP.
- Firmware 4.4.6.4, default WAN configuration; no authentication, IPsec SA,
  WireGuard peer, or PPTP session required.
- **Web admin access** to the DUT Web UI (HTTPS) for authoritative crash
  confirmation: `Diagnostics >> Debug Logs` → Basic Logs includes
  `errorDetectedTimeLog`, `current` and the latest coredump; Full Logs adds all
  coredumps and a 10 s packet capture. Admin credentials are supplied by the
  validator at run time (not attacker-facing, not stored in the repository).
  Web access is via WAN80 or LAN; WAN80 may stay reachable after a crash.
- **No LAN traffic or LAN observer is required** for the recommended §3.1 flow.
  Benign WAN ARP request/reply traffic is used only to keep in-flight WAN TX
  mbufs active (grooming; not a trigger dependency). An optional LAN ping
  observer is a quick indicator only: the monitor auto-restarts `dray_dpdk`, so
  LAN may recover or flap after a real crash. Syslog Explorer is a DrayOS
  event-syslog page and does not contain monitor crash records.
- Power-cycle is a manual recovery/test-harness action for cases where the Web
  or network management stays unreachable. The PoC does not control power and
  contains no power-switch/power-API credentials.

## 3. PoC

From the repository root, enter the case directory:

```bash
cd cases/DRV2962-0001-MUSDK-ipv4-fragment-reassembly-oob
```

The only device input required is the current WAN IP (DHCP; re-check after a
reboot). The recommended flow uses WAN and Web only; no LAN traffic or LAN
observer is needed.

### 3.1 One-run reproduction (recommended for acceptance)

Goal: boot the default-config DUT once, run one script once, then inspect Web
Debug Logs and find a new `dray_dpdk` `Process Die` record.

1. **Record the baseline (skip on a clean device with no prior crash record).**
   Open the Web UI `Diagnostics >> Debug Logs` (Basic Logs) or run the optional
   helper below, and note the latest `dpdk_dies_Process Die` timestamp. Example:
   ```bash
   export VIGOR_WEB_USER=admin VIGOR_WEB_PASSWORD='<WEB_ADMIN_PASSWORD>'
   python3 poc/web_crash_log.py --target <TARGET_WAN_IP>
   ```
   The helper prints only the latest `dpdk_dies_Process Die` and monitor line;
   it does not change device state.
2. **Run the one-run script**:
   ```bash
   sudo python3 poc/poc_natt_rounds.py <TARGET_WAN_IP>
   ```
   Default: 10 rounds. Each round starts benign WAN ARP request/reply grooming,
   rotates the WAN RX ring, sends **one** NAT-T `maxctrl` OOB datagram, waits and
   stops the load; rounds repeat in one script execution. No LAN observer/load,
   no Web login and no power control is used by the script (`--attempts` /
   `--attempt-gap` tune it). Each round is a single-OOB attempt, so the run
   contains multiple attempts, not one guaranteed datagram.
3. **Check for a newer record.** Wait 10–30 s, then repeat the baseline check
   (helper or manual Web flow below). A `..._dpdk_dies_Process Die` timestamp
   newer than the baseline/trigger, plus the matching
   `[Monitor] dray_dpdk dies (Process Die). Restart dray_dpdk!` line, confirms
   the crash; the monitor auto-restarts `dray_dpdk`. `newest_CD.tar.gz` in the
   debug archive holds the core. If no new record appears, rerun once (and/or use
   the single-OOB flow in §3.2 with the manual log flow below). Success is "at
   least once" in this run sequence, not a guaranteed single attempt.

**Fresh-boot validation.** Four 10-round fresh-boot runs, each one script
execution followed by one Web Debug Log check, produced new Process Die records
(counts 32→34, 34→35, 35→37, 37→41; latest `20261224_170907`, `20261224_171402`,
`20261224_171708`, `20261224_173302`). The last run was a fresh clone following
this README from scratch (`artifacts/fresh-clone-closure.txt`). Five rounds and a
shared continuous-ARP load with batch OOB were not reliable; see
`artifacts/rounds-validation.txt`. Still probabilistic: rerun if no new record
appears. WAN80/Web stayed reachable for the log download; no LAN was used.

**Manual Web Debug Logs (no helper).**

1. Open `https://<TARGET_WAN_IP>/` (or the DUT LAN Web IP) and log in as admin.
2. `Diagnostics >> Debug Logs` → **Basic Logs** (includes `errorDetectedTimeLog`,
   `current`, latest coredump) or **Full Logs** (all coredumps + 10 s capture) →
   **Generate Log** → wait for `debug log ready` → **Download**
   (`Vigor2962_*_dbglog.tar`).
3. Extract and check for a record newer than the trigger:
   ```bash
   tar -xf Vigor2962_*_dbglog.tar
   tr -d '\000' < errorDetectedTimeLog | grep 'dpdk_dies_Process Die' | tail -n 5
   grep -a '\[Monitor\] dray_dpdk dies' current | tail -n 5
   ```
   New `..._dpdk_dies_Process Die` and/or `[Monitor] dray_dpdk dies (Process Die).
   Restart dray_dpdk!` lines confirm the crash; `newest_CD.tar.gz` holds the core.
   Syslog Explorer is an event-syslog page and does not contain these records.
   Logs/core persist and remain downloadable via WAN80 even when LAN is down.

**Example captured crash log (excerpt; the full log contains boot/older history
and is much larger).** From one WAN-only OOB attempt captured via Web Debug Logs:

```text
$ tar -tf Vigor2962_*_dbglog.tar | head -n 6
4.4.6.4_<build>_debug-info
cmmDbg
current
errorDetectedTimeLog
newest_CD.tar.gz
topSnapshot
$ tr -d '\000' < errorDetectedTimeLog | grep 'dpdk_dies_Process Die' | tail -n 3
20261224_141645_00005821_00008862_dpdk_dies_Process Die
20261224_143720_00005821_00008862_dpdk_dies_Process Die
20261224_151100_00005821_00008862_dpdk_dies_Process Die   <- new after trigger
$ grep -a '\[Monitor\] dray_dpdk dies' current | tail -n 1
20261224_151100_00005821_00008862 [Monitor] dray_dpdk dies (Process Die). Restart dray_dpdk!
$ # core from newest_CD.tar.gz / GDB (excerpt)
Program terminated with signal SIGSEGV, Segmentation fault.
#0  0x00000000007af300 in ?? ()
pc             0x7af300
x20            0x4444444444444444
```

Timestamps/PIDs above are one validation run; the new record after the trigger
is the crash evidence. Full logs are retained in the archive and in
`artifacts/web-dbglog-single-oob.txt`.

### 3.2 Single-OOB crash demo (vulnerability primitive)

The vulnerability demonstration itself is **one** NAT-T `maxctrl` OOB datagram
with benign WAN ARP grooming:

```bash
sudo python3 poc/poc_natt_crash.py <TARGET_WAN_IP> --no-lan-ping
```

Without `--no-lan-ping`, the script may use an auto-detected/specified local
netns as a quick LAN ping observer (`--lan-ping-netns <NETNS> --lan-gw
<DUT_LAN_IP>`); that observer sends ICMP only, is not authoritative, and is not
needed for the §3.1 flow. `--print-only` prints the geometry/plan without
sending; `--wan-load none` disables ARP grooming; `--wan-rate`/`--wan-duration`
tune it.

Each execution starts the WAN ARP load, rotates RX, sends one OOB datagram,
stops the load and (if enabled) performs three quick LAN probes. A single
attempt is **probabilistic**: in stable-log validation single ARP-groomed
attempts produced 2 new Process Die in 5 attempts, while one single attempt with
no ARP load did not crash. Confirmation is the Web Debug Logs flow in §3.1, not
ping; the monitor can restart `dray_dpdk` and LAN may return. For one-run
at-least-once reproduction use §3.1; for why the 63 KB write often misses and
ARP/WAN TX dependencies, see §4.3.

Trimmed quick-indicator output (optional LAN observer; validation values
replaced with placeholders):

```text
[+] WAN ARP load sent: 42000 requests
[+] Sent ONE OOB datagram mode=maxctrl ident=0x....
[*] LAN observer probes after trigger: 0/3 replies
[+] CRASH INDICATOR (quick): LAN ping <DUT_LAN_IP> stopped replying after trigger (0/3 probes). The monitor may restart dray_dpdk and LAN may return; confirm via Web Diagnostics >> Debug Logs or a core. Power-cycle only if management stays down.
```

The OOB write itself is deterministic (GDB confirmation in §4.4). ARP is used
only to keep in-flight WAN TX mbufs active; it is not part of the vulnerability
trigger or required for the OOB write; the two WAN fragments alone reach
`memcpy`. See §4.3 for dependency analysis and tested WAN TX alternatives
(`artifacts/wan-only-validation.txt`); historical attempts/misses are recorded
in `artifacts/third-party-repro-audit.txt`.

### 3.3 Other scripts

Trigger scripts live in `poc/` and are run from the case directory; they take
the target WAN IP as the required argument, accept `--print-only` and optional
`--iface/--src-ip/--src-mac/--dst-mac` overrides, and share
`poc/musdk_fragment_oob_common.py`. Wrapper/helper options are listed below.

| Script | Entry | Purpose | Usage |
|---|---|---|---|
| `poc_natt_crash.py` | NAT-T | Single-OOB crash demo (recommended demo) | `sudo python3 poc/poc_natt_crash.py <TARGET_WAN_IP>` |
| `poc_gre_crash.py` | GRE | Same crash, second default entry | `sudo python3 poc/poc_gre_crash.py <TARGET_WAN_IP>` |
| `poc_natt_rounds.py` | NAT-T | Repeat single-OOB rounds in one run (no LAN observer) | `sudo python3 poc/poc_natt_rounds.py <TARGET_WAN_IP>` |
| `poc_natt_precise_oob.py` | NAT-T | Controlled precise OOB write (`N=1..1462`) | `sudo python3 poc/poc_natt_precise_oob.py <TARGET_WAN_IP> --oob-len 64` |
| `poc_gre_precise_oob.py` | GRE | Controlled precise OOB write | `sudo python3 poc/poc_gre_precise_oob.py <TARGET_WAN_IP> --oob-len 64` |
| `poc_natt_max_oob.py` | NAT-T | Max-length / wrap OOB modes | `sudo python3 poc/poc_natt_max_oob.py <TARGET_WAN_IP> --mode maxlen` |
| `poc_gre_max_oob.py` | GRE | Max-length / wrap OOB modes | `sudo python3 poc/poc_gre_max_oob.py <TARGET_WAN_IP> --mode maxlen` |
| `web_crash_log.py` | Web admin | Print latest dray_dpdk crash record from Debug Logs (optional) | `python3 poc/web_crash_log.py --target <TARGET_WAN_IP>` |

`--mode` accepts `maxlen` (L=65515), `maxctrl` (max write reach; default for
crash) and `large`. Crash scripts default to ARP-load grooming; `--wan-load none`
disables it. `poc_natt_rounds.py` adds `--attempts`/`--attempt-gap` and repeats
the single-OOB PoC with `--no-lan-ping`; it does not log in to Web or control
power. `poc/web_crash_log.py` requires Web admin credentials at run time
(`VIGOR_WEB_USER`/`VIGOR_WEB_PASSWORD` or flags); it is for validation, not part
of the unauthenticated trigger.

## 4. Root Cause Analysis

### 4.1 Data path and entry points

```text
WAN1 -> NETA / MUSDK -> dray_dpdk IPv4_parser (0x4ab098)
     -> M_ipv4_frag_collect (0x4a2b10)
          NAT-T caller 0x4a38b8 / 0x4a3914
          GRE caller   0x4a3d24
     -> M_ipv4_do_reassembly (0x4a30b0) -> memcpy 0x4a31d0
     -> pktmbuf pool -> TX completion neta_ppio_get_num_outq_done (0x892940)
     -> PC 0x7af300: ldrh w0,[x20,#18] (SIGSEGV)
```

![Root cause and crash dataflow](dataflow.png)

Vector sources: [`dataflow.svg`](dataflow.svg), [`topology.svg`](topology.svg).
NAT-T and GRE are default WAN parser paths; configured IPsec/WireGuard paths use
the same function and are not separate OOB points.

### 4.2 Vulnerable length arithmetic

```c
mtd_len_first;                 /* actual first L3 length */
T1;                            /* declared first total_length */
first_end = T1 - 20;
L = T2 - 20;                   /* declared second payload length */
v5 = (uint16_t)(208 + mtd_len_first + L - 128);
if (v5 > 0x800) return 0;      /* uint16 wrap bypasses guard */
dest = head + 208 + T1;
memcpy(dest, second_buf + 228, L);
```

The collector verifies fragment completion and a 16-bit declared end, but not
that `dest + L` fits the 2176-byte data room or that the second fragment
contains `L` actual bytes. Buffer geometry: `data_off=208`, data room
`0x880=2176`, OOB starts `head+2176`, pool stride `0xA40` (8192 objects).

| Mode | First frame / T1 | Second fragment | memcpy len | dest | copy end | Controlled OOB |
|---|---|---|---:|---|---:|---:|
| `precise` | F1=64, T1=1964 | offset=1944, T2=20+L | `L=N+4`, N≤1462 | head+2172 | head+2172+L | N bytes from head+2176 |
| `maxlen` | F1=1500, T1=28 | offset=8, T2=65535 | **65515** | head+236 | head+65751 | 0 (source OOB read) |
| `maxctrl` | F1=1500, T1=1580 | offset=1560, T2=63995 | 63975 | head+1788 | **head+65763** | 1078 bytes, rest source read |
| `large` | F1=1500, T1=1020 | offset=1000, T2=64555 | 64535 | head+1228 | head+65763 | 518 bytes, rest source read |

Wrap examples: `maxlen` `v5=(uint16)(208+1486+65515-128)=1545`; `maxctrl`
`v5=5`; `large` `v5=565`. Collector end must not wrap (`first_end+L≤65535`), so
`T2` is tuned per mode. Max single-datagram copy end is `head+65763`.

**Precise OOB control.** [`poc/poc_natt_precise_oob.py`](poc/poc_natt_precise_oob.py)
and [`poc/poc_gre_precise_oob.py`](poc/poc_gre_precise_oob.py) turn the overflow
into a deterministic relative write:

```text
F1=64, T1=1964 -> first_end=1944 (8-byte aligned), dest=head+2172
second offset=1944; payload=PAD! + N controlled bytes; T2=20+N+4; L=N+4
N=1..1462 (second frame=38+N<=1500); v5=134+N<=1596 (<0x800, no wrap)
OOB bytes: head+2176 .. head+2176+N-1, all attacker-controlled
copy end: head+2176+N; max N=1462 -> head+3638
```

`T1=1964` places `dest` four bytes before the data-room end; the `PAD!` prefix
fills `head+2172..2175`, so the first controlled OOB byte lands exactly at
`head+2176`. The second fragment supplies all `L=N+4` source bytes, so the copy
uses no source OOB read and no wrap; `--oob-len N` sets the exact overflow length
(1..1462). This is the exploit-relevant primitive for corrupting adjacent
pktmbuf metadata (e.g. `mbuf->next`), though absolute target placement still
depends on pool layout and grooming. Wrap modes trade content control for reach
up to ~63 KB.

### 4.3 Crash mechanism

The OOB write lands inside the ~21 MB `pktmbuf` pool. When it overwrites an
active TX mbuf's `next` pointer (`mbuf+0x50`), the TX completion loop follows
`x27=[mbuf+0x50]`, sets `x20=x27`, and faults at `PC=0x7af300`
(`ldrh w0,[x20,#18]`).

Cores confirm the path: NAT-T `x20/x27=0x5a5a...` (`'Z'` from earlier LAN-load
grooming), GRE `0x4141...` (`'A'` fragment pattern), NAT-T loop
`0x46462d30412d3435` (source OOB-read bytes); all at `PC=0x7af300`. Crash
requires active in-flight TX mbufs: the current WAN-only PoC creates them with
benign WAN ARP requests (DUT ARP replies are WAN TX) and WAN RX rotation, then
sends one OOB datagram. An idle single datagram may not fault because the write
stays inside the pool.

**ARP load: purpose and dependency.**

- **Not a trigger dependency.** ARP is not parsed by `M_ipv4_do_reassembly` and
  is not needed to reach the OOB write. The two WAN IPv4 fragments alone reach
  the vulnerable `memcpy`; `poc_natt_precise_oob.py` / `poc_gre_precise_oob.py`
  and the GDB readback in §4.4 send no ARP load (at most one-shot target-MAC
  resolution) and still execute the `memcpy`/OOB. ARP does not change `T1`,
  `L`, `v5` or `dest`.
- **Grooming only.** A single datagram becomes an observable crash only when an
  active in-flight WAN TX mbuf lies in the overwritten range, so TX completion
  follows the corrupted `next`. The PoC sends benign ARP requests to the DUT WAN
  IP; the DUT's normal ARP replies are WAN TX mbufs and keep those objects
  active while the one OOB datagram is sent. No device config, LAN traffic, or
  malformed ARP is involved.
- **If ARP/WAN TX is absent.** The OOB write still happens; an idle single
  datagram may not crash because the 63 KB write stays inside the ~21 MB pool.
  Any normal WAN TX traffic (management replies, TCP services, existing
  forwarding) can provide the same in-flight objects. The ARP load is simply
  the WAN-only way the PoC creates them; placement success is probabilistic.
- **Why not plain IPv4?** Default WAN has no accessible ICMP echo or UDP reply
  service, and inbound plain IPv4/UDP packets that are dropped allocate only RX
  mbufs. Tested WAN TX sources:

| WAN TX source | Default available | WAN-only test result |
|---|---|---|
| ARP request → ARP reply | yes | 20k pps × 2.5 s + one OOB: NAT-T crash observed (initial 3/3; audit later observed misses); same load without OOB stayed alive |
| TCP SYN → SYN-ACK / HTTP response | yes | 2k/10k/30k pps SYN and 264 HTTP requests tested; no crash in these runs |
| ICMP echo → echo reply | no (WAN ping filtered) | unavailable |
| UDP service request → reply | no default WAN responder | unavailable |
| Plain inbound IPv4/UDP (dropped) | RX mbufs only | 45.4k × 1400 B packets + OOB: no crash |

**Why the ~63 KB OOB often does not crash.** The maxctrl write covers only about
24 adjacent mbufs past the trigger object (write end `head+65763`; pool stride
`0xA40` ≈ 2.6 KB) inside a >20 MB pktmbuf pool. A fault requires an **active TX
mbuf** in that window whose `next` field is overwritten with an invalid nonzero
pointer and later walked by TX completion. ARP replies are short-lived, so high
ARP pps does not mean many concurrently active TX mbufs; beyond the first 1078
controlled OOB bytes the written content is source OOB read and may be zero or
benign. This makes WAN-only single-shot crashes probabilistic and boot/state
dependent. Per-round ARP timing plus several single-OOB attempts raises the
chance of at least one crash; a shared long ARP load plus batch OOB did not
(`artifacts/rounds-validation.txt`).

### 4.4 GDB confirmation

GDB at `memcpy` call `0x4a31d0` confirmed `x0` (dest), `x2` (len) and readback:

| Entry | Mode | dest | len | Result |
|---|---|---|---:|---|
| NAT-T | precise N=64 | head+2172 | 68 | `NATT_VERIFY!` at dest+4 = head+2176 |
| GRE | precise N=1462 | head+2172 | 1466 | `GRE_V1462!` at dest+4 = head+2176 |
| NAT-T | maxlen | head+236 | **65515** | max 16-bit length accepted |
| NAT-T | maxctrl | head+1788 | 63975 | max write reach accepted |

Logs: `artifacts/gdb-natt-precise-oob.txt`,
`artifacts/gdb-gre-precise-oob.txt`, `artifacts/gdb-natt-max-hit-summary.txt`.

## 5. Real-Device Validation Procedure

![Validation topology](topology.png)

### 5.1 Hardware and setup

- Physical Vigor2962, firmware 4.4.6.4, default WAN configuration; WAN1 attached
  to a Linux host with raw packet access; Web admin access (HTTPS) for crash
  confirmation via Web Debug Logs. A power-cycle method is used manually when
  management stays unreachable; the repository contains no power automation or
  power-API credentials.
- Recommended acceptance flow: boot once, run `poc/poc_natt_rounds.py`
  (10 rounds of WAN ARP load + RX rotation + ONE OOB each; no LAN observer), then
  check Web Debug Logs for a newer `Process Die`. No LAN traffic or LAN observer
  is required. An optional LAN ping observer is only a quick, non-authoritative
  indicator; the monitor may restart `dray_dpdk` and LAN may recover after a
  crash. No device configuration change is required.
- The single-OOB demo (`poc_natt_crash.py`) remains the vulnerability primitive;
  single attempts are probabilistic. Optional GDB/core access is only for
  evidence in §6; acceptance uses Web Debug Logs (no CLI/console required).

```text
Vigor2962_v4.4.6.4.zip   SHA-256 51db38bed6da631e0a69294677fc9ac00b4059f8def588ce6112f0065f912b29
v2962_4464.all           SHA-256 de4d5150573828efbd2c538d9e1dd3e43a41ddc1aa451575058c6e5a4289e85f
                         MD5     0a35925b7e0e7a4d284bd429e7206c57
dray_dpdk                MD5     6ad56a7fa8207212f6a60a7b72ef9ae3
                         SHA-256 c294f094ea20ee59f23c4aa991b74b84b7f45b2ee0b51716e6b7fd25a64b6594
                         ELF64 AArch64, stripped, dynamic
```

### 5.2 Controlled write verification (optional, GDB)

From the case directory, check geometry first:

```bash
python3 poc/poc_natt_precise_oob.py <TARGET_WAN_IP> --print-only --oob-len 1462
python3 poc/poc_gre_precise_oob.py  <TARGET_WAN_IP> --print-only --oob-len 1462
python3 poc/poc_natt_max_oob.py     <TARGET_WAN_IP> --print-only --mode maxctrl
```

Expected: precise `dest=head+2172`, OOB start `head+2176`, `memcpy_len=1466`,
`controlled_oob=1462`; `maxctrl` `dest=head+1788`, `copy_end=head+65763`,
`memcpy_len=63975`; `maxlen` `memcpy_len=65515`.

With authorized GDB access, attach to `dray_dpdk` and break at call/return:

```gdb
hbreak *0x4a31d0
continue
# x0=dest, x1=src, x2=len
hbreak *0x4a31d4
continue
x/32bx $x0
```

Send one precise datagram (`sudo python3 poc/poc_natt_precise_oob.py <TARGET_WAN_IP> --oob-len 64 --marker NATT_OOB_START!`); expect
`x2=68` and marker at `head+2176`. GRE N=1462 gives `x2=1466`; `maxlen`/`maxctrl`
give `x2=65515`/`63975`. Detach quickly to avoid pausing the data plane; do not
use GDB for crash validation.

### 5.3 Crash validation

1. Re-check the current DUT WAN IP (DHCP) and firmware 4.4.6.4; confirm the Web
   admin UI/HTTPS is reachable. On a used device, record the baseline latest
   `dpdk_dies_Process Die` timestamp (manual Web Debug Logs or helper); on a clean
   device, "none" is the baseline. Optionally start a LAN ping observer as a
   quick indicator only.
2. Run the recommended one-run flow from §3.1:
   `sudo python3 poc/poc_natt_rounds.py <TARGET_WAN_IP>` (10 rounds, each one
   OOB, no LAN observer). For the vulnerability primitive use
   `sudo python3 poc/poc_natt_crash.py <TARGET_WAN_IP>` (one OOB; optional
   `--no-lan-ping`). Both use WAN ARP grooming and send no LAN traffic.
3. Wait 10–30 s for monitor auto-restart; LAN may recover, flap or stay down;
   WAN80/Web may stay reachable. Capture Web Debug Logs as in §3.1
   (`Diagnostics >> Debug Logs`, or `poc/web_crash_log.py --target <TARGET_WAN_IP>`)
   and check for a Process Die/monitor record newer than baseline/trigger and
   the crash core. This is the authoritative acceptance check; it works even
   when LAN is down as long as Web is reachable.
4. If no new Process Die record: rerun the rounds script (or the single-OOB demo);
   power-cycle manually when management is unreachable or before a clean retry.
   Logs persist and can be downloaded after recovery. A cold boot may set RTC to
   2000, which does not affect the result.
5. The 10-round one-run flow is probabilistic, not 100%: fresh-boot validation
   produced a new Process Die in 4/4 runs (including a fresh-clone README run);
   if a run misses, retry and re-check logs. A single OOB attempt is less
   reliable; see §4.3 and `artifacts/rounds-validation.txt`.

### 5.4 Emulation boundary

The research workspace's QEMU environment (`emulation/linux-then-drayos`, not
included here) boots Linux/DrayOS over VirtIO and explicitly skips MUSDK/DPDK;
QEMU `virt` provides no NETA/MUSDK devices, UIO drivers or hugepages, and
`dray_dpdk` is never started. Neither the OOB write nor the TX-completion crash
exists there. Dynamic validation requires physical Armada-3720 hardware; no
emulation reproduction is claimed.

### 5.5 Cleanup

Stop any local traffic generators and power-cycle the DUT after a crash before
returning it to service.

## 6. Evidence

All artifacts are in `artifacts/`; GDB commands and core decompression are in
[`artifacts/README.md`](artifacts/README.md).

| Evidence | Files | Result |
|---|---|---|
| Precise controlled OOB | `gdb-natt-precise-oob.txt`, `gdb-gre-precise-oob.txt` | `x2=68`/`1466`; marker at `dest+4=head+2176` |
| Max overflow | `gdb-natt-max-hit-summary.txt` | `maxlen` `x2=65515`; `maxctrl` `x2=63975` |
| NAT-T single-datagram crash | `dray_dpdk-natt-single-crash.core.gz`, `gdb-natt-single-crash.txt` | `Process Die` 20261224_092800; PID 1462→3806; `PC=0x7af300`; `x20/x27=0x5a...` |
| GRE single-datagram crash | `dray_dpdk-gre-single-crash.core.gz`, `gdb-gre-single-crash.txt` | `Process Die` 20261224_094748; PID 1462→13816; `PC=0x7af300`; `x20/x27=0x41...` |
| WAN-only single-datagram crash | `dray_dpdk-wan-arp-single-crash.core.gz`, `gdb-wan-arp-single-crash.txt` | WAN ARP groom + one OOB: `Process Die` 20261224_151100; `PC=0x7af300`; `x20/x27=0x44...`; core captured via Web Debug Logs |
| Web Debug Logs capture | `web-dbglog-single-oob.txt` | Basic Logs archive: new Process Die/monitor lines + newest core; Syslog Explorer is not a crash channel; optional helper prints latest record |
| WAN-only rounds validation | `rounds-validation.txt` | Single/burst/shared-ARP vs per-round ARP + one OOB: 10-round fresh-boot runs produced new Process Die 4/4; single and batch modes probabilistic |
| Fresh-clone closure | `fresh-clone-closure.txt` | Fresh clone at README commit `d6818a7`, WAN-only, no LAN observer: one 10-round run changed Process Die 37→41; first run succeeded |
| Crash log excerpt | `errorDetectedTimeLog-excerpt.txt` | 4.4.6.4 `dpdk_dies_Process Die` records |
| WAN-only validation | `wan-only-validation.txt` | ARP-load NAT-T runs vs controls; plain IPv4/UDP and HTTP load results |
| Third-party repro audit | `third-party-repro-audit.txt` | Fresh-clone README attempts, misses, later crash, transient ping event, coupling checklist, Web Debug Logs correction |
| Hashes | `SHA256SUMS` | firmware, `dray_dpdk`, raw/compressed cores, logs, scripts |

Raw cores are 35,106,816 bytes; raw MD5/SHA-256 are in `artifacts/SHA256SUMS`.
Committed `.core.gz` files decompress to the raw cores. `dray_dpdk` is not
redistributed; extract it from the hashed firmware image. Other 4.4.6.4 runs hit
the same site: NAT-T loop `20261224_091907` (`x20/x27=0x46462d30412d3435`),
NAT-T rerun after RTC reset `20000101_000042` (`x20/x27=0x5151...`), GRE rerun
`20261224_095614`, and one-command demo `20261224_113608` (PID 1462→2458).
The NAT-T/GRE single-datagram cores above were collected with earlier LAN-load
grooming at the same trigger/crash site. The WAN-only ARP-load build produced
real `Process Die` records and, in a later single-datagram attempt, a new core
captured through Web Debug Logs (`20261224_151100`, `PC=0x7af300`); fresh-clone
attempts still missed, so single-attempt success remains probabilistic. Monitor
`Process Die` restarts `dray_dpdk`; LAN management may stay offline or return
(observed: 0/3 probes, LAN back ~7 s later, then down). LAN ping is therefore only
a quick indicator; `errorDetectedTimeLog`, the monitor line in `current`, and the
core from Web Debug Logs are authoritative. Cores were captured with
`core_pattern=/app/core/%e.core`; Basic Debug Logs includes the newest core, and
Full Logs includes all cores plus a 10 s capture. Repeated per-round ARP + one
OOB (10 rounds in one run, no LAN) produced new Process Die in 4/4 fresh-boot runs,
including a fresh-clone README run (`artifacts/fresh-clone-closure.txt`); single
attempts and shared-load batch OOB were not reliable (see
`artifacts/rounds-validation.txt`).

## 7. Impact

- Unauthenticated WAN OOB write in `dray_dpdk`, default config, via NAT-T
  UDP/4500 or GRE proto47/`0x880b`; configured IPsec/WireGuard share the function.
- One `maxctrl` datagram plus normal in-flight WAN TX mbufs (e.g. WAN ARP
  request/reply grooming; not part of the trigger) can crash `dray_dpdk`:
  `SIGSEGV` at `0x7af300`, `Process Die`, monitor auto-restart; LAN management
  may go offline or recover, WAN80/Web may stay reachable; power-cycle only if
  management does not recover. Crash is verified via Web Debug Logs
  (`errorDetectedTimeLog`/`current`/core).
- Primitive: up to 1462 fully controlled bytes at `head+2176` (precise), or up to
  ~63 KB OOB via `uint16` wrap; destination is relative to the mbuf pool, not an
  arbitrary address.
- RCE not demonstrated; confirmed impact is OOB corruption and remote DoS. One
  root cause, one crash location; NAT-T/GRE are not separate findings.

## 8. Remediation

- In `M_ipv4_do_reassembly`, use non-truncating length arithmetic and reject any
  fragment chain where `dest+len` exceeds the mbuf data room or `len` exceeds the
  actual second-fragment payload; validate before `memcpy`.
- In `M_ipv4_frag_collect`, reject declared/actual length mismatches and ensure
  the `v5` guard cannot be bypassed by 16-bit truncation; harden TX-completion
  chain walking against corrupted `next` metadata.
- Workaround: filter fragmented IPv4 for UDP/4500 and proto47/GRE at the WAN
  boundary. No fixed 4.4.6.4 build was tested; verify fixes with §4.4/§5.

## 9. References

- DrayTek Vigor2962 4.4.6.4 firmware and release note; hashes and extraction
  notes in [`Firmwares/README.md`](../../Firmwares/README.md).
- RFC 791 (IPv4 fragmentation/reassembly), RFC 826 (ARP), RFC 3948 (NAT-T
  UDP encapsulation), RFC 2637 (PPTP GRE), RFC 2784 (GRE).
- DPDK `rte_mbuf`/mempool and Marvell MUSDK NETA documentation.
- Case catalog: [`../../CATALOG.md`](../../CATALOG.md).
