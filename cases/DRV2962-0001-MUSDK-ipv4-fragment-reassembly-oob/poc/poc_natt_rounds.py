#!/usr/bin/env python3
"""WAN-only, no-LAN repeated single-OOB run for one-script crash checks.

Each round runs the normal NAT-T crash PoC once: WAN ARP request/reply load,
WAN RX rotation and exactly ONE maxctrl OOB datagram. Rounds repeat in one script
execution so a tester who boots the default-config DUT once can run one command
and then inspect Web Debug Logs for a new Process Die record.

This wrapper does not observe LAN, does not use Web admin credentials and does
not power-cycle anything. It only sends the repeatable WAN-only trigger rounds;
crash confirmation is the separate Web Debug Logs check in README §3.1. Sending
one OOB datagram is probabilistic; the run is a short sequence of single-OOB
attempts, not a guaranteed one-shot crash.
"""

import argparse
import os
import subprocess
import sys
import time


def main():
    ap = argparse.ArgumentParser(
        description="Run N WAN-only single-OOB rounds (no LAN observer) in one "
                    "script; check Web Debug Logs afterwards for Process Die"
    )
    ap.add_argument("target", help="current DUT WAN IPv4 address")
    ap.add_argument("--attempts", type=int, default=10,
                    help="number of single-OOB rounds (default: 10)")
    ap.add_argument("--attempt-gap", type=float, default=2.0,
                    help="seconds between rounds (default: 2.0)")
    args = ap.parse_args()
    if args.attempts < 1:
        ap.error("--attempts must be >= 1")
    if os.geteuid() != 0:
        print("[!] run with sudo/root (raw packet socket required)", file=sys.stderr)
        return 1
    here = os.path.dirname(os.path.abspath(__file__))
    child = os.path.join(here, "poc_natt_crash.py")
    print(f"[*] {args.attempts} rounds; each round = WAN ARP load + RX rotation "
          f"+ ONE NAT-T maxctrl OOB datagram; no LAN observer")
    for i in range(1, args.attempts + 1):
        print(f"\n[*] ===== round {i}/{args.attempts} =====", flush=True)
        rc = subprocess.call(
            [sys.executable, child, args.target, "--no-lan-ping"]
        )
        if rc != 0:
            print(f"[!] round {i} exited with {rc}", file=sys.stderr)
        if i < args.attempts:
            time.sleep(max(0.0, args.attempt_gap))
    print("\n[+] rounds finished. Check Web UI Diagnostics >> Debug Logs "
          "(or web_crash_log.py) for a new dpdk_dies_Process Die timestamp; "
          "if none appeared, rerun or use the manual Web log flow.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
