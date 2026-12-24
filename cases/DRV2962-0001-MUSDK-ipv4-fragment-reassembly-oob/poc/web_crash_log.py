#!/usr/bin/env python3
"""Capture Vigor2962 Web Debug Logs as authoritative crash evidence.

This uses only the normal Web management interface (HTTPS, admin login):
  Diagnostics >> Debug Logs >> Basic Logs >> Generate Log >> Download
The generated archive contains /var/log/drayos/current (including monitor
"dray_dpdk dies (Process Die)" lines), /app/core/errorDetectedTimeLog
(dpdk_dies_Process Die records) and, when ready, the latest coredump.

It does not use any CLI/console channel. Web admin credentials are supplied by
the validator at run time and are never stored in this repository.

Typical use:
  1. Before the PoC, capture a baseline:
       export VIGOR_WEB_PASSWORD='<WEB_ADMIN_PASSWORD>'
       python3 web_crash_log.py --target <DUT_WAN_IP> --out /tmp/base.tar
     Note the printed "Process Die entries" count N.
  2. Run the crash PoC, wait for the DUT to settle/auto-restart, then:
       python3 web_crash_log.py --target <DUT_WAN_IP> --baseline-count N
     Exit code 0 and "PASS" mean a new Process Die record was captured.
"""

import argparse
import base64
import getpass
import http.cookiejar
import io
import os
import random
import re
import ssl
import sys
import tarfile
import time
import urllib.parse
import urllib.request

CHARS = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678"


def _rand(n):
    return "".join(random.choice(CHARS) for _ in range(n))


class WebSession:
    def __init__(self, base, timeout=20):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.cookies = http.cookiejar.CookieJar()
        ctx = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies),
            urllib.request.HTTPSHandler(context=ctx),
        )

    def get(self, path):
        req = urllib.request.Request(
            self.base + path,
            headers={"User-Agent": "Vigor2962-crash-validator/1.0"},
        )
        return self.opener.open(req, timeout=self.timeout).read()

    def post(self, path, fields, referer=None):
        body = urllib.parse.urlencode(fields)
        headers = {
            "Content-Type": "application/json;charset=utf-8",
            "Accept": "application/json, text/plain, */*",
            "User-Agent": "Vigor2962-crash-validator/1.0",
        }
        if referer:
            headers["Referer"] = self.base + referer
        req = urllib.request.Request(
            self.base + path, data=body.encode(), headers=headers
        )
        return self.opener.open(req, timeout=self.timeout).read()


def login(base, user, password, timeout=20):
    s = WebSession(base, timeout)
    s.get("/weblogin.htm")
    fields = [
        ("aa", base64.b64encode(user.encode()).decode()),
        ("ab", base64.b64encode(password.encode()).decode()),
        ("sslgroup", "-1"),
        ("sFormAuthStr", _rand(15)),
        ("sLang", "en"),
        ("_csrf", _rand(64)),
    ]
    s.post("/cgi-bin/wlogin.cgi", fields)
    return s


def _auth_token(html):
    m = re.search(r'name=sFormAuthStr[^>]*value="?([^"> ]+)', html)
    if not m:
        raise RuntimeError("Web login failed or Debug Logs page is unavailable")
    return m.group(1)


def get_state(s, token):
    html = s.get("/cgi-bin/V2X00.cgi?sFormAuthStr=%s&fid=2205" % token).decode(
        "utf-8", "replace"
    )
    token = _auth_token(html)
    st = re.search(r"dbglog_status\s*=\s*([^;]*)", html)
    ts = re.search(r"dbglog_time\s*=\s*([^;]*)", html)
    status = st.group(1).strip() if st else "0"
    stamp = ts.group(1).strip() if ts else "0"
    return token, status, stamp


def _open_tar(data):
    try:
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except (tarfile.TarError, EOFError, OSError):
        return None


def generate_dbglog(s, mode="basic", timeout=120, poll=2.0):
    html = s.get("/doc/dbglog.htm").decode("utf-8", "replace")
    token = _auth_token(html)
    token, status, stamp = get_state(s, token)
    if mode == "full":
        fields = {
            "mode": "1",
            "cd_chk": "1",
            "cd_mode": "3",
            "slowpath_chk": "1",
            "slowpath_mode": "10",
        }
    else:
        fields = {
            "mode": "0",
            "cd_chk": "1",
            "cd_mode": "1",
            "slowpath_chk": "0",
            "slowpath_mode": "10",
        }
    fields.update(
        {"fid": "2205", "iAct": "1", "sFormAuthStr": token}
    )
    print("[*] requesting Debug Log generation (%s logs)" % mode, flush=True)
    s.post("/dbglog_generate?sFormAuthStr=" + token, fields, referer="/doc/dbglog.htm")
    end = time.time() + timeout
    while time.time() < end:
        time.sleep(poll)
        token, status, stamp = get_state(s, token)
        if status not in ("2", "5") and stamp not in ("0", ""):
            print("[+] Debug Log ready (status=%s, stamp=%s)" % (status, stamp), flush=True)
            return token, int(stamp)
    raise RuntimeError("Debug Log generation did not become ready within %ss" % timeout)


def download_dbglog(s, token, stamp, model, out):
    import datetime

    candidates = []
    for label, dt in (
        ("local", datetime.datetime.fromtimestamp(stamp)),
        ("utc", datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc)),
    ):
        candidates.append((label, "%s_%s_dbglog.tar" % (model, dt.strftime("%Y%m%d_%H%M"))))
    candidates.append(("fixed", "dbglog.tar"))
    last = None
    for label, fn in candidates:
        path = "/" + fn + "?sFormAuthStr=" + token
        try:
            data = s.get(path)
        except Exception as exc:  # HTTP errors, timeouts
            last = exc
            continue
        check = _open_tar(data)
        if check is not None and len(data) > 1000:
            check.close()
            with open(out, "wb") as fh:
                fh.write(data)
            print("[+] Debug Log archive downloaded: %s (%s, %d bytes)"
                  % (out, label, len(data)))
            return data
        last = RuntimeError("HTTP response was not a debug archive")
    raise RuntimeError("Debug Log download failed: %s" % last)


def summarize_archive(data, baseline_count=None):
    tf = _open_tar(data)
    if tf is None:
        raise RuntimeError("downloaded file is not a tar archive")
    members = {m.name: m for m in tf.getmembers()}
    err = members.get("errorDetectedTimeLog")
    cur = members.get("current")
    process_die = []
    monitor_die = []
    if err is not None:
        raw = b"".join(tf.extractfile(err).read().split(b"\x00"))
        text = raw.decode("utf-8", "replace")
        process_die = re.findall(
            r"(\d{8}_\d{6}[^\r\n]*?dpdk_dies_Process Die)", text
        )
        heartbeat = re.findall(
            r"(\d{8}_\d{6}[^\r\n]*?dpdk_dies_Heartbeat Stop)", text
        )
        print("[*] errorDetectedTimeLog: Process Die=%d, Heartbeat Stop=%d"
              % (len(process_die), len(heartbeat)))
        if process_die:
            print("[*] latest Process Die: %s" % process_die[-1])
            for line in process_die[-3:]:
                print("    %s" % line)
    else:
        print("[!] errorDetectedTimeLog missing from Debug Log archive")
    if cur is not None:
        raw = b"".join(tf.extractfile(cur).read().split(b"\x00"))
        text = raw.decode("utf-8", "replace")
        monitor_die = re.findall(
            r"(\d{8}_\d{6}[^\r\n]*?\[Monitor\] dray_dpdk dies \(Process Die\)[^\r\n]*)",
            text,
        )
        print("[*] current: monitor dray_dpdk Process Die lines=%d"
              % len(monitor_die))
        if monitor_die:
            print("[*] latest monitor line: %s" % monitor_die[-1])
    else:
        print("[!] current log missing from Debug Log archive")
    for name in ("newest_CD.tar.gz", "all_CD.tar.gz"):
        m = members.get(name)
        if m is None:
            continue
        payload = tf.extractfile(m).read()
        print("[*] coredump archive %s: %d bytes compressed" % (name, len(payload)))
        inner = None
        try:
            inner = tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz")
        except (tarfile.TarError, EOFError, OSError):
            pass
        if inner is not None:
            for im in inner.getmembers():
                if im.isfile():
                    print("    %s (%d bytes raw)" % (im.name, im.size))
            inner.close()
    tf.close()
    if baseline_count is not None:
        new_count = len(process_die)
        if new_count > baseline_count:
            print("[+] PASS: Process Die count increased %d -> %d"
                  % (baseline_count, new_count))
            return 0
        print("[-] FAIL: no new Process Die record (baseline %d, current %d)"
              % (baseline_count, new_count))
        return 2
    print("[*] Compare the latest Process Die timestamp with this run, or pass "
          "--baseline-count <N> from a pre-trigger capture.")
    return 0


def main():
    ap = argparse.ArgumentParser(
        description="Download Vigor2962 Web Debug Logs and summarize crash records "
                    "(standard Web admin channel; no CLI/console access)"
    )
    ap.add_argument("--target", required=True,
                    help="DUT WAN (or LAN) IP; Web UI on HTTPS port 443")
    ap.add_argument("--web-port", type=int, default=443)
    ap.add_argument("--web-url", default=None,
                    help="override Web base URL, e.g. https://<IP>:443")
    ap.add_argument("--web-user", default=os.environ.get("VIGOR_WEB_USER", "admin"))
    ap.add_argument("--web-password", default=os.environ.get("VIGOR_WEB_PASSWORD"))
    ap.add_argument("--mode", choices=["basic", "full"], default="basic",
                    help="basic = logs + latest core; full = logs + all cores + "
                         "10 s packet capture")
    ap.add_argument("--model", default="Vigor2962",
                    help="model prefix used in the download filename")
    ap.add_argument("--out", default="vigor2962-dbglog.tar",
                    help="where to save the downloaded Debug Log archive")
    ap.add_argument("--baseline-count", type=int, default=None,
                    help="Process Die count from a pre-trigger capture; exit 0 only "
                         "if the new capture contains more")
    ap.add_argument("--timeout", type=int, default=120,
                    help="seconds to wait for Debug Log generation (default: 120)")
    args = ap.parse_args()
    password = args.web_password
    if not password:
        if sys.stdin.isatty():
            password = getpass.getpass("Web admin password: ")
        else:
            ap.error("provide --web-password or VIGOR_WEB_PASSWORD")
    base = args.web_url or "https://%s:%d" % (args.target, args.web_port)
    try:
        s = login(base, args.web_user, password, timeout=20)
        token, stamp = generate_dbglog(s, args.mode, timeout=args.timeout)
        data = download_dbglog(s, token, stamp, args.model, args.out)
        rc = summarize_archive(data, args.baseline_count)
    except Exception as exc:
        print("[!] web crash log capture failed: %s" % exc, file=sys.stderr)
        return 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
