#!/usr/bin/env python3
"""Print the latest dray_dpdk crash record using the DUT Web Debug Logs.

Optional helper; it only automates the normal Web admin clicks:
  login -> Diagnostics >> Debug Logs >> Basic Logs >> Generate Log >> Download
then prints the latest `dpdk_dies_Process Die` record from errorDetectedTimeLog
and the latest monitor line from current. It never uses a CLI/console channel.

One-command use after the PoC (compare the printed timestamp with the trigger):

    VIGOR_WEB_PASSWORD='<WEB_ADMIN_PASSWORD>' \
        python3 web_crash_log.py --target <TARGET_WAN_IP>

Basic Logs includes errorDetectedTimeLog, current and the latest coredump; use
the manual Web UI instructions in README §3.1 to download and inspect the full
archive/core.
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
        ctx = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            urllib.request.HTTPSHandler(context=ctx),
        )

    def get(self, path):
        req = urllib.request.Request(
            self.base + path,
            headers={"User-Agent": "Vigor2962-crash-view/1.0"},
        )
        return self.opener.open(req, timeout=self.timeout).read()

    def post(self, path, fields, referer=None):
        headers = {
            "Content-Type": "application/json;charset=utf-8",
            "Accept": "application/json, text/plain, */*",
            "User-Agent": "Vigor2962-crash-view/1.0",
        }
        if referer:
            headers["Referer"] = self.base + referer
        req = urllib.request.Request(
            self.base + path,
            data=urllib.parse.urlencode(fields).encode(),
            headers=headers,
        )
        return self.opener.open(req, timeout=self.timeout).read()


def login(base, user, password, timeout=20):
    s = WebSession(base, timeout)
    s.get("/weblogin.htm")
    s.post(
        "/cgi-bin/wlogin.cgi",
        [
            ("aa", base64.b64encode(user.encode()).decode()),
            ("ab", base64.b64encode(password.encode()).decode()),
            ("sslgroup", "-1"),
            ("sFormAuthStr", _rand(15)),
            ("sLang", "en"),
            ("_csrf", _rand(64)),
        ],
    )
    return s


def _token(html):
    m = re.search(r'name=sFormAuthStr[^>]*value="?([^"> ]+)', html)
    if not m:
        raise RuntimeError("Web login failed or Debug Logs page unavailable")
    return m.group(1)


def _state(s, token):
    html = s.get("/cgi-bin/V2X00.cgi?sFormAuthStr=%s&fid=2205" % token).decode(
        "utf-8", "replace"
    )
    token = _token(html)
    st = re.search(r"dbglog_status\s*=\s*([^;]*)", html)
    ts = re.search(r"dbglog_time\s*=\s*([^;]*)", html)
    return token, (st.group(1).strip() if st else "0"), (
        ts.group(1).strip() if ts else "0"
    )


def generate_basic_log(s, timeout=120):
    token = _token(s.get("/doc/dbglog.htm").decode("utf-8", "replace"))
    token, _, _ = _state(s, token)
    s.post(
        "/dbglog_generate?sFormAuthStr=" + token,
        {
            "mode": "0",
            "cd_chk": "1",
            "cd_mode": "1",
            "slowpath_chk": "0",
            "slowpath_mode": "10",
            "fid": "2205",
            "iAct": "1",
            "sFormAuthStr": token,
        },
        referer="/doc/dbglog.htm",
    )
    end = time.time() + timeout
    while time.time() < end:
        time.sleep(2)
        token, status, stamp = _state(s, token)
        if status not in ("2", "5") and stamp not in ("0", ""):
            return token, int(stamp)
    raise RuntimeError("Debug Log generation timeout")


def download(s, token, stamp):
    import datetime

    names = []
    for dt in (
        datetime.datetime.fromtimestamp(stamp),
        datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc),
    ):
        names.append("Vigor2962_%s_dbglog.tar" % dt.strftime("%Y%m%d_%H%M"))
    names.append("dbglog.tar")
    for name in names:
        try:
            data = s.get("/" + name + "?sFormAuthStr=" + token)
            tarfile.open(fileobj=io.BytesIO(data), mode="r:*").close()
            return data
        except Exception:
            continue
    raise RuntimeError("Debug Log download failed")


def main():
    ap = argparse.ArgumentParser(
        description="Print the latest dray_dpdk crash record via Web Debug Logs "
                    "(optional helper; no CLI/console)")
    ap.add_argument("--target", required=True, help="DUT WAN/LAN IP")
    ap.add_argument("--web-user", default=os.environ.get("VIGOR_WEB_USER", "admin"))
    ap.add_argument("--web-password", default=os.environ.get("VIGOR_WEB_PASSWORD"))
    args = ap.parse_args()
    password = args.web_password
    if not password:
        if sys.stdin.isatty():
            password = getpass.getpass("Web admin password: ")
        else:
            ap.error("provide --web-password or VIGOR_WEB_PASSWORD")
    try:
        s = login("https://%s" % args.target, args.web_user, password)
        token, stamp = generate_basic_log(s)
        data = download(s, token, stamp)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            members = {m.name: m for m in tf.getmembers()}
            err = tf.extractfile(members["errorDetectedTimeLog"]).read()
            text = b"".join(err.split(b"\x00")).decode("utf-8", "replace")
            crashes = re.findall(r"(\d{8}_\d{6}[^\r\n]*?dpdk_dies_Process Die)", text)
            cur = tf.extractfile(members["current"]).read()
            ctext = b"".join(cur.split(b"\x00")).decode("utf-8", "replace")
            monitors = re.findall(
                r"(\d{8}_\d{6}[^\r\n]*?\[Monitor\] dray_dpdk dies \(Process Die\)[^\r\n]*)",
                ctext,
            )
    except Exception as exc:
        print("[!] web crash log capture failed: %s" % exc, file=sys.stderr)
        return 1
    if crashes:
        print("Latest dray_dpdk crash record:")
        print("  %s" % crashes[-1])
    else:
        print("No dpdk_dies_Process Die record found in errorDetectedTimeLog.")
    if monitors:
        print("Latest monitor line:")
        print("  %s" % monitors[-1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
