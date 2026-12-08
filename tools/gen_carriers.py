#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

import argparse
import base64
import sys
import urllib.request
import xml.etree.ElementTree as ET

LINEAGE_URL = "https://raw.githubusercontent.com/LineageOS/android_vendor_lineage/lineage-22.1/prebuilt/common/etc/apns-conf.xml"
AOSP_URL = "https://android.googlesource.com/device/sample/+/refs/heads/main/etc/apns-full-conf.xml?format=TEXT"

DEFAULT_PROXY_UA = "Android-Mms/2.0"
DEFAULT_PROXY_ACCEPT = "*/*, application/vnd.wap.mms-message, application/vnd.wap.sic"


def sanitize(s: str) -> str:
    return (s or "").replace("\t", " ").replace("\r", "").replace("\n", "").strip()


def norm_proto(proto: str) -> str:
    p = (proto or "").strip().lower()
    if p in ("ip", "ipv4"):
        return "ipv4"
    if p == "ipv6":
        return "ipv6"
    return "ipv4v6"


def fetch_xml(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "imsd-gen-carriers/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read()
    if url.endswith("?format=TEXT"):
        return base64.b64decode(data)
    return data


def parse_apns(xml_bytes: bytes) -> dict[str, dict]:
    root = ET.fromstring(xml_bytes)
    by_plmn: dict[str, list[dict]] = {}
    for el in root.findall("apn"):
        a = el.attrib
        mcc = sanitize(a.get("mcc", ""))
        mnc = sanitize(a.get("mnc", ""))
        if not (mcc.isdigit() and len(mcc) == 3 and mnc.isdigit() and len(mnc) in (2, 3)):
            continue
        if sanitize(a.get("mvno_type", "")):
            continue
        plmn = mcc + mnc
        by_plmn.setdefault(plmn, []).append(a)

    out: dict[str, dict] = {}
    for plmn, items in by_plmn.items():
        ims_mmsc = None
        mms_candidates = []
        for a in items:
            types = {t.strip().lower() for t in a.get("type", "").split(",") if t.strip()}
            mmsc = sanitize(a.get("mmsc", ""))
            apn = sanitize(a.get("apn", ""))
            if "ims" in types and mmsc:
                ims_mmsc = a
            if "mms" in types and (mmsc or apn):
                mms_candidates.append((0 if "default" not in types else 1, a))

        if ims_mmsc is not None:
            out[plmn] = {
                "plmn": plmn,
                "name": sanitize(ims_mmsc.get("carrier", "")),
                "mmsc": sanitize(ims_mmsc.get("mmsc", "")),
                "sms_psi": "",
                "mms_apn": "",
                "mms_ip_type": "",
                "mms_proxy": "",
                "mms_proxy_port": 0,
                "mms_user_agent": "",
                "mms_accept": "",
                "tested": 0,
            }
            continue

        if not mms_candidates:
            continue

        mms_candidates.sort(key=lambda x: (x[0], 0 if sanitize(x[1].get("mmsc", "")) else 1))
        a = mms_candidates[0][1]
        proxy = sanitize(a.get("mmsproxy", ""))
        port_s = sanitize(a.get("mmsport", ""))
        port = int(port_s) if port_s.isdigit() and 0 < int(port_s) <= 65535 else 0
        out[plmn] = {
            "plmn": plmn,
            "name": sanitize(a.get("carrier", "")),
            "mmsc": sanitize(a.get("mmsc", "")),
            "sms_psi": "",
            "mms_apn": sanitize(a.get("apn", "")),
            "mms_ip_type": norm_proto(a.get("protocol", "")),
            "mms_proxy": proxy,
            "mms_proxy_port": port,
            "mms_user_agent": DEFAULT_PROXY_UA if proxy else "",
            "mms_accept": DEFAULT_PROXY_ACCEPT if proxy else "",
            "tested": 0,
        }
    return out


def load_overrides(path: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            while len(cols) < 11:
                cols.append("")
            plmn = cols[0].strip()
            if not plmn:
                continue
            out[plmn] = {
                "plmn": plmn,
                "name": cols[1],
                "mmsc": cols[2],
                "sms_psi": cols[3],
                "mms_apn": cols[4],
                "mms_ip_type": cols[5],
                "mms_proxy": cols[6],
                "mms_proxy_port": int(cols[7]) if cols[7].isdigit() else 0,
                "mms_user_agent": cols[8],
                "mms_accept": cols[9],
                "tested": 1 if cols[10] == "1" else 0,
            }
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--xml", help="local apns-conf.xml path (default: fetch LineageOS then AOSP)")
    ap.add_argument("--url", help="override upstream XML URL")
    ap.add_argument("--overrides", default="data/carrier_overrides.tsv")
    ap.add_argument("-o", "--output", default="data/carriers.tsv")
    args = ap.parse_args()

    if args.xml:
        with open(args.xml, "rb") as f:
            xml_bytes = f.read()
        source = args.xml
    else:
        urls = [args.url] if args.url else [LINEAGE_URL, AOSP_URL]
        xml_bytes = None
        source = ""
        for u in urls:
            try:
                xml_bytes = fetch_xml(u)
                source = u
                break
            except Exception as e:
                print(f"gen_carriers: {u}: {e}", file=sys.stderr)
        if xml_bytes is None:
            print("gen_carriers: failed to fetch upstream apns-conf.xml", file=sys.stderr)
            return 1

    entries = parse_apns(xml_bytes)
    if args.overrides:
        entries.update(load_overrides(args.overrides))

    # Longest PLMN prefix first so 6-digit MNCs match before any shared 5-digit prefix.
    ordered = sorted(entries.values(), key=lambda e: (-len(e["plmn"]), e["plmn"]))

    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"# Generated from {source}\n")
        for e in ordered:
            f.write(
                "\t".join([
                    e["plmn"],
                    e["name"],
                    e["mmsc"],
                    e["sms_psi"],
                    e["mms_apn"],
                    e["mms_ip_type"],
                    e["mms_proxy"],
                    str(e["mms_proxy_port"]),
                    e["mms_user_agent"],
                    e["mms_accept"],
                    str(e["tested"]),
                ])
                + "\n"
            )
    print(f"gen_carriers: wrote {len(ordered)} carriers to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
