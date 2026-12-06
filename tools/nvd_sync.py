#!/usr/bin/env python3
"""Rebuild crates/brokr-core/data/cves.json from the NVD CVE API 2.0 (stdlib only).

Every entry keeps its NVD URL as the source, plus the affected version ranges exactly as NVD's
CPE configuration states them. Run it from the repository root:

    python tools/nvd_sync.py            # writes crates/brokr-core/data/cves.json
    python tools/nvd_sync.py --check    # exit 1 if the file would change

Unauthenticated NVD access allows 5 requests per 30 seconds; the script sleeps between calls.
"""
import json
import sys
import time
import urllib.parse
import urllib.request

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# product key -> (keyword, CPE vendor:product prefixes that identify the broker itself)
PRODUCTS = {
    "mosquitto": ("mosquitto", ["cpe:2.3:a:eclipse:mosquitto:"]),
    "emqx": ("emqx", ["cpe:2.3:a:emqx:emqx:"]),
    "hivemq": ("hivemq", ["cpe:2.3:a:hivemq:hivemq:", "cpe:2.3:a:hivemq:hivemq_community_edition:"]),
}


def fetch(keyword):
    out = []
    start = 0
    while True:
        q = urllib.parse.urlencode({"keywordSearch": keyword, "startIndex": start, "resultsPerPage": 2000})
        req = urllib.request.Request(f"{API}?{q}", headers={"User-Agent": "brokr-nvd-sync"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.load(r)
        out.extend(v["cve"] for v in data.get("vulnerabilities", []))
        start += data.get("resultsPerPage", 0)
        time.sleep(6.5)
        if start >= data.get("totalResults", 0) or data.get("resultsPerPage", 0) == 0:
            return out


def cvss(cve):
    m = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        for item in m.get(key, []):
            d = item.get("cvssData", {})
            if "baseScore" in d:
                sev = d.get("baseSeverity") or item.get("baseSeverity") or ""
                return float(d["baseScore"]), sev.lower()
    return None, ""


def ranges(cve, prefixes):
    found = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                crit = m.get("criteria", "")
                if not m.get("vulnerable") or not any(crit.startswith(p) for p in prefixes):
                    continue
                r = {}
                for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"):
                    if k in m:
                        r[k] = m[k]
                if not r:
                    exact = crit.split(":")[5]
                    if exact in ("*", "-"):
                        r["any"] = True
                    else:
                        r["exact"] = exact
                if r not in found:
                    found.append(r)
    return found


def build():
    products = {}
    for key, (kw, prefixes) in PRODUCTS.items():
        entries = []
        for cve in fetch(kw):
            rs = ranges(cve, prefixes)
            if not rs:
                continue
            score, sev = cvss(cve)
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            entries.append({
                "cve": cve["id"],
                "cvss": score,
                "severity": sev,
                "summary": " ".join(desc.split())[:300],
                "affected": rs,
                "source": f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
            })
        entries.sort(key=lambda e: e["cve"])
        products[key] = entries
    return {
        "source": "NVD CVE API 2.0 (https://services.nvd.nist.gov/rest/json/cves/2.0), CPE configurations",
        "generated": time.strftime("%Y-%m-%d", time.gmtime()),
        "products": products,
    }


def main():
    data = build()
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        with open("crates/brokr-core/data/cves.json", encoding="utf-8") as f:
            old = json.load(f)
        old["generated"] = data["generated"]
        sys.exit(0 if old == data else 1)
    with open("crates/brokr-core/data/cves.json", "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print({k: len(v) for k, v in data["products"].items()})


if __name__ == "__main__":
    main()
