#!/usr/bin/env python3
"""Build a versioned feed of normalized, source-attributed advisory rules."""

import argparse
from datetime import datetime, timezone
import gzip
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, Request

SOURCES = {
    "nvd": {
        "name": "NIST National Vulnerability Database",
        "url": "https://nvd.nist.gov/",
        "endpoint": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    },
    "vulncheck": {
        "name": "VulnCheck NVD++",
        "url": "https://www.vulncheck.com/nvd2",
        "endpoint": "https://api.vulncheck.com/rest/json/cves/2.0",
    },
}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
CPE_PRODUCT = re.compile(r"[ao]:[a-z0-9_.-]+:[a-z0-9_.-]+")
VERSION = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,7}")
BUNDLE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{1,254}")
MAX_BYTES = 64 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, source):
        self.source = source
        self.opener = build_opener(NoRedirect())
        self.headers = {"User-Agent": "misfitdev/advisory-feed"}
        self.interval = 7 if source == "nvd" else 2
        self.next_request = 0
        if key := os.environ.get("NVD_API_KEY" if source == "nvd" else "VULNCHECK_API_KEY"):
            if source == "nvd":
                self.headers["apiKey"] = key
            else:
                self.headers["Authorization"] = "Bearer " + key

    def pages(self, selector):
        start, total = 0, None
        seen = set()
        while total is None or start < total:
            query = urlencode({
                "virtualMatchString": "cpe:2.3:" + selector,
                "resultsPerPage": 2000, "startIndex": start,
            })
            time.sleep(max(0, self.next_request - time.monotonic()))
            self.next_request = time.monotonic() + self.interval
            url = SOURCES[self.source]["endpoint"] + "?" + query
            with self.opener.open(Request(url, headers=self.headers), timeout=60) as response:
                raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError(f"{self.source} returned an oversized response")
            page = json.loads(raw)
            rows = page["vulnerabilities"]
            count = page["totalResults"]
            if (page["startIndex"] != start or not 0 <= count <= 100_000
                    or (total is not None and total != count)
                    or start + len(rows) > count or (not rows and start < count)):
                raise ValueError(f"{self.source} returned incomplete pagination for {selector}")
            total = count
            for row in rows:
                cve = row["cve"]
                if cve["id"] in seen:
                    raise ValueError(f"{self.source} repeated a CVE for {selector}")
                seen.add(cve["id"])
                yield cve
            start += len(rows)


def numbers(raw):
    if not VERSION.fullmatch(raw):
        raise ValueError("unsupported version")
    values = list(map(int, raw.split(".")))
    while len(values) > 1 and values[-1] == 0:
        values.pop()
    return values


def bound(match, prefix):
    including = match.get(prefix + "Including")
    excluding = match.get(prefix + "Excluding")
    if including is not None and excluding is not None:
        raise ValueError("ambiguous bound")
    if including is not None:
        return {"version": numbers(including), "inclusive": True}
    if excluding is not None:
        return {"version": numbers(excluding), "inclusive": False}
    return None


def rules(cve, selector, field):
    for config in cve.get(field) or []:
        nodes = config.get("nodes") or []
        if config.get("negate") or (len(nodes) != 1 and config.get("operator") != "OR"):
            continue
        if config.get("operator") not in (None, "AND", "OR"):
            continue
        for node in nodes:
            matches = node.get("cpeMatch") or []
            if node.get("negate") or not (node.get("operator") == "OR"
                    or node.get("operator") == "AND" and len(matches) == 1):
                continue
            for match in matches:
                parts = (match.get("criteria") or "").split(":")
                if (not match.get("vulnerable") or len(parts) != 13
                        or parts[:2] != ["cpe", "2.3"]
                        or ":".join(parts[2:5]) != selector
                        or parts[6:10] != ["*"] * 4 or parts[11:] != ["*"] * 2
                        or parts[10] not in ("*", "macos", "mac_os_x")):
                    continue
                try:
                    exact = numbers(parts[5]) if parts[5] != "*" else None
                    lower, upper = bound(match, "versionStart"), bound(match, "versionEnd")
                except (TypeError, ValueError):
                    continue
                if exact or lower or upper:
                    yield {k: v for k, v in (("exact", exact), ("lower", lower), ("upper", upper)) if v}


def metadata(cve, source):
    description = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
    metrics = cve.get("metrics") or {}
    score = None
    for family in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        candidates = sorted(metrics.get(family) or [], key=lambda m: m.get("type") != "Primary")
        score = next((v for m in candidates
                      if isinstance(v := (m.get("cvssData") or {}).get("baseScore"), (int, float))
                      and 0 <= v <= 10), None)
        if score is not None:
            break
    return {"id": cve["id"], "summary": description, "cvss": score, "source": source}


def products(path):
    raw = json.loads(path.read_text())
    if set(raw) != {"macos"} or not raw["macos"]:
        raise ValueError("expected macOS product mappings")
    selectors = {}
    for bundle, identities in raw["macos"].items():
        if not BUNDLE.fullmatch(bundle) or not identities:
            raise ValueError("invalid bundle mapping")
        for identity in identities:
            if not CPE_PRODUCT.fullmatch(identity):
                raise ValueError(f"invalid CPE product: {identity}")
            selectors.setdefault(identity, []).append(bundle)
    return raw, selectors


def collect(mapping, selectors, clients):
    advisories, output, rejected = {}, {}, set()
    for client in clients:
        source = client.source
        for selector, bundles in sorted(selectors.items()):
            for cve in client.pages(selector):
                cve_id = cve["id"]
                if not CVE.fullmatch(cve_id):
                    continue
                if cve.get("vulnStatus", "").casefold() == "rejected":
                    rejected.add(cve_id)
                    continue
                for field in ("configurations", "vcConfigurations"):
                    if field == "vcConfigurations" and source != "vulncheck":
                        continue
                    provenance = "vulncheck" if source == "vulncheck" else "nvd"
                    ranges = list(rules(cve, selector, field))
                    if not ranges:
                        continue
                    advisories.setdefault(cve_id, metadata(cve, source))
                    for bundle in bundles:
                        for item in ranges:
                            rule = {"cve": cve_id, "bundle_id": bundle, "source": provenance, **item}
                            key = json.dumps({k: v for k, v in rule.items() if k != "source"}, sort_keys=True)
                            output.setdefault(key, rule)
    rows = [output[k] for k in sorted(output) if output[k]["cve"] not in rejected]
    if not rows:
        raise ValueError("refusing to publish an empty feed")
    used = {row["cve"] for row in rows}
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "platform": "macos",
        "sources": {c.source: SOURCES[c.source] for c in clients},
        "products": mapping["macos"],
        "advisories": [advisories[k] for k in sorted(used)],
        "rules": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--release-tag", type=Path,
                      help="Print the UTC date tag from a completed snapshot")
    parser.add_argument("--products", type=Path, default=Path(__file__).with_name("products.json"))
    args = parser.parse_args()
    if args.release_tag:
        with gzip.open(args.release_tag, "rt", encoding="utf-8") as file:
            generated = json.load(file)["generated_at"]
        print(datetime.fromisoformat(generated).astimezone(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ"))
        return
    mapping, selectors = products(args.products)
    clients = [Client("nvd")]
    if os.environ.get("VULNCHECK_API_KEY"):
        clients.append(Client("vulncheck"))
    data = collect(mapping, selectors, clients)
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "advisories.json.gz").write_bytes(gzip.compress(payload, mtime=0))
    print(f'{len(data["advisories"])} advisories, {len(data["rules"])} rules, '
          f'{len(data["products"])} bundle IDs, sources: {", ".join(data["sources"])}')


if __name__ == "__main__":
    main()
