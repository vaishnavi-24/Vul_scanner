"""
scanner/cve_lookup.py - Match discovered services to known CVEs via NVD API
Requires: requests (already installed)

Usage: Called automatically by core.py after nmap scan.
Free NVD API - no key required, but rate-limited to 5 req/30s.
Get a free API key at https://nvd.nist.gov/developers/request-an-api-key
for higher limits (50 req/30s).
"""

import requests
import time


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class CVELookup:
    def __init__(self, nmap_results, logger, api_key=None):
        self.nmap_results = nmap_results
        self.logger = logger
        self.api_key = api_key
        self.findings = []
        self.headers = {}
        if api_key:
            self.headers["apiKey"] = api_key

    def _query_nvd(self, keyword, max_results=5):
        """Query NVD for CVEs matching a keyword (product name + version)."""
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": max_results,
        }
        try:
            resp = requests.get(
                NVD_API, params=params, headers=self.headers, timeout=10
            )
            if resp.status_code == 200:
                data = resp.json()
                return data.get("vulnerabilities", [])
            elif resp.status_code == 403:
                self.logger.warning("  NVD API rate limited. Add --nvd-key for higher limits.")
            else:
                self.logger.debug(f"  NVD API returned {resp.status_code}")
        except Exception as e:
            self.logger.debug(f"  NVD query error: {e}")
        return []

    def _parse_cve(self, vuln_entry):
        """Extract useful fields from an NVD CVE entry."""
        cve = vuln_entry.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        # CVSS score
        score = None
        severity = "UNKNOWN"
        metrics = cve.get("metrics", {})
        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if key in metrics and metrics[key]:
                m = metrics[key][0]
                cvss = m.get("cvssData", {})
                score = cvss.get("baseScore")
                severity = cvss.get("baseSeverity", m.get("baseSeverity", "UNKNOWN"))
                break

        # Description
        descs = cve.get("descriptions", [])
        description = next(
            (d["value"] for d in descs if d.get("lang") == "en"),
            "No description available."
        )

        # References
        refs = [r.get("url") for r in cve.get("references", [])[:3] if r.get("url")]

        return {
            "cve_id": cve_id,
            "score": score,
            "severity": severity,
            "description": description[:300] + ("..." if len(description) > 300 else ""),
            "references": refs,
        }

    def run(self):
        """For each open port with a known service/product, query NVD."""
        open_ports = self.nmap_results.get("open_ports", [])
        if not open_ports:
            self.logger.info("  No open ports to look up CVEs for.")
            return []

        self.logger.info(f"  Looking up CVEs for {len(open_ports)} services...")
        seen_queries = set()

        for port in open_ports:
            product = port.get("product", "").strip()
            version = port.get("version", "").strip()
            service = port.get("service", "").strip()

            # Build a meaningful search keyword
            if product:
                keyword = f"{product} {version}".strip()
            elif service:
                keyword = service
            else:
                continue

            if keyword in seen_queries or keyword in ("", "unknown"):
                continue
            seen_queries.add(keyword)

            self.logger.info(f"  Querying NVD: '{keyword}'")
            results = self._query_nvd(keyword)

            for entry in results:
                cve = self._parse_cve(entry)
                cve["matched_service"] = keyword
                cve["port"] = port.get("port")
                self.findings.append(cve)
                self.logger.info(
                    f"    [{cve['severity']}] {cve['cve_id']} "
                    f"(score: {cve['score']}) - {cve['description'][:80]}..."
                )

            # NVD rate limit: max 5 requests per 30 seconds without a key
            time.sleep(6 if not self.api_key else 0.6)

        self.logger.info(f"  Found {len(self.findings)} CVE matches.")
        return sorted(self.findings, key=lambda x: x.get("score") or 0, reverse=True)
