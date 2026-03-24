"""
scanner/vuln_check.py - Basic vulnerability checks:
  - Missing/insecure HTTP security headers
  - Open redirect detection
  - Reflected XSS indicators
  - Basic SQL injection error detection
  - Exposed sensitive files
  - SSL/TLS info
"""

import requests
import ssl
import socket
import urllib3
from scanner.utils.helpers import normalize_url

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class VulnChecker:
    def __init__(self, target, timeout, logger):
        self.target = normalize_url(target)
        self.timeout = timeout
        self.logger = logger
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "VulnScanner/1.0"
        self.vulns = []

    def _get(self, url, **kwargs):
        try:
            return self.session.get(
                url, timeout=self.timeout, verify=False,
                allow_redirects=True, **kwargs
            )
        except Exception:
            return None

    def _add(self, severity, name, detail, evidence=""):
        self.vulns.append({
            "severity": severity,
            "name": name,
            "detail": detail,
            "evidence": evidence
        })
        icons = {"HIGH": "[!!!]", "MEDIUM": "[!]", "LOW": "[i]", "INFO": "[*]"}
        self.logger.info(f"  {icons.get(severity, '[?]')} [{severity}] {name}: {detail}")

    # ---------------------------------------------------------------
    # 1. Security Headers
    # ---------------------------------------------------------------
    def check_headers(self):
        self.logger.info("  Checking HTTP security headers...")
        resp = self._get(self.target)
        if not resp:
            self.logger.error("  Could not reach target.")
            return

        headers = {k.lower(): v for k, v in resp.headers.items()}

        security_headers = {
            "strict-transport-security": ("MEDIUM", "Missing HSTS header",
                "HSTS forces HTTPS and prevents protocol downgrade attacks."),
            "content-security-policy": ("MEDIUM", "Missing Content-Security-Policy",
                "CSP prevents XSS and data injection attacks."),
            "x-content-type-options": ("LOW", "Missing X-Content-Type-Options",
                "Prevents MIME-type sniffing attacks."),
            "x-frame-options": ("MEDIUM", "Missing X-Frame-Options",
                "Page may be vulnerable to clickjacking."),
            "x-xss-protection": ("LOW", "Missing X-XSS-Protection",
                "Browser XSS filter not explicitly enabled."),
            "referrer-policy": ("LOW", "Missing Referrer-Policy",
                "Referrer leakage may expose sensitive URL parameters."),
            "permissions-policy": ("LOW", "Missing Permissions-Policy",
                "Browser feature access is not restricted."),
        }

        for header, (sev, name, detail) in security_headers.items():
            if header not in headers:
                self._add(sev, name, detail)

        # Check for server version disclosure
        server = headers.get("server", "")
        if server and any(c.isdigit() for c in server):
            self._add("LOW", "Server Version Disclosure",
                      "Server header reveals software version.", server)

        # Check for X-Powered-By
        xpb = headers.get("x-powered-by", "")
        if xpb:
            self._add("LOW", "X-Powered-By Disclosure",
                      "Technology stack is exposed.", xpb)

    # ---------------------------------------------------------------
    # 2. Reflected XSS (basic indicator — not a full test)
    # ---------------------------------------------------------------
    def check_xss(self):
        self.logger.info("  Checking for basic reflected XSS indicators...")
        payload = "<script>alert('xss')</script>"
        test_url = f"{self.target}?q={requests.utils.quote(payload)}"
        resp = self._get(test_url)
        if resp and payload in resp.text:
            self._add("HIGH", "Potential Reflected XSS",
                      "XSS payload reflected unencoded in the response body.",
                      test_url)
        else:
            self.logger.info("  No obvious reflected XSS found.")

    # ---------------------------------------------------------------
    # 3. SQL Injection error-based detection
    # ---------------------------------------------------------------
    def check_sqli(self):
        self.logger.info("  Checking for SQL injection error indicators...")
        payloads = ["'", "\"", "1'--", "1 OR 1=1", "' OR '1'='1"]
        sql_errors = [
            "you have an error in your sql syntax",
            "warning: mysql", "unclosed quotation mark",
            "quoted string not properly terminated",
            "syntax error", "odbc microsoft access driver",
            "ora-", "pg_query", "sqlite3"
        ]
        found = False
        for payload in payloads:
            test_url = f"{self.target}?id={requests.utils.quote(payload)}"
            resp = self._get(test_url)
            if resp:
                body_lower = resp.text.lower()
                for err in sql_errors:
                    if err in body_lower:
                        self._add("HIGH", "Potential SQL Injection",
                                  f"SQL error pattern detected: '{err}'",
                                  test_url)
                        found = True
                        break
            if found:
                break

        if not found:
            self.logger.info("  No SQL error patterns found.")

    # ---------------------------------------------------------------
    # 4. Sensitive file exposure
    # ---------------------------------------------------------------
    def check_sensitive_files(self):
        self.logger.info("  Checking for exposed sensitive files...")
        sensitive = [
            ".env", ".git/config", ".htaccess", "config.php",
            "wp-config.php", "web.config", "robots.txt",
            "sitemap.xml", "phpinfo.php", "info.php",
            "backup.zip", "backup.sql", "db.sql",
            ".DS_Store", "composer.json", "package.json"
        ]
        found = False
        base = self.target.rstrip("/")
        for path in sensitive:
            url = f"{base}/{path}"
            resp = self._get(url)
            if resp and resp.status_code == 200 and len(resp.content) > 0:
                severity = "HIGH" if any(x in path for x in [".env", ".git", ".sql", "config", "phpinfo"]) else "MEDIUM"
                self._add(severity, f"Sensitive File Exposed: {path}",
                          f"File accessible at {url}", url)
                found = True

        if not found:
            self.logger.info("  No sensitive files found.")

    # ---------------------------------------------------------------
    # 5. Open Redirect
    # ---------------------------------------------------------------
    def check_open_redirect(self):
        self.logger.info("  Checking for open redirect...")
        payloads = [
            "https://evil.com",
            "//evil.com",
            "/\\evil.com"
        ]
        params = ["redirect", "url", "next", "return", "returnUrl", "goto", "dest"]
        base = self.target.rstrip("/")

        for param in params:
            for payload in payloads:
                test_url = f"{base}?{param}={requests.utils.quote(payload)}"
                try:
                    resp = self.session.get(
                        test_url, timeout=self.timeout, verify=False,
                        allow_redirects=False
                    )
                    if resp.status_code in [301, 302, 307, 308]:
                        location = resp.headers.get("Location", "")
                        if "evil.com" in location:
                            self._add("HIGH", "Open Redirect",
                                      f"Redirect to external URL via ?{param}=",
                                      test_url)
                            return
                except Exception:
                    pass

        self.logger.info("  No open redirect found.")

    # ---------------------------------------------------------------
    # 6. SSL/TLS Check
    # ---------------------------------------------------------------
    def check_ssl(self):
        if not self.target.startswith("https://"):
            self._add("MEDIUM", "No HTTPS",
                      "Target is not using HTTPS. Traffic may be intercepted.")
            return

        self.logger.info("  Checking SSL/TLS...")
        host = self.target.replace("https://", "").split("/")[0]
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.create_connection((host, 443), timeout=5), server_hostname=host) as s:
                cert = s.getpeercert()
                version = s.version()
                self.logger.info(f"  SSL/TLS version: {version}")
                self._add("INFO", "SSL/TLS Version",
                          f"Connection uses {version}", version)
        except ssl.SSLError as e:
            self._add("HIGH", "SSL Error", str(e))
        except Exception as e:
            self.logger.info(f"  SSL check skipped: {e}")

    # ---------------------------------------------------------------
    # Run all checks
    # ---------------------------------------------------------------
    def run(self):
        self.check_headers()
        self.check_xss()
        self.check_sqli()
        self.check_sensitive_files()
        self.check_open_redirect()
        self.check_ssl()

        severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
        return sorted(self.vulns, key=lambda x: severity_order.get(x["severity"], 99))
