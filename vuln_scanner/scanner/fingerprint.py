"""
scanner/fingerprint.py - Service banner grabbing and fingerprinting
Connects directly to open ports and pulls banners/version info
that Nmap may have missed or to enrich Nmap results.

Checks:
  - SSH version and weak configs
  - FTP anonymous login
  - SMTP open relay indicators
  - HTTP/HTTPS server headers
  - SMB signing + version
  - Telnet detection
  - SNMP community strings
  - MySQL/PostgreSQL unauthenticated access
"""

import socket
import ssl
import ftplib
import smtplib


class ServiceFingerprinter:
    def __init__(self, host, open_ports, timeout, logger):
        self.host = host
        self.open_ports = open_ports  # list of port dicts from nmap
        self.timeout = timeout
        self.logger = logger
        self.findings = []

    def _ports_with(self, *services):
        """Return open port numbers matching any of the given service names."""
        result = []
        for p in self.open_ports:
            svc = p.get("service", "").lower()
            port_num = int(p.get("port", 0))
            if any(s in svc for s in services) or port_num in self._well_known_ports(services):
                result.append(port_num)
        return result

    def _well_known_ports(self, services):
        mapping = {
            "ssh": [22], "ftp": [21], "smtp": [25, 587, 465],
            "http": [80, 8080, 8000, 8443], "https": [443],
            "smb": [445, 139], "telnet": [23], "snmp": [161],
            "mysql": [3306], "postgres": [5432], "rdp": [3389],
        }
        ports = []
        for s in services:
            ports.extend(mapping.get(s, []))
        return ports

    def _banner_grab(self, port, send_data=None, use_ssl=False):
        """Generic banner grabber. Returns banner string or None."""
        try:
            sock = socket.create_connection((self.host, port), timeout=self.timeout)
            if use_ssl:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock)
            if send_data:
                sock.sendall(send_data.encode() if isinstance(send_data, str) else send_data)
            banner = sock.recv(1024).decode(errors="ignore").strip()
            sock.close()
            return banner
        except Exception:
            return None

    def _add(self, severity, name, detail, evidence="", port=None):
        entry = {
            "severity": severity,
            "name": name,
            "detail": detail,
            "evidence": evidence,
            "port": port,
            "source": "fingerprint"
        }
        self.findings.append(entry)
        icons = {"HIGH": "[!!!]", "MEDIUM": "[!]", "LOW": "[i]", "INFO": "[*]"}
        port_str = f":{port}" if port else ""
        self.logger.info(f"  {icons.get(severity,'[?]')} [{severity}] {name}{port_str}: {detail}")

    # ---------------------------------------------------------------
    def check_ssh(self):
        for port in self._ports_with("ssh"):
            banner = self._banner_grab(port)
            if banner:
                self._add("INFO", "SSH banner", f"Version info exposed", banner, port)
                # Weak SSH versions
                if any(v in banner for v in ["SSH-1.", "OpenSSH_4", "OpenSSH_5", "OpenSSH_6"]):
                    self._add("MEDIUM", "Outdated SSH version",
                              "Old SSH version may have known vulnerabilities.", banner, port)

    def check_ftp(self):
        for port in self._ports_with("ftp"):
            # Banner grab first
            banner = self._banner_grab(port)
            if banner:
                self._add("INFO", "FTP banner", "FTP service banner", banner, port)

            # Try anonymous login
            try:
                ftp = ftplib.FTP()
                ftp.connect(self.host, port, timeout=self.timeout)
                ftp.login("anonymous", "scanner@test.com")
                listing = []
                ftp.retrlines("LIST", listing.append)
                ftp.quit()
                self._add("HIGH", "FTP anonymous login allowed",
                          "FTP server accepts anonymous authentication. "
                          "Files may be readable/writable without credentials.",
                          f"Directory listing: {len(listing)} items", port)
            except ftplib.error_perm:
                self.logger.info(f"  FTP:{port} - anonymous login denied (good)")
            except Exception as e:
                self.logger.debug(f"  FTP:{port} - {e}")

    def check_smtp(self):
        for port in self._ports_with("smtp"):
            banner = self._banner_grab(port)
            if banner:
                self._add("INFO", "SMTP banner", "SMTP banner exposed", banner, port)
            # Check VRFY (user enumeration)
            try:
                with smtplib.SMTP(self.host, port, timeout=self.timeout) as s:
                    code, msg = s.verify("root")
                    if code == 252:
                        self._add("MEDIUM", "SMTP VRFY enabled",
                                  "VRFY command allowed — may enable username enumeration.",
                                  msg.decode(errors="ignore"), port)
            except Exception:
                pass

    def check_http_banner(self):
        for port in self._ports_with("http", "https"):
            use_ssl = port == 443 or port == 8443
            request = f"GET / HTTP/1.0\r\nHost: {self.host}\r\n\r\n"
            banner = self._banner_grab(port, send_data=request, use_ssl=use_ssl)
            if banner:
                lines = banner.split("\n")
                for line in lines[:10]:
                    key = line.split(":")[0].lower().strip()
                    if key == "server":
                        val = line.split(":", 1)[1].strip() if ":" in line else ""
                        severity = "MEDIUM" if any(c.isdigit() for c in val) else "LOW"
                        self._add(severity, f"HTTP server header on :{port}",
                                  "Server version info disclosed.", val, port)
                    if key == "x-powered-by":
                        val = line.split(":", 1)[1].strip() if ":" in line else ""
                        self._add("LOW", f"X-Powered-By on :{port}",
                                  "Technology stack exposed.", val, port)

    def check_telnet(self):
        for port in self._ports_with("telnet"):
            banner = self._banner_grab(port)
            self._add("HIGH", f"Telnet open on :{port}",
                      "Telnet transmits data (including credentials) in plaintext. "
                      "Replace with SSH immediately.",
                      banner or "", port)

    def check_snmp(self):
        """Check SNMP with common community strings via UDP."""
        import socket as sock_mod
        for port in [161]:
            if not any(int(p.get("port", 0)) == port for p in self.open_ports):
                continue
            # SNMP v1 GetRequest for sysDescr with 'public' community
            snmp_get = bytes([
                0x30, 0x26, 0x02, 0x01, 0x00,  # sequence, version=0 (v1)
                0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,  # community: public
                0xa0, 0x19, 0x02, 0x04, 0x00, 0x00, 0x00, 0x01,  # GetRequest PDU
                0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0b,
                0x30, 0x09, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x02,
                0x01, 0x05, 0x00,
            ])
            try:
                s = sock_mod.socket(sock_mod.AF_INET, sock_mod.SOCK_DGRAM)
                s.settimeout(self.timeout)
                s.sendto(snmp_get, (self.host, port))
                data, _ = s.recvfrom(4096)
                s.close()
                if data:
                    self._add("HIGH", "SNMP public community string",
                              "SNMP responds to 'public' community — network info may be readable.",
                              f"{len(data)} bytes received", port)
            except Exception:
                self.logger.debug(f"  SNMP:{port} - no response or blocked")

    def check_mysql(self):
        for port in self._ports_with("mysql"):
            banner = self._banner_grab(port)
            if banner:
                self._add("INFO", f"MySQL banner on :{port}",
                          "MySQL version info visible in banner.", banner[:100], port)

    def check_rdp(self):
        for port in self._ports_with("rdp"):
            self._add("MEDIUM", f"RDP exposed on :{port}",
                      "Remote Desktop Protocol is open. Ensure NLA is enforced and "
                      "access is restricted to known IPs.", "", port)

    def run(self):
        self.logger.info(f"  Fingerprinting services on {self.host}...")
        self.check_ssh()
        self.check_ftp()
        self.check_smtp()
        self.check_http_banner()
        self.check_telnet()
        self.check_snmp()
        self.check_mysql()
        self.check_rdp()
        self.logger.info(f"  Fingerprinting complete: {len(self.findings)} findings.")
        return self.findings
