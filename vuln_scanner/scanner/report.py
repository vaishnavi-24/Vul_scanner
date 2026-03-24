"""
scanner/report.py - Full report: vulns, ports, dirs, MSF suggestions, CVEs, fingerprint
"""

import json
from datetime import datetime


class ReportGenerator:
    def __init__(self, results, output_name, logger):
        self.results = results
        self.output_name = output_name
        self.logger = logger

    def generate(self):
        self._save_json()
        self._save_html()

    def _save_json(self):
        path = f"{self.output_name}.json"
        with open(path, "w") as f:
            json.dump(self.results, f, indent=2)
        self.logger.info(f"  JSON report: {path}")

    def _save_html(self):
        path = f"{self.output_name}.html"

        vulns      = self.results.get("vulnerabilities", [])
        dirs       = self.results.get("directories", [])
        ports      = self.results.get("nmap", {}).get("open_ports", [])
        cves       = self.results.get("cve_findings", [])
        fp         = self.results.get("fingerprint", [])
        msf_data   = self.results.get("msf", {})
        msf_sugg   = msf_data.get("suggestions", [])
        msf_auto   = msf_data.get("auto_results", {})

        # --- severity badge helper ---
        SEV_COLOR = {
            "HIGH":   "#c62828", "MEDIUM": "#e65100",
            "LOW":    "#f9a825", "INFO":   "#1565c0", "UNKNOWN": "#757575"
        }
        def badge(label, color=None):
            c = color or SEV_COLOR.get(label.upper(), "#757575")
            return (f'<span style="background:{c};color:#fff;padding:2px 9px;'
                    f'border-radius:4px;font-size:11px;font-weight:600;'
                    f'letter-spacing:.4px">{label}</span>')

        def type_badge(t):
            colors = {"exploit": "#b71c1c", "auxiliary": "#1565c0", "post": "#6a1b9a"}
            return badge(t.upper(), colors.get(t, "#555"))

        # --- summary counts ---
        sev_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for v in vulns:
            k = v.get("severity", "INFO")
            sev_counts[k] = sev_counts.get(k, 0) + 1

        exploit_count = sum(1 for s in msf_sugg if s.get("type") == "exploit")
        aux_count     = sum(1 for s in msf_sugg if s.get("type") == "auxiliary")

        # --- table builders ---
        def vuln_rows():
            rows = ""
            for v in vulns:
                rows += f"""<tr>
                  <td>{badge(v['severity'])}</td>
                  <td>{v['name']}</td>
                  <td>{v['detail']}</td>
                  <td style="font-family:monospace;font-size:12px;color:#555">{v.get('evidence','')}</td>
                </tr>"""
            return rows

        def port_rows():
            rows = ""
            for p in ports:
                rows += f"""<tr>
                  <td><code>{p['port']}/{p['protocol']}</code></td>
                  <td>{badge('OPEN','#2e7d32')}</td>
                  <td>{p['service']}</td>
                  <td style="color:#555">{p.get('product','')} {p.get('version','')}</td>
                </tr>"""
            return rows

        def dir_rows():
            rows = ""
            for d in dirs:
                code = d["status_code"]
                c = "#2e7d32" if code == 200 else "#1565c0" if code in [301,302,307] else "#b71c1c"
                rows += f"""<tr>
                  <td>{badge(str(code), c)}</td>
                  <td><a href="{d['url']}" target="_blank">{d['url']}</a></td>
                  <td style="color:#555">{d['content_length']} bytes</td>
                  <td style="color:#555">{d['label']}</td>
                </tr>"""
            return rows

        def cve_rows():
            rows = ""
            for c in cves:
                score = c.get("score") or "N/A"
                sev   = c.get("severity", "UNKNOWN").upper()
                refs  = " ".join(
                    f'<a href="{r}" target="_blank" style="font-size:11px;margin-right:6px">[ref]</a>'
                    for r in c.get("references", [])
                )
                rows += f"""<tr>
                  <td><code style="font-weight:600">{c['cve_id']}</code></td>
                  <td>{badge(sev)}</td>
                  <td style="font-weight:600">{score}</td>
                  <td style="color:#555;font-size:13px">{c['description']}</td>
                  <td style="color:#555;font-size:12px">{c.get('matched_service','')} :{c.get('port','')}</td>
                  <td>{refs}</td>
                </tr>"""
            return rows

        def fp_rows():
            rows = ""
            for f in fp:
                rows += f"""<tr>
                  <td>{badge(f['severity'])}</td>
                  <td>{f['name']}</td>
                  <td style="color:#555">{f['detail']}</td>
                  <td style="font-family:monospace;font-size:12px;color:#555">{f.get('evidence','')[:120]}</td>
                </tr>"""
            return rows

        def msf_rows():
            rows = ""
            # group by port for readability
            by_port = {}
            for s in msf_sugg:
                key = s.get("port", "?")
                by_port.setdefault(key, []).append(s)

            for port_num in sorted(by_port.keys(), key=lambda x: int(x) if str(x).isdigit() else 0):
                items = by_port[port_num]
                svc = items[0].get("service", "")
                for i, s in enumerate(items):
                    avail_color = "#2e7d32" if s.get("available") else "#9e9e9e"
                    avail_label = "available" if s.get("available") else "not found"
                    auto_label  = "yes" if s.get("safe_to_auto_run") else "manual only"
                    port_cell   = f'<code style="font-weight:600">:{port_num}</code> <span style="color:#888;font-size:12px">{svc}</span>' if i == 0 else ""
                    rows += f"""<tr>
                      <td>{port_cell}</td>
                      <td>{type_badge(s['type'])}</td>
                      <td style="font-family:monospace;font-size:12px">{s['module']}</td>
                      <td><span style="color:{avail_color};font-size:12px">● {avail_label}</span></td>
                      <td style="color:#888;font-size:12px">{auto_label}</td>
                    </tr>"""
            return rows

        def msf_auto_rows():
            rows = ""
            for key, output in msf_auto.items():
                rows += f"""<tr>
                  <td style="font-family:monospace;font-size:12px;font-weight:600">{key}</td>
                  <td><pre style="margin:0;font-size:11px;white-space:pre-wrap;color:#333;max-height:120px;overflow:auto">{output}</pre></td>
                </tr>"""
            return rows

        def section(title, content, icon=""):
            return f"""
  <div class="section">
    <h2>{icon} {title}</h2>
    {content}
  </div>"""

        def table(headers, rows_html, empty_msg="Nothing found."):
            if not rows_html.strip():
                return f"<p style='color:#9e9e9e;padding:8px 0'>{empty_msg}</p>"
            ths = "".join(f"<th>{h}</th>" for h in headers)
            return f"<table><thead><tr>{ths}</tr></thead><tbody>{rows_html}</tbody></table>"

        # ---- build HTML ----
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Scan Report · {self.results['target']}</title>
<style>
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
          background:#f0f2f5; color:#212121; font-size:14px; }}
  .header {{ background:#0d1b2a; color:#fff; padding:28px 40px; }}
  .header h1 {{ font-size:22px; font-weight:700; letter-spacing:-.3px; }}
  .header p  {{ opacity:.6; font-size:13px; margin-top:5px; }}
  .container {{ max-width:1200px; margin:0 auto; padding:28px 20px; }}

  /* summary strip */
  .summary {{ display:flex; gap:12px; margin-bottom:28px; flex-wrap:wrap; }}
  .card {{ background:#fff; border-radius:10px; padding:16px 20px; flex:1;
           min-width:110px; box-shadow:0 1px 4px rgba(0,0,0,.08); }}
  .card .val {{ font-size:32px; font-weight:700; line-height:1; }}
  .card .lbl {{ font-size:12px; color:#757575; margin-top:5px; }}

  /* sections */
  .section {{ background:#fff; border-radius:10px; padding:22px 24px;
              margin-bottom:20px; box-shadow:0 1px 4px rgba(0,0,0,.08); }}
  .section h2 {{ font-size:15px; font-weight:700; margin-bottom:14px;
                 padding-bottom:10px; border-bottom:2px solid #e8eaf6;
                 color:#1a237e; display:flex; align-items:center; gap:8px; }}

  /* tables */
  table {{ width:100%; border-collapse:collapse; }}
  th {{ background:#f8f9fc; padding:9px 12px; text-align:left;
        font-size:12px; font-weight:700; color:#616161;
        text-transform:uppercase; letter-spacing:.5px; }}
  td {{ padding:9px 12px; border-bottom:1px solid #f0f2f5; vertical-align:top; }}
  tr:last-child td {{ border-bottom:none; }}
  tr:hover td {{ background:#fafbff; }}
  a {{ color:#1565c0; text-decoration:none; }}
  a:hover {{ text-decoration:underline; }}
  code {{ background:#f5f5f5; padding:1px 5px; border-radius:3px;
          font-family:'SF Mono',monospace; font-size:12px; }}
  pre {{ background:#f5f5f5; border-radius:6px; padding:8px 10px; }}

  /* MSF exploit rows */
  tr.exploit-row td {{ background:#fff8f8; }}
  tr.exploit-row:hover td {{ background:#fff0f0; }}
</style>
</head>
<body>
<div class="header">
  <h1>Vulnerability Scan Report</h1>
  <p>Target: {self.results['target']} &nbsp;·&nbsp;
     Scan time: {self.results['scan_time']}s &nbsp;·&nbsp;
     {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
</div>
<div class="container">

  <!-- Summary cards -->
  <div class="summary">
    <div class="card">
      <div class="val" style="color:#c62828">{sev_counts['HIGH']}</div>
      <div class="lbl">High severity</div>
    </div>
    <div class="card">
      <div class="val" style="color:#e65100">{sev_counts['MEDIUM']}</div>
      <div class="lbl">Medium severity</div>
    </div>
    <div class="card">
      <div class="val" style="color:#f9a825">{sev_counts['LOW']}</div>
      <div class="lbl">Low severity</div>
    </div>
    <div class="card">
      <div class="val" style="color:#1565c0">{sev_counts['INFO']}</div>
      <div class="lbl">Informational</div>
    </div>
    <div class="card">
      <div class="val">{len(ports)}</div>
      <div class="lbl">Open ports</div>
    </div>
    <div class="card">
      <div class="val">{len(dirs)}</div>
      <div class="lbl">Paths found</div>
    </div>
    <div class="card">
      <div class="val" style="color:#b71c1c">{exploit_count}</div>
      <div class="lbl">MSF exploits</div>
    </div>
    <div class="card">
      <div class="val" style="color:#1565c0">{aux_count}</div>
      <div class="lbl">MSF auxiliaries</div>
    </div>
    <div class="card">
      <div class="val" style="color:#6a1b9a">{len(cves)}</div>
      <div class="lbl">CVE matches</div>
    </div>
  </div>

  {section("Metasploit Module Suggestions",
      table(["Port / Service", "Type", "Module", "Status", "Auto-run"],
            msf_rows(),
            "No MSF suggestions — run with --msf flag."),
      "&#9881;")}

  {section("CVE Findings (NVD)",
      table(["CVE ID", "Severity", "CVSS Score", "Description", "Matched Service", "Refs"],
            cve_rows(),
            "No CVE data — run with --cve flag."),
      "&#9888;")}

  {section("Web Vulnerabilities",
      table(["Severity", "Name", "Detail", "Evidence"],
            vuln_rows(),
            "No web vulnerabilities found."),
      "&#128270;")}

  {section("Service Fingerprinting",
      table(["Severity", "Finding", "Detail", "Evidence"],
            fp_rows(),
            "No fingerprint data — run with --fingerprint flag."),
      "&#128268;")}

  {section("Open Ports (Nmap)",
      table(["Port", "State", "Service", "Version"],
            port_rows(),
            "No open ports found."),
      "&#128225;")}

  {section("Directory Brute Force",
      table(["Status", "URL", "Size", "Label"],
            dir_rows(),
            "No paths found."),
      "&#128193;")}

  {''.join([section(
      f"MSF Auto-run Results ({len(msf_auto)} modules)",
      table(["Module:Port", "Output"], msf_auto_rows(),
            "No auto-run results."),
      "&#9654;"
  )]) if msf_auto else ''}

</div>
</body>
</html>"""

        with open(path, "w") as f:
            f.write(html)
        self.logger.info(f"  HTML report: {path}")
