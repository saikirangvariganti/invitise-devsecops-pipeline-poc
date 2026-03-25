"""
Vulnerability Aggregation API — DevSecOps Platform
Collects scan results from SAST/container/IaC scanners and exposes REST endpoints
"""
import os
import json
import logging
import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler

logging.basicConfig(
    format='{"time":"%(asctime)s","level":"%(levelname)s","msg":"%(message)s"}',
    level=logging.INFO
)
log = logging.getLogger(__name__)

START_TIME = datetime.datetime.utcnow()
RESULTS_DIR = os.getenv("RESULTS_DIR", ".")


def _load_scan_results(filename: str) -> dict:
    path = os.path.join(RESULTS_DIR, filename)
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return {}


class SecurityHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        log.info(fmt % args)

    def _json_response(self, status: int, body: dict):
        payload = json.dumps(body, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/health":
            self._json_response(200, {"status": "healthy"})

        elif self.path == "/metrics/sast":
            results = _load_scan_results("sast-results.json")
            findings = results.get("results", [])
            self._json_response(200, {
                "tool": "semgrep",
                "total_findings": len(findings),
                "high_severity": sum(1 for f in findings
                    if f.get("extra", {}).get("severity") in ("ERROR", "WARNING")),
            })

        elif self.path == "/metrics/container":
            results = _load_scan_results("trivy-results.json")
            vulns = []
            for res in results.get("Results", []):
                vulns.extend(res.get("Vulnerabilities") or [])
            critical = sum(1 for v in vulns if v.get("Severity") == "CRITICAL")
            high = sum(1 for v in vulns if v.get("Severity") == "HIGH")
            self._json_response(200, {
                "tool": "trivy",
                "total_vulnerabilities": len(vulns),
                "critical": critical,
                "high": high,
                "passed": critical == 0 and high == 0,
            })

        elif self.path == "/metrics/summary":
            uptime = (datetime.datetime.utcnow() - START_TIME).total_seconds()
            self._json_response(200, {
                "service": "devsecops-vulnerability-aggregator",
                "uptime_seconds": round(uptime, 1),
                "scan_types": ["sast", "container", "iac"],
                "environment": os.getenv("ENVIRONMENT", "local"),
            })

        else:
            self._json_response(404, {"error": "not found"})


def main():
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8080"))
    server = HTTPServer((host, port), SecurityHandler)
    log.info(f"DevSecOps aggregation API on {host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
