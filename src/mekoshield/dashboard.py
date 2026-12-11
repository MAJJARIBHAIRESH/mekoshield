"""Zero-dependency interactive MekoShield SOC and Decision Trace Explorer."""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from mekoshield.config import Settings
from mekoshield.runner import run_ab_benchmark


def serve(report: dict[str, Any], host: str = "0.0.0.0", port: int = 8088) -> None:
    payload = json.dumps(report).encode("utf-8")
    raw_html = Path(__file__).with_name("dashboard_ui.html").read_text(encoding="utf-8")
    injected = f"<script>window.__REPORT__ = {json.dumps(report)};</script>\n</body>"
    rendered_html = raw_html.replace("</body>", injected).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/report":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(rendered_html)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer((host, port), Handler)
    print(f"MekoShield SOC Dashboard running at http://{host}:{port}")
    server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve MekoShield SOC Dashboard")
    parser.add_argument("--host", type=str, default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--report", type=str, default="artifacts/benchmark_report.json")
    args = parser.parse_args()

    rp = Path(args.report)
    if rp.exists():
        report = json.loads(rp.read_text(encoding="utf-8"))
    else:
        report = run_ab_benchmark(Settings.load(), output_dir=rp.parent)
    serve(report, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
