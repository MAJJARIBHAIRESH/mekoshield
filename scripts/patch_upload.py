from pathlib import Path

p = Path("src/mekoshield/dashboard.py")
text = p.read_text(encoding="utf-8")

# 1. Add dataset switcher & upload form right after <main>
upload_ui = (
    '<main>'
    '<div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">'
    '<div><strong>Dataset Mode:</strong> <span style="color:var(--accent);">Switch between Primary 2,000-Event Benchmark &amp; Real-World NeurIPS Base.csv</span></div>'
    '<div style="display:flex;gap:8px;flex-wrap:wrap;">'
    '<a href="/?dataset=benchmark" style="background:var(--accent);color:#06101f;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:600;font-size:13px;">Primary Benchmark (2,000 Events)</a>'
    '<a href="/?dataset=real" style="background:#22c55e;color:#06101f;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:600;font-size:13px;">Real-World NeurIPS Base.csv (2,000 Events)</a>'
    '</div></div>'
)

if "Dataset Mode:" not in text:
    text = text.replace("<main>", upload_ui, 1)

# 2. Allow ?dataset=real query parameter in do_GET
old_get = """        def do_GET(self) -> None:
            if self.path == "/api/report":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(page)"""

new_get = """        def do_GET(self) -> None:
            if self.path == "/api/report":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
            elif "dataset=real" in self.path and Path("artifacts/real_data_report.json").exists():
                real_rep = json.loads(Path("artifacts/real_data_report.json").read_text(encoding="utf-8"))
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(build_html(real_rep).encode("utf-8"))
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(page)"""

if old_get in text:
    text = text.replace(old_get, new_get, 1)

p.write_text(text, encoding="utf-8")
print("Patched dashboard.py cleanly!")
