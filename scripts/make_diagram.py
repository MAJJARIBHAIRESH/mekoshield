import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

fig, ax = plt.subplots(figsize=(11, 5.2), dpi=300)
fig.patch.set_facecolor("#f8fafc")
ax.set_facecolor("#f8fafc")
ax.set_xlim(0, 11)
ax.set_ylim(0, 5.2)
ax.axis("off")

def draw_box(x, y, w, h, title, body, edge="#0e7490", fill="#ffffff", title_color="#0f172a"):
    box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06,rounding_size=0.14", ec=edge, fc=fill, lw=2)
    ax.add_patch(box)
    ax.text(x + w / 2, y + h * 0.68, title, ha="center", va="center", fontsize=11, fontweight="bold", color=title_color)
    ax.text(x + w / 2, y + h * 0.30, body, ha="center", va="center", fontsize=8.8, color="#334155")

# Left: Event Stream
draw_box(0.2, 2.0, 2.0, 1.2, "Event Stream", "2,000 Events\nLogins · Devices\nResets · Transfers", edge="#475569")

# Middle-Left: 3 Specialist Agents
draw_box(2.8, 3.6, 2.3, 1.1, "IdentityAgent", "Geo & Credential\nSentinel", edge="#0e7490")
draw_box(2.8, 2.05, 2.3, 1.1, "DeviceAgent", "Fingerprint & UA\nSession Analyst", edge="#0e7490")
draw_box(2.8, 0.5, 2.3, 1.1, "TransactionAgent", "Velocity & External\nDrain Guard", edge="#0e7490")

# Middle-Right: Meko Context Engine
draw_box(5.8, 0.5, 2.5, 4.2, "Meko Context Engine", "Datapack: mekoshield-ato-defense\n\n• memory_add (Risk Signals Only)\n• context_search (Hybrid Vector+KW)\n• memory_promote (Shared KB)\n• decision_traces + Copilot", edge="#15803d", fill="#f0fdf4", title_color="#14532d")

# Right: Orchestrator
draw_box(8.9, 1.95, 1.9, 1.3, "Orchestrator", "Cross-Agent Fusion\nALLOW / CHALLENGE\nBLOCK_AND_CONTAIN", edge="#b91c1c", fill="#fef2f2", title_color="#7f1d1d")

# Arrows
for y_mid in [4.15, 2.6, 1.05]:
    ax.annotate("", xy=(2.75, y_mid), xytext=(2.25, 2.6), arrowprops=dict(arrowstyle="->", lw=1.8, color="#0e7490"))
    ax.annotate("", xy=(5.75, y_mid), xytext=(5.15, y_mid), arrowprops=dict(arrowstyle="<->", lw=1.8, color="#15803d"))

ax.annotate("", xy=(8.85, 2.6), xytext=(8.35, 2.6), arrowprops=dict(arrowstyle="->", lw=2.0, color="#b91c1c"))

plt.tight_layout()
plt.savefig("artifacts/architecture_diagram.png", dpi=300, bbox_inches="tight")
print("Saved: artifacts/architecture_diagram.png")
