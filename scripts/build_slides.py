from pathlib import Path
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)

BG_LIGHT = RGBColor(248, 250, 252)
CARD_BG = RGBColor(255, 255, 255)
ACCENT = RGBColor(14, 116, 144)
ACCENT_SOFT = RGBColor(203, 213, 225)
GOOD = RGBColor(21, 128, 61)
TEXT_MAIN = RGBColor(15, 23, 42)
TEXT_MUTED = RGBColor(100, 116, 139)

SLIDES = [
    (
        "MekoShield: Collective Memory ATO Defense",
        [
            "Multi-Agent Account Takeover Detection on Meko Context Engine",
            "ContextCon: Remember Everything — Challenge 3: Remember the Attacker",
            "Live Prototype: https://onrender.com",
            "Source Code: https://github.com",
        ],
    ),
    (
        "The Problem: Why Siloed Agents Miss Takeovers",
        [
            "Attacks unfold across steps: foreign login -> rogue browser -> MFA reset -> fund drain",
            "Siloed tools ignore weak early signals until money is already stolen (0% caught)",
            "Stuffing raw logs into prompts spikes token costs and locks out legitimate users",
            "Goal: Share risk signals across agents to block attacks early with 0 false alarms",
        ],
    ),
    (
        "Multi-Agent Architecture",
        [
            "IdentityAgent: Detects foreign logins, credential probes, and SIM-swap indicators",
            "DeviceAgent: Flags untrusted devices, headless browsers, and session hijacks",
            "TransactionAgent: Guards against rapid velocity spikes and external mule drains",
            "CollectiveOrchestrator: Fuses Meko signals to trigger BLOCK_AND_CONTAIN pre-drain",
        ],
    ),
    (
        "Deep Use of Meko Context Engine (30% Weight)",
        [
            "Selective Memory (memory_add): Saves only genuine risk signals (130 saved, 0 noise)",
            "Hybrid Retrieval (context_search): Links cross-agent signals via vector + keyword search",
            "Self-Learning Loop (memory_promote): Promotes confirmed patterns to Shared Knowledge",
            "Decision Traces & Analyst Copilot: Full audit log + plain-English verdict per block",
        ],
    ),
    (
        "Primary A/B Benchmark (2,000 Events, 18 Attacks)",
        [
            "Attacks Caught Before Drain: 18 / 18 (100.0%) vs 0 / 18 (0.0%) Isolated Baseline",
            "Average Detection Lead Time: 18.0 steps early (15 to 22 steps before fund drain)",
            "Customer False Positive Rate: 0.0% (0 benign users blocked across 2,000 events)",
            "Context Token Savings: 63.92% reduction (886.17 vs 2,456.05 tokens per event)",
        ],
    ),
    (
        "Real-World Dataset Validation (NeurIPS Base.csv)",
        [
            "Tested 2,000 real-world banking events from NeurIPS Bank Account Fraud (Base.csv)",
            "Caught Before Drain: 18 / 18 (100.0%) vs 0 / 18 (0.0%) Isolated Baseline",
            "Average Lead Time: 6.0 steps early with 0.0% false positives",
            "Context Token Savings: 60.76% reduction via signal-only Meko memory storage",
        ],
    ),
    (
        "Auditable Trace Walkthrough (Account acc_1071)",
        [
            "Step 45 (IdentityAgent, risk=0.54): Foreign login from Russia; saved signal to Meko",
            "Step 45 (DeviceAgent, risk=0.88): HeadlessChrome detected; retrieved Russia signal",
            "Decision (score=0.99): BLOCK_AND_CONTAIN triggered 19 steps before Step 64 drain",
            "Self-Learning: Promoted 2 patterns to Shared Knowledge + logged Analyst Verdict",
        ],
    ),
]

blank_layout = prs.slide_layouts[6]
total_slides = len(SLIDES)

for idx, (title_text, bullets) in enumerate(SLIDES, start=1):
    slide = prs.slides.add_slide(blank_layout)
    bg = slide.background.fill
    bg.solid()
    bg.fore_color.rgb = BG_LIGHT

    top_bar = slide.shapes.add_shape(1, Inches(0), Inches(0), Inches(13.333), Inches(0.18))
    top_bar.fill.solid()
    top_bar.fill.fore_color.rgb = ACCENT
    top_bar.line.fill.background()

    header = slide.shapes.add_textbox(Inches(0.8), Inches(0.55), Inches(11.7), Inches(0.85))
    tf = header.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = f"{idx}. {title_text}" if idx > 1 else title_text
    p.font.size = Pt(32 if idx == 1 else 28)
    p.font.bold = True
    p.font.color.rgb = ACCENT if idx == 1 else TEXT_MAIN

    card = slide.shapes.add_shape(1, Inches(0.8), Inches(1.6), Inches(11.7), Inches(5.0))
    card.fill.solid()
    card.fill.fore_color.rgb = CARD_BG
    card.line.color.rgb = ACCENT_SOFT
    card.line.width = Pt(1.5)

    left_stripe = slide.shapes.add_shape(1, Inches(0.8), Inches(1.6), Inches(0.12), Inches(5.0))
    left_stripe.fill.solid()
    left_stripe.fill.fore_color.rgb = ACCENT
    left_stripe.line.fill.background()

    body = slide.shapes.add_textbox(Inches(1.2), Inches(1.9), Inches(10.9), Inches(4.4))
    btf = body.text_frame
    btf.word_wrap = True
    for b_i, line in enumerate(bullets):
        bp = btf.paragraphs[0] if b_i == 0 else btf.add_paragraph()
        bp.text = f"▪  {line}"
        bp.space_after = Pt(18)
        bp.font.size = Pt(20)
        is_highlight = ("18 / 18" in line or "63.92%" in line or "60.76%" in line or "0.0%" in line)
        bp.font.bold = is_highlight
        bp.font.color.rgb = GOOD if is_highlight else TEXT_MAIN

    footer = slide.shapes.add_textbox(Inches(0.8), Inches(6.85), Inches(11.7), Inches(0.4))
    ftf = footer.text_frame
    fp = ftf.paragraphs[0]
    fp.text = f"MekoShield — ContextCon: Remember Everything   |   Slide {idx} of {total_slides}"
    fp.font.size = Pt(12)
    fp.font.color.rgb = TEXT_MUTED

out_file = Path("artifacts/MekoShield_Presentation.pptx")
out_file.parent.mkdir(parents=True, exist_ok=True)
prs.save(out_file)
print(f"Presentation generated at: {out_file}")
