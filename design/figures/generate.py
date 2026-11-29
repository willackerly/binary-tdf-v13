#!/usr/bin/env python3
"""
generate.py — single-source-of-truth SVG generator for Binary TDF v13 figures.

Produces the eight figures specified in design/README-INVENTORY.md §13 under
design/figures/. All byte widths and offsets come directly from SPEC-v13.md
(no invented ciphertext bytes).

Conventions:
- Uniform 760 px canvas width so every figure fits cleanly inside GitHub
  READMEs, md-view, and laptop viewports with zero horizontal clipping.
- Consistent semantic colour palette across all eight figures (one colour per
  field kind: identifier, ciphertext, tag, length, counter, header, optional).
- Every box has a text label + width (never colour alone).
- Light + dark theme safe on GitHub via an explicit rounded card background
  and @media (prefers-color-scheme: dark) CSS variables.
- Run: python3 design/figures/generate.py
"""

from pathlib import Path
import xml.etree.ElementTree as ET

OUT_DIR = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------
# Single table of spec-pinned widths (SPEC-v13.md)
# ---------------------------------------------------------------------------
SPEC = {
    "magic": 3,               # §1.1  "L1M"
    "bind_cfg": 1,            # §2.3
    "profile_id": 1,          # §2.4
    "locator_cip1": 37,       # §9.4.1: 1 cfg + 1 len + 27 url + 8 kid
    "policy_cip1_sealed": 68, # §9.4.1: 1 desc + 2 len + 49 ct + 16 tag
    "binding": 16,            # §5.1
    "enc_key": 33,            # §3.4  compressed P-256 point
    "hdr_cip1_sealed": 159,   # §9.4.1
    "hdr_pep": 93,            # §9.4.2
    "hdr_ang_pep": 112,       # §9.4.3 (c=16)
    "hdr_ang_sealed": 178,    # §9.4.3 (c=16)
    "s1_len": 3,              # §2.4.1
    "s1_tag": 12,             # §2.4.1
    "n1_len": 3,              # §2.4.1
    "n1_ctr": 3,              # §2.4.1
    "n1_tag": 12,             # §2.4.1
    "ang_narrow_id": 4,       # §8.3.1
    "ang_wide_kid": 4,        # §8.3.2
    "ang_wide_iv": 4,         # §8.3.2
    "ang_sigil": 2,           # §8.3.5
    "ang_tags": (0, 4, 8, 12),# §8.2 / §8.8
    "cip_a_pt": 10,           # §8.9
    "gcm_nonce": 12,          # §8.7 (ANG-20)
}

SHARED_STYLE = """
  <style>
    :root {
      --bg: #ffffff;
      --border: #d0d7de;
      --title: #0f172a;
      --subtitle: #475569;
      --muted: #64748b;
      --line: #94a3b8;
      --accent-line: #0f172a;
      --container-bg: #f8fafc;
      --container-stroke: #cbd5e1;

      --id-fill: #dbeafe;      --id-stroke: #2563eb;      --id-text: #1e3a8a;
      --ct-fill: #f1f5f9;      --ct-stroke: #64748b;      --ct-text: #0f172a;
      --tag-fill: #dcfce7;     --tag-stroke: #16a34a;     --tag-text: #14532d;
      --len-fill: #fef3c7;     --len-stroke: #d97706;     --len-text: #78350f;
      --ctr-fill: #f3e8ff;     --ctr-stroke: #9333ea;     --ctr-text: #581c87;
      --hdr-fill: #e0e7ff;     --hdr-stroke: #4f46e5;     --hdr-text: #312e81;
      --opt-fill: #ffe4e6;     --opt-stroke: #e11d48;     --opt-text: #881337;
      --zero-fill: #f8fafc;    --zero-stroke: #94a3b8;    --zero-text: #475569;
      --budget: #dc2626;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0d1117;
        --border: #30363d;
        --title: #f0f6fc;
        --subtitle: #9ca3af;
        --muted: #8b949e;
        --line: #6e7681;
        --accent-line: #c9d1d9;
        --container-bg: #161b22;
        --container-stroke: #30363d;

        --id-fill: #172554;    --id-stroke: #60a5fa;      --id-text: #dbeafe;
        --ct-fill: #1e293b;    --ct-stroke: #94a3b8;      --ct-text: #f1f5f9;
        --tag-fill: #052e16;   --tag-stroke: #4ade80;     --tag-text: #dcfce7;
        --len-fill: #451a03;   --len-stroke: #fbbf24;     --len-text: #fef3c7;
        --ctr-fill: #3b0764;   --ctr-stroke: #c084fc;     --ctr-text: #f3e8ff;
        --hdr-fill: #1e1b4b;   --hdr-stroke: #818cf8;     --hdr-text: #e0e7ff;
        --opt-fill: #4c0519;   --opt-stroke: #fb7185;     --opt-text: #ffe4e6;
        --zero-fill: #0d1117;  --zero-stroke: #6e7681;    --zero-text: #8b949e;
        --budget: #f87171;
      }
    }
    text {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
    }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    .card { fill: var(--bg); stroke: var(--border); stroke-width: 1.25; }
    .title { font-size: 15.5px; font-weight: 700; fill: var(--title); }
    .subtitle { font-size: 11.5px; fill: var(--subtitle); }
    .caption { font-size: 10.5px; fill: var(--muted); }
    .label { font-size: 11px; font-weight: 600; }
    .sub { font-size: 9.5px; font-weight: 500; }
    .offset { font-size: 9.5px; fill: var(--muted); }
    .annot { font-size: 10.5px; fill: var(--title); font-weight: 500; }
    .annot-muted { font-size: 10.5px; fill: var(--subtitle); }
    .row-title { font-size: 11.5px; font-weight: 600; fill: var(--title); }
    .row-meta { font-size: 10.5px; fill: var(--subtitle); }
    .bracket { fill: none; stroke: var(--line); stroke-width: 1.2; }
    .bracket-strong { fill: none; stroke: var(--accent-line); stroke-width: 1.4; }
    .container-box { fill: var(--container-bg); stroke: var(--container-stroke); stroke-width: 1.3; }

    .b-id   { fill: var(--id-fill);   stroke: var(--id-stroke);   stroke-width: 1.5; }
    .t-id   { fill: var(--id-text); }
    .b-ct   { fill: var(--ct-fill);   stroke: var(--ct-stroke);   stroke-width: 1.5; }
    .t-ct   { fill: var(--ct-text); }
    .b-tag  { fill: var(--tag-fill);  stroke: var(--tag-stroke);  stroke-width: 1.5; }
    .t-tag  { fill: var(--tag-text); }
    .b-len  { fill: var(--len-fill);  stroke: var(--len-stroke);  stroke-width: 1.5; }
    .t-len  { fill: var(--len-text); }
    .b-ctr  { fill: var(--ctr-fill);  stroke: var(--ctr-stroke);  stroke-width: 1.5; }
    .t-ctr  { fill: var(--ctr-text); }
    .b-hdr  { fill: var(--hdr-fill);  stroke: var(--hdr-stroke);  stroke-width: 1.5; }
    .t-hdr  { fill: var(--hdr-text); }
    .b-opt  { fill: var(--opt-fill);  stroke: var(--opt-stroke);  stroke-width: 1.5; }
    .t-opt  { fill: var(--opt-text); }
    .b-opt-dash { fill: var(--opt-fill); stroke: var(--opt-stroke); stroke-width: 1.4; stroke-dasharray: 5 3; }
    .b-zero { fill: var(--zero-fill); stroke: var(--zero-stroke); stroke-width: 1.4; stroke-dasharray: 5 3; }
    .t-zero { fill: var(--zero-text); }
  </style>
"""


def esc(s: str) -> str:
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def svg_wrap(width: int, height: int, title: str, body: str, defs: str = "") -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-label="{esc(title)}">\n'
        f"  <title>{esc(title)}</title>\n"
        f"{SHARED_STYLE}"
        f"{defs}"
        f'  <rect class="card" x="1" y="1" width="{width - 2}" height="{height - 2}" rx="12"/>\n'
        f"{body}\n"
        f"</svg>\n"
    )


def field_box(
    x: float,
    y: float,
    w: float,
    h: float,
    kind: str,
    line1: str,
    line2: str = "",
    dashed: bool = False,
    break_mark: bool = False,
    mono1: bool = False,
) -> str:
    cls = f"b-{kind}-dash" if (dashed and kind == "opt") else f"b-{kind}"
    tcls = f"t-{kind}"
    cx = x + w / 2
    parts = [f'  <rect class="{cls}" x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="4"/>']
    if break_mark:
        bx = x + w - 14
        parts.append(
            f'  <path d="M{bx-3:.1f},{y-3:.1f} l6,6 M{bx+1:.1f},{y-3:.1f} l6,6 '
            f'M{bx-3:.1f},{y+h-3:.1f} l6,6 M{bx+1:.1f},{y+h-3:.1f} l6,6" '
            f'stroke="var(--bg)" stroke-width="3.5" stroke-linecap="round"/>'
        )
        parts.append(
            f'  <path d="M{bx-3:.1f},{y-3:.1f} l6,6 M{bx+1:.1f},{y-3:.1f} l6,6 '
            f'M{bx-3:.1f},{y+h-3:.1f} l6,6 M{bx+1:.1f},{y+h-3:.1f} l6,6" '
            f'stroke="var(--line)" stroke-width="1.3" stroke-linecap="round"/>'
        )
    m1 = " mono" if mono1 else ""
    if line2:
        parts.append(
            f'  <text class="label {tcls}{m1}" x="{cx:.1f}" y="{y + h/2 - 3:.1f}" text-anchor="middle">{esc(line1)}</text>'
        )
        parts.append(
            f'  <text class="sub {tcls}" x="{cx:.1f}" y="{y + h/2 + 11:.1f}" text-anchor="middle">{esc(line2)}</text>'
        )
    else:
        parts.append(
            f'  <text class="label {tcls}{m1}" x="{cx:.1f}" y="{y + h/2 + 4:.1f}" text-anchor="middle">{esc(line1)}</text>'
        )
    return "\n".join(parts)


def legend_row(x: float, y: float, items: list[tuple[str, str]], gap: float = 24.0) -> str:
    parts = []
    cx = x
    for kind, label in items:
        cls = "b-opt-dash" if kind == "opt-dash" else f"b-{kind}"
        parts.append(f'  <rect class="{cls}" x="{cx:.1f}" y="{y - 9:.1f}" width="11" height="11" rx="2.5"/>')
        parts.append(f'  <text class="caption" x="{cx + 15:.1f}" y="{y + 0.5:.1f}">{esc(label)}</text>')
        cx += gap + len(label) * 6.0
    return "\n".join(parts)


def top_bracket(x1: float, x2: float, y: float, tip: float, text: str, strong: bool = False) -> str:
    cls = "bracket-strong" if strong else "bracket"
    mid = (x1 + x2) / 2
    return "\n".join([
        f'  <path class="{cls}" d="M{x1:.1f},{y + tip:.1f} L{x1:.1f},{y:.1f} L{x2:.1f},{y:.1f} L{x2:.1f},{y + tip:.1f}"/>',
        f'  <text class="annot" x="{mid:.1f}" y="{y - 6:.1f}" text-anchor="middle">{esc(text)}</text>',
    ])


def bottom_bracket(x1: float, x2: float, y: float, tip: float, text: str, strong: bool = False) -> str:
    cls = "bracket-strong" if strong else "bracket"
    mid = (x1 + x2) / 2
    return "\n".join([
        f'  <path class="{cls}" d="M{x1:.1f},{y - tip:.1f} L{x1:.1f},{y:.1f} L{x2:.1f},{y:.1f} L{x2:.1f},{y - tip:.1f}"/>',
        f'  <text class="annot-muted" x="{mid:.1f}" y="{y + 14:.1f}" text-anchor="middle">{esc(text)}</text>',
    ])


# ---------------------------------------------------------------------------
# Figure 1 — One atom (narrow binary, angstrom-32, 10-byte value)
# ---------------------------------------------------------------------------
def build_fig1() -> str:
    W, H = 760, 276
    px = 26  # 1 B = 26 px -> 18 B = 468 px
    x0 = 56
    y0 = 122
    bh = 46

    w_id = 4 * px
    w_ct = 10 * px
    w_tag = 4 * px

    body = [
        '  <text class="title" x="24" y="34">Figure 1 — One Angstrom Atom (narrow binary, angstrom-32, 10-byte value)</text>',
        '  <text class="subtitle" x="24" y="53">18 bytes total = 10 B ciphertext + 8 B overhead (4 B identifier + 4 B tag). No header, no length field, no nonce on wire.</text>',
        top_bracket(x0 + 2, x0 + w_id / 2 - 2, y0 - 28, 8, "group 3"),
        top_bracket(x0 + w_id / 2 + 2, x0 + w_id - 2, y0 - 28, 8, "item 7"),
        f'  <text class="sub mono t-id" x="{x0 + w_id/4:.1f}" y="{y0 - 6:.1f}" text-anchor="middle">00 03</text>',
        f'  <text class="sub mono t-id" x="{x0 + 3*w_id/4:.1f}" y="{y0 - 6:.1f}" text-anchor="middle">00 07</text>',
        field_box(x0, y0, w_id, bh, "id", "identifier", "4 B"),
        field_box(x0 + w_id, y0, w_ct, bh, "ct", "ciphertext", "10 B (C = P, no padding)"),
        field_box(x0 + w_id + w_ct, y0, w_tag, bh, "tag", "tag", "4 B (32-bit)"),
        f'  <text class="row-title" x="{x0 + w_id + w_ct + w_tag + 20:.1f}" y="{y0 + 19:.1f}">= 18 B total</text>',
        f'  <text class="row-meta" x="{x0 + w_id + w_ct + w_tag + 20:.1f}" y="{y0 + 35:.1f}">+8 B overhead (1.8×)</text>',
        f'  <text class="offset" x="{x0 - 12:.1f}" y="{y0 + bh + 16:.1f}" text-anchor="end">offset</text>',
        f'  <text class="offset mono" x="{x0:.1f}" y="{y0 + bh + 16:.1f}" text-anchor="middle">0</text>',
        f'  <text class="offset mono" x="{x0 + w_id:.1f}" y="{y0 + bh + 16:.1f}" text-anchor="middle">4</text>',
        f'  <text class="offset mono" x="{x0 + w_id + w_ct:.1f}" y="{y0 + bh + 16:.1f}" text-anchor="middle">14</text>',
        f'  <text class="offset mono" x="{x0 + w_id + w_ct + w_tag:.1f}" y="{y0 + bh + 16:.1f}" text-anchor="middle">18</text>',
        '  <text class="annot-muted" x="24" y="212">The 4-byte identifier does three jobs: selects key group, counts within group, and zero-extends to the 12-byte GCM nonce.</text>',
        legend_row(24, 236, [("id", "identifier"), ("ct", "ciphertext"), ("tag", "GCM tag")]),
        '  <text class="caption" x="24" y="258">Scale: 1 byte = 26 px. Worked split: narrow 16+16 (ALLOC_MASK=1). Source: SPEC-v13.md §8.3.1, §8.6, §8.9.1.</text>',
    ]
    return svg_wrap(W, H, "Figure 1 — One Angstrom Atom (narrow binary, angstrom-32, 10-byte value)", "\n".join(body))


# ---------------------------------------------------------------------------
# Figure 2 — The four tag lengths + nano N1 comparison
# ---------------------------------------------------------------------------
def build_fig2() -> str:
    W, H = 760, 384
    px = 14  # 1 B = 14 px -> 28 B = 392 px (x=122..514)
    x0 = 122
    col_x = x0 + 28 * px + 18  # 532 — cleanly to the right of ALL bars & the 2x budget line!
    bh = 34
    gap = 12
    y_start = 86

    rows = [
        ("zero-auth*",    [("id", 4, "id 4B"), ("ct", 10, "ciphertext · 10 B")],                                              "14 B", "+4 B · no integrity (withheld)"),
        ("angstrom-32",   [("id", 4, "id 4B"), ("ct", 10, "ciphertext · 10 B"), ("tag", 4, "tag 4B")],                        "18 B", "+8 B · ~2⁻³¹ (≤32 B)"),
        ("angstrom-64",   [("id", 4, "id 4B"), ("ct", 10, "ciphertext · 10 B"), ("tag", 8, "tag · 8 B")],                     "22 B", "+12 B · ~2⁻⁵³ (≤32 KiB)"),
        ("angstrom-96",   [("id", 4, "id 4B"), ("ct", 10, "ciphertext · 10 B"), ("tag", 12, "tag · 12 B")],                   "26 B", "+16 B · ~2⁻⁸⁴ (≤64 KiB)"),
        ("nano N1 frame", [("len", 3, "len"), ("ctr", 3, "ctr"), ("ct", 10, "ciphertext · 10 B"), ("tag", 12, "tag · 12 B")], "28 B", "+18 B · 2⁻⁹⁶ (self-delim.)"),
    ]

    body = [
        '  <text class="title" x="24" y="34">Figure 2 — The Four Angstrom Tag Profiles vs. a Nano N1 Frame</text>',
        '  <text class="subtitle" x="24" y="53">Same 10-byte plaintext, narrow binary (no sigil), aligned at one shared scale (1 byte = 14 px).</text>',
    ]

    x_2x = x0 + 20 * px
    y_line_top = y_start - 12
    y_line_bot = y_start + len(rows) * (bh + gap) - 4

    for idx, (name, segs, total, meta) in enumerate(rows):
        y = y_start + idx * (bh + gap)
        if idx == 4:
            body.append(
                f'  <line x1="24" y1="{y - 6:.1f}" x2="{W - 24}" y2="{y - 6:.1f}" '
                f'stroke="var(--border)" stroke-width="1" stroke-dasharray="3 3"/>'
            )
        body.append(f'  <text class="row-title" x="{x0 - 10}" y="{y + 21:.1f}" text-anchor="end">{esc(name)}</text>')
        cx = x0
        for kind, nbytes, lbl in segs:
            w = nbytes * px
            body.append(field_box(cx, y, w, bh, kind, lbl))
            cx += w
        # Subtle leader dot line from shorter bars to aligned summary column
        if cx < col_x - 14:
            body.append(
                f'  <line x1="{cx + 4:.1f}" y1="{y + bh/2:.1f}" x2="{col_x - 8:.1f}" y2="{y + bh/2:.1f}" '
                f'stroke="var(--border)" stroke-width="1" stroke-dasharray="2 3"/>'
            )
        body.append(f'  <text class="row-title mono" x="{col_x:.1f}" y="{y + 14:.1f}">{esc(total)}</text>')
        body.append(f'  <text class="row-meta" x="{col_x:.1f}" y="{y + 28:.1f}">{esc(meta)}</text>')

    # Draw 2x budget reference line ON TOP so it never collides with text labels
    body.append(
        f'  <line x1="{x_2x:.1f}" y1="{y_line_top:.1f}" x2="{x_2x:.1f}" y2="{y_line_bot:.1f}" '
        f'stroke="var(--budget)" stroke-width="1.6" stroke-dasharray="5 4"/>'
    )
    body.append(
        f'  <text x="{x_2x:.1f}" y="{y_line_top - 4:.1f}" text-anchor="middle" '
        f'font-size="10.5" font-weight="700" fill="var(--budget)">2× budget (20 B)</text>'
    )

    y_ruler = y_line_bot + 16
    for b in (0, 4, 14, 18, 22, 26, 28):
        xr = x0 + b * px
        body.append(f'  <line x1="{xr:.1f}" y1="{y_line_bot + 1:.1f}" x2="{xr:.1f}" y2="{y_line_bot + 6:.1f}" stroke="var(--line)" stroke-width="1"/>')
        body.append(f'  <text class="offset mono" x="{xr:.1f}" y="{y_ruler + 3:.1f}" text-anchor="middle">{b}B</text>')

    body.append(legend_row(24, 348, [("id", "identifier"), ("len", "length (3 B)"), ("ctr", "counter (3 B)"), ("ct", "ciphertext"), ("tag", "GCM tag")]))
    body.append('  <text class="caption" x="24" y="370">*zero-auth is registered in SPEC-v13 but withheld from v1 (ANG-35). Source: SPEC-v13.md §8.9.1, §8.9.6, §2.4.1.</text>')

    return svg_wrap(W, H, "Figure 2 — The Four Angstrom Tag Profiles vs. a Nano N1 Frame", "\n".join(body))


# ---------------------------------------------------------------------------
# Figure 3 — Narrow and wide identifiers
# ---------------------------------------------------------------------------
def build_fig3() -> str:
    W, H = 760, 368
    x0 = 132
    bit_px = 5.5  # 32 bits = 176 px, 64 bits = 352 px (ends at x=484)
    bh = 36
    gap = 15
    y_start = 80

    rows = [
        ("Narrow · mask 0", [(24, "id", "class · 24 bits"), (8, "ctr", "8b")], "16.8M classes × 256 atoms", "4 B · 2³²−1 total"),
        ("Narrow · mask 1", [(16, "id", "class · 16b"), (16, "ctr", "counter · 16b")], "65,536 classes × 65,536 atoms", "4 B · 2³²−1 total"),
        ("Narrow · mask 2", [(8, "id", "8b"), (24, "ctr", "counter · 24 bits")], "256 classes × 16.8M atoms*", "4 B · 2³²−1 total"),
        ("Wide · mask 3",   [(32, "id", "KID (class) · 32b (4 B)"), (32, "ctr", "IV (counter) · 32b (4 B)")], "4.29B classes × 4.29B atoms*", "8 B · ~2⁶⁴ total"),
    ]

    body = [
        '  <text class="title" x="24" y="34">Figure 3 — Narrow (4 B) vs. Wide (8 B) Atom Identifiers</text>',
        '  <text class="subtitle" x="24" y="53">One fixed split per container header (ALLOC_MASK). Wide doubles identifier width for multi-billion-atom scale.</text>',
    ]

    for idx, (name, segs, cap, width_note) in enumerate(rows):
        y = y_start + idx * (bh + gap)
        if idx == 3:
            body.append(
                f'  <line x1="24" y1="{y - 7.5:.1f}" x2="{W - 24}" y2="{y - 7.5:.1f}" '
                f'stroke="var(--border)" stroke-width="1" stroke-dasharray="3 3"/>'
            )
        body.append(f'  <text class="row-title" x="{x0 - 12}" y="{y + 15:.1f}" text-anchor="end">{esc(name)}</text>')
        body.append(f'  <text class="row-meta" x="{x0 - 12}" y="{y + 29:.1f}" text-anchor="end">{esc(width_note)}</text>')
        cx = x0
        for nbits, kind, lbl in segs:
            w = nbits * bit_px
            body.append(field_box(cx, y, w, bh, kind, lbl))
            cx += w
        body.append(f'  <text class="row-meta" x="{cx + 14:.1f}" y="{y + 22:.1f}">{esc(cap)}</text>')

    y_bot = y_start + 3 * (bh + gap) + bh + 15
    for b in (0, 8, 16, 24, 32, 64):
        xb = x0 + b * bit_px
        body.append(f'  <text class="offset mono" x="{xb:.1f}" y="{y_bot:.1f}" text-anchor="middle">{b}b</text>')

    body.append(legend_row(24, 316, [("id", "class / group bits (high)"), ("ctr", "within-class counter bits (low)")]))
    body.append('  <text class="caption" x="24" y="338">*Under KEY_MODE = 1 with angstrom-64, ANG-5d caps each class key at 65,536 atoms (narrow counter &lt; 2¹⁶; wide 1 ≤ IV ≤ 65,536).</text>')
    body.append('  <text class="caption" x="24" y="354">Narrow class 0 has 2ᵃ−1 atoms because id 0 is reserved (ANG-15). Source: SPEC-v13.md §8.2, §8.6.</text>')

    return svg_wrap(W, H, "Figure 3 — Narrow (4 B) vs. Wide (8 B) Atom Identifiers", "\n".join(body))


# ---------------------------------------------------------------------------
# Figure 4 — Identifier to 12-byte AES-GCM nonce
# ---------------------------------------------------------------------------
def build_fig4() -> str:
    W, H = 760, 408
    px = 42  # 1 B = 42 px -> 12 B = 504 px (x=140..644)
    x0 = 140
    bh = 36

    defs = """  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--id-stroke)"/>
    </marker>
  </defs>
"""
    body = [
        '  <text class="title" x="24" y="34">Figure 4 — From Wire Identifier to 12-Byte AES-GCM Nonce (ANG-20)</text>',
        '  <text class="subtitle" x="24" y="53">The wire identifier zero-extends on the right to form the 96-bit nonce. Zero nonce bytes are ever transmitted.</text>',

        '  <text class="row-title" x="24" y="96">Narrow · on wire</text>',
        '  <text class="row-meta" x="24" y="110">4 bytes sent</text>',
        field_box(x0, 78, 4 * px, bh, "id", "identifier · 4 B", "00 03 00 07"),
        f'  <line x1="{x0 + 2*px:.1f}" y1="116" x2="{x0 + 2*px:.1f}" y2="144" stroke="var(--id-stroke)" stroke-width="1.8" marker-end="url(#arrow)"/>',
        f'  <text class="sub t-id" x="{x0 + 2*px + 10:.1f}" y="135">copies directly into left 4 bytes</text>',

        '  <text class="row-title" x="24" y="168">AES-GCM nonce</text>',
        '  <text class="row-meta" x="24" y="182">12 B · never sent</text>',
        field_box(x0, 150, 4 * px, bh, "id", "00 03 00 07", "4 B (from wire)", mono1=True),
        field_box(x0 + 4 * px, 150, 8 * px, bh, "zero", "00 00 00 00 00 00 00 00", "8 B zero-pad (never sent)", mono1=True),
        f'  <text class="offset mono" x="{x0:.1f}" y="200" text-anchor="middle">0</text>',
        f'  <text class="offset mono" x="{x0 + 4*px:.1f}" y="200" text-anchor="middle">4</text>',
        f'  <text class="offset mono" x="{x0 + 12*px:.1f}" y="200" text-anchor="middle">12 B</text>',

        f'  <line x1="24" y1="214" x2="{W - 24}" y2="214" stroke="var(--border)" stroke-width="1" stroke-dasharray="3 3"/>',

        '  <text class="row-title" x="24" y="246">Wide · on wire</text>',
        '  <text class="row-meta" x="24" y="260">8 bytes sent</text>',
        field_box(x0, 228, 4 * px, bh, "id", "KID · 4 B", "class index"),
        field_box(x0 + 4 * px, 228, 4 * px, bh, "ctr", "IV · 4 B", "item counter"),
        f'  <line x1="{x0 + 4*px:.1f}" y1="266" x2="{x0 + 4*px:.1f}" y2="294" stroke="var(--id-stroke)" stroke-width="1.8" marker-end="url(#arrow)"/>',
        f'  <text class="sub t-id" x="{x0 + 4*px + 10:.1f}" y="285">copies directly into left 8 bytes</text>',

        '  <text class="row-title" x="24" y="318">AES-GCM nonce</text>',
        '  <text class="row-meta" x="24" y="332">12 B · never sent</text>',
        field_box(x0, 300, 4 * px, bh, "id", "KID · 4 B", "from wire"),
        field_box(x0 + 4 * px, 300, 4 * px, bh, "ctr", "IV · 4 B", "from wire"),
        field_box(x0 + 8 * px, 300, 4 * px, bh, "zero", "00 00 00 00", "4 B zeros", mono1=True),
        f'  <text class="offset mono" x="{x0:.1f}" y="350" text-anchor="middle">0</text>',
        f'  <text class="offset mono" x="{x0 + 4*px:.1f}" y="350" text-anchor="middle">4</text>',
        f'  <text class="offset mono" x="{x0 + 8*px:.1f}" y="350" text-anchor="middle">8</text>',
        f'  <text class="offset mono" x="{x0 + 12*px:.1f}" y="350" text-anchor="middle">12 B</text>',

        '  <text class="caption" x="24" y="376">Value 0 is reserved (ANG-15) so the all-zero nonce cannot occur; 128-bit counter block = nonce(96) ‖ block_index(32) (ANG-21).</text>',
        '  <text class="caption" x="24" y="392">Applies in every angstrom profile, including per-atom keys. Source: SPEC-v13.md §8.7.</text>',
    ]
    return svg_wrap(W, H, "Figure 4 — From Wire Identifier to 12-Byte AES-GCM Nonce", "\n".join(body), defs=defs)


# ---------------------------------------------------------------------------
# Figure 5 — The text form (narrow string, angstrom-32, 10-byte value)
# ---------------------------------------------------------------------------
def build_fig5() -> str:
    W, H = 760, 314
    cw = 29  # 23 * 29 = 667 px (x=46..713)
    x0 = 46
    y0 = 136
    ch = 40

    body = [
        '  <text class="title" x="24" y="34">Figure 5 — The Text Form (narrow string, angstrom-32, 10-byte value)</text>',
        '  <text class="subtitle" x="24" y="53">23 ASCII bytes total = 4-byte prefix + 19 unpadded base64 characters (13 B overhead). For JSON, XML, and CoT.</text>',
        top_bracket(x0 + 1, x0 + 2 * cw - 2, y0 - 26, 8, "sigil · 2 B"),
        top_bracket(x0 + 2 * cw + 1, x0 + 3 * cw - 2, y0 - 50, 32, "id = 1"),
        top_bracket(x0 + 3 * cw + 1, x0 + 4 * cw - 2, y0 - 26, 8, "sep"),
        top_bracket(x0 + 4 * cw + 1, x0 + 23 * cw - 2, y0 - 26, 8, "unpadded base64 of (ciphertext 10 B ‖ tag 4 B) · 19 chars"),
    ]

    for i, (char, kind) in enumerate([("t", "opt"), (":", "opt"), ("B", "id"), (":", "hdr")]):
        cx = x0 + i * cw
        body.append(field_box(cx, y0, cw - 2, ch, kind, char, mono1=True))

    b_start = x0 + 4 * cw
    for i in range(19):
        cx = b_start + i * cw
        kind = "ct" if i < 14 else "tag"
        body.append(f'  <rect class="b-{kind}" x="{cx:.1f}" y="{y0:.1f}" width="{cw - 2:.1f}" height="{ch:.1f}" rx="3" opacity="0.9"/>')
        body.append(f'  <text class="sub mono t-{kind}" x="{cx + (cw - 2)/2:.1f}" y="{y0 + ch/2 + 3.5:.1f}" text-anchor="middle">c{i+1}</text>')

    for idx, off in [(0, "0"), (2, "2"), (3, "3"), (4, "4"), (23, "23 B")]:
        xo = x0 + idx * cw
        body.append(f'  <text class="offset mono" x="{xo:.1f}" y="{y0 + ch + 15:.1f}" text-anchor="middle">{off}</text>')

    body.append(bottom_bracket(x0 + 1, x0 + 4 * cw - 2, y0 + ch + 32, 8, "prefix · 4 B"))
    body.append(bottom_bracket(b_start, x0 + 23 * cw - 2, y0 + ch + 32, 8, "ceil(4 × (10 + 4) / 3) = 19 chars · no '=' padding (ANG-11)"))

    body.append(legend_row(24, 260, [
        ("opt", "sigil (t:)"),
        ("id", "base64-int id"),
        ("hdr", "separator"),
        ("ct", "base64 body (ct)"),
        ("tag", "base64 body (tag)"),
    ], gap=22.0))
    body.append('  <text class="caption" x="24" y="282">Prefix grows with identifier magnitude (§8.4.1): 4 B for ids 1–63, 5 B to 4,095, 6 B to 262,143, up to 9 B at 2³²−1.</text>')
    body.append('  <text class="caption" x="24" y="298">Slots c1–c19 show base64 character positions (no invented ciphertext bytes). Source: SPEC-v13.md §8.3.3, §8.9.3.</text>')

    return svg_wrap(W, H, "Figure 5 — The Text Form (narrow string, angstrom-32, 10-byte value)", "\n".join(body))


# ---------------------------------------------------------------------------
# Figure 6 — Angstrom in a Parquet file (conceptual, not to scale)
# ---------------------------------------------------------------------------
def build_fig6() -> str:
    W, H = 760, 434
    defs = """  <defs>
    <marker id="arrow-hdr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--hdr-stroke)"/>
    </marker>
  </defs>
"""
    body = [
        '  <text class="title" x="24" y="34">Figure 6 — Angstrom Inside a Parquet File (conceptual, not to scale)</text>',
        '  <text class="subtitle" x="24" y="53">One container header carries policy, key agreement, and profile word once; each protected cell holds one atom strip.</text>',

        # Outer Parquet file container (x=24..736)
        '  <rect class="container-box" x="24" y="70" width="712" height="298" rx="10"/>',
        '  <text class="row-title" x="38" y="92">example.parquet</text>',
        '  <text class="caption" x="722" y="92" text-anchor="end">host container supplies column layout &amp; cell byte lengths</text>',

        # Row Group box (x=38..472)
        '  <rect class="card" x="38" y="102" width="434" height="164" rx="8"/>',
        '  <text class="annot-muted" x="50" y="120">Row Group 0</text>',

        # Column 1: unprotected
        '  <text class="row-title" x="52" y="139">Unprotected column</text>',
        '  <text class="caption" x="52" y="153">plain cells (untouched)</text>',
        field_box(50, 161, 146, 24, "zero", "row 1 · plain value"),
        field_box(50, 189, 146, 24, "zero", "row 2 · plain value"),
        field_box(50, 217, 146, 24, "zero", "row 3 · plain value"),
        '  <text class="caption" x="123" y="256" text-anchor="middle">⋮  (n rows)</text>',

        # Column 2: protected with miniature Figure 1 strips
        '  <text class="row-title" x="218" y="139">Protected column (angstrom-32)</text>',
        '  <text class="caption" x="218" y="153">each cell = id 4 B | ciphertext | tag 4 B</text>',
    ]

    for i, label in enumerate(["id 1", "id 2", "id 3"]):
        cy = 161 + i * 28
        body.append(field_box(218, cy, 48, 24, "id", label))
        body.append(field_box(266, cy, 128, 24, "ct", "ciphertext"))
        body.append(field_box(394, cy, 62, 24, "tag", "tag 4 B"))
    body.append('  <text class="caption" x="337" y="256" text-anchor="middle">⋮  (atom n)</text>')

    # Callout card on right (x=490..722)
    body.extend([
        '  <rect class="card" x="492" y="138" width="230" height="92" rx="8"/>',
        '  <text class="row-title t-hdr" x="506" y="160">Stated once per container</text>',
        '  <text class="annot-muted" x="506" y="178">• Policy &amp; 16 B policy binding</text>',
        '  <text class="annot-muted" x="506" y="195">• HPKE key agreement (33 B enc)</text>',
        '  <text class="annot-muted" x="506" y="212">• Profile word (encoding, tag, split)</text>',

        # Footer box at bottom of Parquet file (x=38..722)
        '  <rect class="card" x="38" y="278" width="684" height="76" rx="8"/>',
        '  <text class="annot-muted" x="52" y="296">Parquet File Footer  →  Key-Value Metadata (example placement)</text>',
        field_box(52, 304, 656, 38, "hdr",
                  "v13 container header (profile 0x30) · 112–178 B · stored ONCE",
                  "magic L1M · profile word · container_id · KAS locator · policy · binding · enc key"),

        # Curved arrow from footer header up to callout & protected column
        '  <path d="M 606,304 L 606,230" fill="none" stroke="var(--hdr-stroke)" stroke-width="1.8"/>',
        '  <path d="M 492,184 L 474,184" fill="none" stroke="var(--hdr-stroke)" stroke-width="1.8" marker-end="url(#arrow-hdr)"/>',

        legend_row(24, 392, [("hdr", "v13 header (once)"), ("id", "atom id"), ("ct", "ciphertext"), ("tag", "GCM tag"), ("zero", "unprotected cell")], gap=20.0),
        '  <text class="caption" x="24" y="414">Conceptual (not to scale). Parquet footer is one example: SPEC-v13.md §1.3 permits a sidecar, metadata key, or dedicated field.</text>',
    ])

    return svg_wrap(W, H, "Figure 6 — Angstrom Inside a Parquet File (conceptual)", "\n".join(body), defs=defs)


# ---------------------------------------------------------------------------
# Figure 7 — The three modes side by side
# ---------------------------------------------------------------------------
def build_fig7() -> str:
    W, H = 760, 434
    px = 12  # shared scale for per-unit parts: 1 B = 12 px -> 28 B = 336 px
    bh = 36

    body = [
        '  <text class="title" x="24" y="34">Figure 7 — The Three v13 Modes Side by Side</text>',
        '  <text class="subtitle" x="24" y="53">All three share one header structure; they differ in how often the header is sent and what each encrypted unit carries.</text>',
    ]

    # --- 1. Standard (S1, 0x10) ---
    y1 = 86
    body.extend([
        f'  <text class="row-title" x="24" y="{y1}">1. Standard  (profile S1 · 0x10)</text>',
        f'  <text class="row-meta" x="232" y="{y1}">Standalone, self-delimiting · header on EVERY object · +15 B framing</text>',
        field_box(24, y1 + 10, 146, bh, "hdr", "header · 93–159 B", "every object", break_mark=True),
        field_box(170, y1 + 10, 3 * px, bh, "len", "len", "3 B"),
        field_box(170 + 3 * px, y1 + 10, 10 * px, bh, "ct", "ciphertext", "10 B"),
        field_box(170 + 13 * px, y1 + 10, 12 * px, bh, "tag", "tag · 12 B", "96-bit"),
        f'  <text class="row-title" x="540" y="{y1 + 25}">unit = 25 B</text>',
        f'  <text class="caption" x="540" y="{y1 + 39}">(+15 B + full header each)</text>',
    ])

    # --- 2. Nano (N1, 0x20) ---
    y2 = 176
    fx = 186
    body.extend([
        f'  <text class="row-title" x="24" y="{y2}">2. Nano  (profile N1 · 0x20)</text>',
        f'  <text class="row-meta" x="232" y="{y2}">Collection stream · header ONCE · N detached frames · +18 B / frame</text>',
        field_box(24, y2 + 10, 146, bh, "hdr", "header · 93–159 B", "once / stream", break_mark=True),
        f'  <text class="annot-muted" x="178" y="{y2 + 32}" text-anchor="middle">→</text>',
        field_box(fx, y2 + 10, 3 * px, bh, "len", "len", "3 B"),
        field_box(fx + 3 * px, y2 + 10, 3 * px, bh, "ctr", "ctr", "3 B"),
        field_box(fx + 6 * px, y2 + 10, 10 * px, bh, "ct", "ciphertext", "10 B"),
        field_box(fx + 16 * px, y2 + 10, 12 * px, bh, "tag", "tag · 12 B", "96-bit"),
        f'  <text class="row-title" x="540" y="{y2 + 25}">frame 1 = 28 B</text>',
        f'  <text class="caption" x="540" y="{y2 + 39}">frame 2, 3, … N (+18 B each)</text>',
    ])

    # --- 3. Angstrom (0x30, narrow binary, angstrom-32) ---
    y3 = 266
    ax = 214
    body.extend([
        f'  <text class="row-title" x="24" y="{y3}">3. Angstrom  (profile 0x30 · narrow binary, angstrom-32)</text>',
        f'  <text class="row-meta" x="392" y="{y3}">Header ONCE in container · +8 B / atom</text>',
        f'  <rect class="container-box" x="24" y="{y3 + 8}" width="712" height="64" rx="8"/>',
        f'  <text class="caption" x="36" y="{y3 + 22}">host container (Parquet, JSON, CoT, PDF, Protobuf — supplies field locations &amp; lengths)</text>',
        field_box(36, y3 + 28, 156, 35, "hdr", "header · 112–178 B", "once / container", break_mark=True),
        f'  <text class="annot-muted" x="203" y="{y3 + 49}" text-anchor="middle">…</text>',
        field_box(ax, y3 + 28, 4 * px, 35, "id", "id 4B"),
        field_box(ax + 4 * px, y3 + 28, 10 * px, 35, "ct", "ciphertext · 10 B"),
        field_box(ax + 14 * px, y3 + 28, 4 * px, 35, "tag", "tag 4B"),
        f'  <text class="annot-muted" x="{ax + 18*px + 12:.1f}" y="{y3 + 49}">… atom 2, 3, …</text>',
        f'  <text class="row-title" x="540" y="{y3 + 43}">atom = 18 B</text>',
        f'  <text class="caption" x="540" y="{y3 + 57}">(+8 B; no length field)</text>',
    ])

    body.extend([
        legend_row(24, 372, [("hdr", "header (broken)"), ("len", "length"), ("ctr", "counter"), ("id", "atom id"), ("ct", "ciphertext"), ("tag", "GCM tag")], gap=20.0),
        '  <text class="caption" x="24" y="396">Per-unit bars share one scale (1 byte = 12 px, 10-byte plaintext). Break-even (16 B container_id): N1 beats S1 at N ≥ 2;</text>',
        '  <text class="caption" x="24" y="412">angstrom-32 beats N1 at N ≥ 2; angstrom-64 at N ≥ 4; angstrom-96 at N ≥ 10. Source: SPEC-v13.md §1.3, §7.7, §8.9.</text>',
    ])

    return svg_wrap(W, H, "Figure 7 — The Three v13 Modes Side by Side", "\n".join(body))


# ---------------------------------------------------------------------------
# Figure 8 — The Header (159-byte CIP-1 example, inline locator + sealed policy)
# ---------------------------------------------------------------------------
def build_fig8() -> str:
    W, H = 760, 356
    y0 = 122
    bh = 48
    x = 28

    # Total bar width = 56+44+48+136+154+48+48+72+98 = 704 px (x=28..732)
    segs = [
        (56,  "hdr", "magic",    "3 B (L1M)",   "0",   False, False),
        (44,  "hdr", "bind",     "1 B (00)",    "3",   False, False),
        (48,  "hdr", "prof",     "1 B (10)",    "4",   False, False),
        (136, "hdr", "KAS locator", "37 B (url+kid)", "5", False, True),
        (154, "hdr", "policy section", "68 B (sealed)", "42", False, True),
        (48,  "opt", "meta*",    "+3+M",        "",    True,  False),
        (48,  "opt", "kas*",     "+3+K",        "",    True,  False),
        (72,  "tag", "binding",  "16 B MAC",    "110", False, False),
        (98,  "id",  "enc key",  "33 B P-256",  "126", False, True),
    ]

    body = [
        '  <text class="title" x="24" y="34">Figure 8 — The Binary TDF v13 Header (159-byte CIP-1 Example)</text>',
        '  <text class="subtitle" x="24" y="53">Standard S1, inline https locator (27 B URL + 8 B kid), sealed 49 B CBOR policy, suite 0. Optional fields dashed (0 B absent).</text>',
    ]

    coords = {}
    cx = x
    for w, kind, l1, l2, off, dashed, brk in segs:
        coords[l1] = (cx, cx + w)
        body.append(field_box(cx, y0, w, bh, kind, l1, l2, dashed=dashed, break_mark=brk))
        if off != "":
            body.append(f'  <text class="offset mono" x="{cx:.1f}" y="{y0 + bh + 15:.1f}" text-anchor="middle">{off}</text>')
        cx += w

    body.append(f'  <text class="offset mono" x="{cx:.1f}" y="{y0 + bh + 15:.1f}" text-anchor="middle">159 B</text>')

    bx1 = coords["magic"][0]
    bx2 = coords["kas*"][1]
    body.append(top_bracket(bx1, bx2, y0 - 26, 10, "16-byte policy binding covers HeaderPrefixAndSections (bytes 0–109 in CIP-1; PB-3 / DEV-1)", strong=True))

    px_end = coords["prof"][1]
    body.append(f'  <line x1="{px_end:.1f}" y1="{y0 - 2:.1f}" x2="{px_end:.1f}" y2="{y0 + bh + 2:.1f}" stroke="var(--opt-stroke)" stroke-width="1.5" stroke-dasharray="3 2"/>')

    body.append(bottom_bracket(bx1, cx, y0 + bh + 34, 10, "Optional writer signature (last field, +67 B indexed / +98 B inline) signs bytes 0–158 incl. binding & enc key (OF-28)"))

    body.extend([
        '  <text class="annot-muted" x="24" y="250">*Optional dashed fields occupy 0 B when their bit in byte 3 is 0 (OF-10). Angstrom (0x30) inserts 2 B profile word + container_id at offset 5.</text>',
        '  <text class="annot-muted" x="24" y="267">Reference (PEP) shape replaces locator &amp; policy with bundle references → 93 B header (112 B angstrom with 16 B container_id).</text>',
        legend_row(24, 304, [("hdr", "prefix / locator / policy"), ("opt-dash", "optional (0 B absent)"), ("tag", "policy binding MAC"), ("id", "HPKE enc key")], gap=22.0),
        '  <text class="caption" x="24" y="330">Long fields use diagonal break marks (true widths labelled). Source: SPEC-v13.md §2.1, §5.2, §9.4.1, §10.1.</text>',
    ])

    return svg_wrap(W, H, "Figure 8 — The Binary TDF v13 Header (159-byte CIP-1 Example)", "\n".join(body))


FIGURES = [
    ("fig1-one-atom.svg", build_fig1),
    ("fig2-tag-profiles.svg", build_fig2),
    ("fig3-narrow-wide-ids.svg", build_fig3),
    ("fig4-id-to-nonce.svg", build_fig4),
    ("fig5-text-form.svg", build_fig5),
    ("fig6-parquet-container.svg", build_fig6),
    ("fig7-three-modes.svg", build_fig7),
    ("fig8-header-layout.svg", build_fig8),
]


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for filename, builder in FIGURES:
        svg = builder()
        ET.fromstring(svg)
        out_path = OUT_DIR / filename
        out_path.write_text(svg, encoding="utf-8")
        print(f"wrote {out_path.name:28s} ({len(svg):5d} bytes) [XML OK]")


if __name__ == "__main__":
    main()
