#!/usr/bin/env python3
"""Render a terminal transcript as an animated SVG (stdlib only).

    python tools/term_svg.py docs/assets/scan.txt docs/assets/scan.svg

The first line is typed out as the command; every following line fades in one after another,
the screen holds, then the animation loops. Lines are colored by what they start with (severity
labels, "- " evidence, "Summary:"). The transcript must be real brokr output: the README hero is
an excerpt of a CI lab run, not a mock-up.
"""
import html
import sys

FONT = 13
LINE = 19
PAD_X = 18
TOP = 46
CHAR_W = 7.83  # monospace advance at 13 px
TYPE_S = 2.2  # seconds to type the command
STEP_S = 0.16  # seconds between output lines
HOLD_S = 6.0

COLORS = {
    "CRITICAL": "#d77cf7",
    "HIGH": "#ff6b6b",
    "MEDIUM": "#f5c451",
    "LOW": "#4fd1e0",
    "INFO": "#8b949e",
}


def spans(line):
    """Return (svg tspans, plain length) for one output line."""
    stripped = line.lstrip()
    lead = line[: len(line) - len(stripped)]
    word = stripped.split(" ", 1)[0]
    if word in COLORS:
        rest = stripped[len(word):]
        # " HIGH     BRK-ACL-001  Title": color the label, bold the id.
        parts = rest.split("  ", 2)
        body = html.escape(rest)
        if len(parts) >= 2 and parts[1].strip().startswith("BRK-"):
            pad = rest[: len(rest) - len(rest.lstrip())]
            ident = rest.lstrip().split(" ", 1)[0]
            tail = rest.lstrip()[len(ident):]
            body = f'{html.escape(pad)}<tspan class="id">{html.escape(ident)}</tspan>{html.escape(tail)}'
        return f'{html.escape(lead)}<tspan fill="{COLORS[word]}" font-weight="700">{word}</tspan>{body}', len(line)
    if stripped.startswith("- "):
        return f'<tspan class="dim">{html.escape(line)}</tspan>', len(line)
    if stripped.startswith("fix:"):
        return f'{html.escape(lead)}<tspan fill="#3fb950">fix:</tspan>{html.escape(stripped[4:])}', len(line)
    if stripped.startswith("Summary:"):
        return f'<tspan font-weight="700">{html.escape(line)}</tspan>', len(line)
    if stripped.startswith("brokr "):
        return f'<tspan font-weight="700" fill="#e6edf3">{html.escape(line)}</tspan>', len(line)
    return html.escape(line), len(line)


def main(src, dst):
    lines = open(src, encoding="utf-8").read().rstrip("\n").split("\n")
    cmd, out = lines[0], lines[1:]
    width_chars = max(len(l) for l in lines) + 2
    width = int(PAD_X * 2 + width_chars * CHAR_W)
    height = TOP + LINE * (len(out) + 1) + 18
    total = TYPE_S + 0.6 + STEP_S * len(out) + HOLD_S

    def pct(t):
        return f"{100 * t / total:.2f}%"

    css = [
        "text{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace;"
        f"font-size:{FONT}px;fill:#c9d1d9;white-space:pre}}",
        ".dim{fill:#8b949e}.id{font-weight:700;fill:#e6edf3}",
        f"@keyframes type{{0%{{width:0}}{pct(TYPE_S)}{{width:{len(cmd) * CHAR_W + 4:.0f}px}}100%{{width:{len(cmd) * CHAR_W + 4:.0f}px}}}}",
        ".type{animation:type %.2fs steps(%d,end) infinite}" % (total, len(cmd)),
    ]
    body = []
    for i, line in enumerate(out):
        t = TYPE_S + 0.6 + STEP_S * i
        css.append(
            f"@keyframes l{i}{{0%,{pct(t)}{{opacity:0}}{pct(t + 0.12)},{pct(total - 0.4)}{{opacity:1}}100%{{opacity:0}}}}"
            f".l{i}{{opacity:0;animation:l{i} {total:.2f}s linear infinite}}"
        )
        y = TOP + LINE * (i + 1) + 4
        tsp, _ = spans(line)
        body.append(f'<text class="l{i}" x="{PAD_X}" y="{y}">{tsp}</text>')

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="brokr scan of a deliberately misconfigured Mosquitto broker (excerpt of a CI lab run)">
<style>{''.join(css)}</style>
<defs><clipPath id="typed"><rect class="type" x="{PAD_X}" y="{TOP - 16}" height="22" width="0"/></clipPath></defs>
<rect width="{width}" height="{height}" rx="10" fill="#0d1117"/>
<rect width="{width}" height="30" rx="10" fill="#161b22"/><rect y="20" width="{width}" height="10" fill="#161b22"/>
<circle cx="18" cy="15" r="6" fill="#ff5f57"/><circle cx="38" cy="15" r="6" fill="#febc2e"/><circle cx="58" cy="15" r="6" fill="#28c840"/>
<text x="{width / 2:.0f}" y="19" text-anchor="middle" class="dim" style="font-size:12px">brokr - CI lab, mosquitto 2.0.15 (deliberately misconfigured)</text>
<g clip-path="url(#typed)"><text x="{PAD_X}" y="{TOP}"><tspan fill="#3fb950">$ </tspan>{html.escape(cmd)}</text></g>
{chr(10).join(body)}
</svg>
"""
    with open(dst, "w", encoding="utf-8", newline="\n") as f:
        f.write(svg)
    print(f"{dst}: {width}x{height}, {len(out)} lines, {total:.1f}s loop")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
