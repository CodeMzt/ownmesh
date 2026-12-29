"""Build offline previews with system fonts or optional, pinned Noto subsets."""

import argparse
import base64
import hashlib
import html
import re
from io import BytesIO
from pathlib import Path

BASE = Path(__file__).resolve().parent


def b64(data):
    return base64.b64encode(data).decode("ascii")


def source(path):
    return (BASE / path).read_text(encoding="utf-8")


def style(match):
    path = Path(match[1])
    css = source(path)
    if "</style" in css.lower():
        raise ValueError(f"Unexpected closing tag in {path}")
    return f"<style>{css}</style>"


def font_styles(directory, text):
    try:
        from fontTools import subset
        from fontTools.ttLib import TTFont
        from fontTools.varLib.instancer import instantiateVariableFont
    except ImportError as exc:
        raise SystemExit("Install fonttools and brotli to use --fonts. See fonts/SOURCES.md.") from exc

    glyphs = {ord(c) for c in text if ord(c) >= 32} | set(range(32, 127))
    rules = []
    for name, family, weight, expected in (
        ("sans", "Noto UI", "400 600", "a3041811a78c361b1de50f953c805e0244951c21c5bd412f7232ef0d899af0da"),
        ("serif", "Noto Lines", "600", "a296d053443fb478924d9d7ef3b57054ac791acab0b1f48f56e1028478911562"),
    ):
        path = directory / f"{name}-full.ttf"
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise SystemExit(f"Unexpected font digest for {path}")
        font = TTFont(BytesIO(data), recalcTimestamp=False)
        options = subset.Options()
        options.hinting = False
        options.name_IDs = [0, 1, 2, 3, 4, 5, 6, 13, 14, 16, 17]
        cutter = subset.Subsetter(options=options)
        cutter.populate(unicodes=glyphs)
        cutter.subset(font)
        if name == "sans":
            instantiateVariableFont(font, {"wght": (400, 400, 600)}, inplace=True)
        font.flavor = "woff2"
        out = BytesIO()
        font.save(out)
        missing = glyphs - TTFont(out).getBestCmap().keys()
        if missing:
            raise SystemExit(f"Missing glyphs in {name}: {''.join(map(chr, sorted(missing)))}")
        rules.append(
            f"@font-face{{font-family:'{family}';font-weight:{weight};"
            f"src:url(data:font/woff2;base64,{b64(out.getvalue())}) format('woff2');font-display:swap}}"
        )
    return "<style>" + "".join(rules) + "</style>"


def render(fonts=None):
    scripts = []

    def script(match):
        js = source(match[1])
        if "</script" in js.lower():
            raise ValueError(f"Unexpected closing tag in {match[1]}")
        scripts.append("'sha256-" + b64(hashlib.sha256(js.encode()).digest()) + "'")
        return f"<script>{js}</script>"

    page = source("index.html")
    page = re.sub(r'<link rel="stylesheet" href="([^"]+)">', style, page)
    page = re.sub(r'<script src="([^"]+)"></script>', script, page)
    page = page.replace("script-src 'self' file:", "script-src " + " ".join(scripts))
    page = page.replace(" 'self' file:", "")
    if fonts is None:
        return page
    styles = font_styles(fonts, page + source("compare.html"))
    page = page.replace("</head>", styles + "</head>")
    licenses = "\n\n".join(source("fonts/" + name) for name in ("SOURCES.md", "sans-OFL.txt", "serif-OFL.txt"))
    return page.replace("</body>", f'<template id="font-notices">{html.escape(licenses)}</template>\n</body>')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("outputs", type=Path, nargs="+")
    parser.add_argument("--fonts", type=Path, help="Folder with the two verified font sources in fonts/SOURCES.md")
    args = parser.parse_args()
    outputs = [p.resolve() for p in args.outputs]
    if len(outputs) not in (1, 2) or any(p.suffix != ".html" for p in outputs):
        raise SystemExit("Usage: python export.py OwnMesh.html [Compare.html] [--fonts DIR]")
    if len(set(outputs)) != len(outputs) or {BASE / "compare.html", BASE / "index.html"}.intersection(outputs):
        raise SystemExit("Choose distinct output files outside the source templates.")
    page = render(args.fonts)
    outputs[0].write_text(page, encoding="utf-8", newline="\n")
    if len(outputs) == 2:
        comparison = source("compare.html").replace("<!--INSERT-->", html.escape(page))
        outputs[1].write_text(comparison, encoding="utf-8", newline="\n")
