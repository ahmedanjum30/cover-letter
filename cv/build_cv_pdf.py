"""Builds the CV PDF with headless Chrome from the text of the latest .docx, so page breaks
are controlled by CSS (no job, project or section ever splits across pages).

Usage: python build_cv_pdf.py <source.docx> <output.pdf>
"""
import html
import re
import sys
import zipfile
from pathlib import Path

from playwright.sync_api import sync_playwright

src, out = sys.argv[1], sys.argv[2]
xml = zipfile.ZipFile(src).read("word/document.xml").decode("utf-8")
L = []
for p in re.findall(r"<w:p[ >].*?</w:p>", xml, re.S):
    t = "".join(re.findall(r"<w:t[^>]*>([^<]*)</w:t>", p)).strip()
    if t:
        L.append(("•" if "<w:numPr>" in p else "") + html.unescape(t))

e = html.escape
SECTIONS = {"PROFESSIONAL EXPERIENCE", "Projects", "Personal Projects", "SKILLS", "EDUCATION", "ADDITIONAL SKILLS"}


def bullets(i):
    items = []
    while i < len(L) and L[i].startswith("•"):
        items.append(f"<li>{e(L[i][1:])}</li>")
        i += 1
    return "<ul>" + "".join(items) + "</ul>", i


def linkify(s):
    parts = []
    for part in s.split(" | "):
        url = part if part.startswith("http") else ("mailto:" + part if "@" in part else "https://" + part)
        parts.append(f'<a href="{e(url)}" style="white-space:nowrap">{e(part)}</a>')
    return " | ".join(parts)


body, i = [], 0
# header: name, address, phone, links, summary
body.append(f'<header><h1>{e(L[0])}</h1><div class="contact">{e(L[1])}<br>{e(L[2])}<br>{linkify(L[3])}</div></header>')
body.append(f'<p class="summary">{e(L[4])}</p>')
i = 5
section = None
while i < len(L):
    line = L[i]
    if line in SECTIONS:
        section = line
        # the heading travels with the first entry of its section
        body.append(f'<section><h2>{e(line.upper() if line != "Personal Projects" and line != "Projects" else line.upper())}</h2>')
        i += 1
        continue
    if section == "PROFESSIONAL EXPERIENCE":
        title, org, loc, dates = L[i:i + 4]
        ul, i = bullets(i + 4)
        body.append(f'<div class="entry"><div class="row"><b>{e(title)}</b><b>{e(loc)}</b></div>'
                    f'<div class="row sub"><span>{e(org)}</span><i>{e(dates)}</i></div>{ul}</div>')
    elif section in ("Projects", "Personal Projects"):
        name, role = L[i:i + 2]
        ul, i = bullets(i + 2)
        body.append(f'<div class="entry"><div class="ptitle">{e(name)}</div><div class="sub">{e(role)}</div>{ul}</div>')
    elif section == "SKILLS":
        label, items = L[i:i + 2]
        i += 2
        body.append(f'<div class="entry skill"><b>{e(label)}</b><div>{e(items)}</div></div>')
    elif section == "EDUCATION":
        school, degree, loc, date = L[i:i + 4]
        i += 4
        body.append(f'<div class="entry"><div class="row"><b class="caps">{e(school)}</b><b>{e(loc)}</b></div>'
                    f'<div class="row sub"><span>{e(degree)}</span><i>{e(date)}</i></div></div>')
    elif section == "ADDITIONAL SKILLS":
        ul, i = bullets(i)
        body.append(f'<div class="entry">{ul}</div>')
    else:
        raise SystemExit(f"unexpected line {i}: {line}")
    # close the section when the next line starts a new one
    if i >= len(L) or L[i] in SECTIONS:
        body.append("</section>")

page = f"""<!doctype html><html><head><meta charset="utf-8"><title>{e(L[0])} CV</title>
<link href="https://fonts.googleapis.com/css2?family=Source+Serif+4:ital,wght@0,400;0,600;0,700;1,400&family=Open+Sans:wght@600;700&display=swap" rel="stylesheet">
<style>
@page {{ size: Letter; margin: 0.5in 0.45in; }}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ font: 10.3pt/1.42 "Source Serif 4", Georgia, serif; color: #111; }}
a {{ color: inherit; text-decoration: none; }}
header {{ text-align: center; }}
h1 {{ font: 700 25pt/1.1 "Source Serif 4", Georgia, serif; padding-bottom: 4pt; border-bottom: 1.2pt solid #111; }}
.contact {{ font-size: 9.6pt; padding: 4pt 0 5pt; border-bottom: 1.2pt solid #111; }}
.summary {{ font-style: italic; text-align: center; font-size: 9.8pt; margin: 7pt 0 4pt; }}
h2 {{ font: 700 11pt "Open Sans", Arial, sans-serif; border-bottom: 1.2pt solid #111; padding: 10pt 0 3pt; margin-bottom: 6pt;
      break-after: avoid; page-break-after: avoid; }}
.entry {{ break-inside: avoid; page-break-inside: avoid; margin-bottom: 8pt; }}
/* a section heading must never be the last thing on a page: keep it with its first entry */
h2 + .entry {{ break-before: avoid; page-break-before: avoid; }}
.row {{ display: flex; justify-content: space-between; gap: 12pt; }}
.sub {{ font-size: 10pt; }}
.ptitle {{ font: 700 10pt "Open Sans", Arial, sans-serif; }}
.caps {{ text-transform: uppercase; font-size: 9.6pt; }}
ul {{ margin: 2pt 0 0 22pt; }}
li {{ margin: 1.5pt 0; padding-left: 2pt; }}
.skill b {{ font-size: 9.6pt; }}
</style></head><body>{''.join(body)}</body></html>"""

work = Path(out).with_suffix(".html")
work.write_text(page, encoding="utf-8")
with sync_playwright() as pw:
    b = pw.chromium.launch(channel="chrome", headless=True)
    pg = b.new_page()
    pg.goto(work.resolve().as_uri(), wait_until="networkidle")
    pg.pdf(path=out, format="Letter", print_background=True, prefer_css_page_size=True)
    b.close()
work.unlink()
print("wrote", out)
