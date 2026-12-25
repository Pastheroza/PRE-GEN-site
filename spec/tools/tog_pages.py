#!/usr/bin/env python3
"""Build the ToG-L pages of pregen.org (1.0 and 2.0) from their sources, so each page shows exactly the fixed text.

    tog/1.0/legal-code.txt  the legal code: the lines between "Legal code begins" and "Legal code ends", those lines
                            and the blank lines next to them excluded, UTF-8, NFC, one LF per line, no trailing space,
                            no blank last line, the bracketed places as written. Its SHA-256 is the licence's hash.
    tog/1.0/deed.md         the deed (a plain-language summary; not hashed, not the licence)

    python3 -I spec/tools/tog_pages.py      writes tog/1.0/index.html (/tog/1.0) and tog/1.0/deed.html (/tog/1.0/deed)
    python3 -I spec/tools/tog_pages.py --from DIR   first re-extracts both sources from DIR/ToG-1.0-legal-code.md
                                            (by the recipe printed at its top) and DIR/ToG-1.0-deed.md ([hash] filled,
                                            labelled ToG-L 1.0)

ToG-L 1.0, Terms of Generation Licence, Version 1.0, November 2026: one common text for every person and company; each holder adds its own
appendices after it.
spec/tools/test_tog_pages.py checks the committed pages are what this prints and that the text keeps its form.
"""
import hashlib
import html
import re
import sys
import textwrap
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIR = ROOT / "tog" / "1.0"
URL = "https://www.pregen.org/tog/1.0"
LABEL = "ToG-L 1.0"     # every page and card that cites the text says which text it is


def extract(src: Path):
    """The sources as written -> tog/1.0/legal-code.txt and tog/1.0/deed.md. The hashed part: the lines between the
    whole lines `Legal code begins` and `Legal code ends`, those two and the blank line next to each excluded."""
    lines = (src / "ToG-1.0-legal-code.md").read_text(encoding="utf-8").split("\n")
    i, j = lines.index("Legal code begins"), lines.index("Legal code ends")
    assert lines[i + 1] == "" and lines[j - 1] == "", "a blank line next to each marker"
    (DIR / "legal-code.txt").write_bytes(("\n".join(lines[i + 2:j - 1]) + "\n").encode("utf-8"))
    deed = (src / "ToG-1.0-deed.md").read_text(encoding="utf-8")
    assert deed.count("Legal code: ToG-L-1.0, sha256 [hash],") == 1, "the deed names the legal code's hash once"
    # The line names the text it is the hash of.
    (DIR / "deed.md").write_text(deed.replace("ToG-L-1.0, sha256 [hash],", f"{LABEL}, sha256 {sha256()},"), encoding="utf-8")


def legal_text() -> str:
    """The fixed text, refused if it is not in the hashed form (§ docstring)."""
    t = (DIR / "legal-code.txt").read_bytes().decode("utf-8")
    lines = t.split("\n")
    assert t.endswith("\n") and lines[-2] != "" and lines[0] != "", "no blank first or last line, LF-terminated"
    assert unicodedata.normalize("NFC", t) == t and "\r" not in t, "NFC, LF only"
    assert not any(line != line.rstrip(" \t") for line in lines), "no trailing spaces or tabs"
    return t


def sha256() -> str:
    return hashlib.sha256(legal_text().encode("utf-8")).hexdigest()


def inline(s: str) -> str:
    s = html.escape(s, quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    return re.sub(r"(?<![*\w])\*([^*]+)\*(?![*\w])", r"<em>\1</em>", s)


def slug(heading: str) -> str:
    m = re.match(r"(?:(Part|Section) )?(\d+)[. ]", heading)       # "Section 2. …" or "2. Statements." -> section-2
    return f"{(m[1] or 'Section').lower()}-{m[2]}" if m else re.sub(r"[^a-z0-9]+", "-", heading.lower()).strip("-")


def markdown(text: str) -> str:
    """The Markdown the two sources use, and nothing else: a block of another shape is refused, never guessed."""
    out = []
    for block in re.split(r"\n\s*\n", text.strip("\n")):
        lines = block.split("\n")
        if len(lines) == 1 and (m := re.match(r"(#{1,3}) (.+)", lines[0])):
            n = len(m[1]) + (1 if len(m[1]) == 1 else 0)          # the page has its own h1
            out.append(f'<h{n} id="{slug(m[2])}">{inline(m[2])}</h{n}>')
        elif all(re.match(r"\d+\. ", ln) for ln in lines):
            assert [int(ln.split(".")[0]) for ln in lines] == list(range(1, len(lines) + 1)), block
            out.append("<ol>\n" + "\n".join(f"<li>{inline(ln.split('. ', 1)[1])}</li>" for ln in lines) + "\n</ol>")
        elif all(ln.startswith("- ") for ln in lines):
            out.append("<ul>\n" + "\n".join(f"<li>{inline(ln[2:])}</li>" for ln in lines) + "\n</ul>")
        elif all(ln.startswith(">") for ln in lines):
            paras = "\n".join(ln[1:].lstrip() for ln in lines).split("\n\n")
            out.append("<blockquote>\n" + "\n".join(f"<p>{inline(p)}</p>" for p in paras) + "\n</blockquote>")
        elif all(ln.startswith("|") for ln in lines):
            cells = [[c.strip() for c in ln.strip("|").split("|")] for ln in lines]
            assert all(re.fullmatch(r"-+", c) for c in cells[1]), block
            row = lambda tag, r: "<tr>" + "".join(f"<{tag}>{inline(c)}</{tag}>" for c in r) + "</tr>"  # noqa: E731
            out.append('<div class="table"><table>\n<thead>' + row("th", cells[0]) + "</thead>\n<tbody>\n"
                       + "\n".join(row("td", r) for r in cells[2:]) + "\n</tbody></table></div>")
        else:
            assert len(lines) == 1 and not re.match(r"[#>|]|[-*+] |\d+\. ", lines[0]), block
            out.append(f"<p>{inline(lines[0])}</p>")
    return "\n".join(out)


# The site's header and footer are taken from 404.html, so that they are written once.
_SKIP, _REST = re.search(r'(<a class="skip".*?</header>\n).*?(<nav class="ask-bar".*)', (ROOT / "404.html").read_text(encoding="utf-8"),
                         re.S).groups()
_LICENCE = _SKIP.replace('<a href="/tog">', '<a href="/tog" aria-current="page">')
HEAD = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="{description}">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<meta property="og:image" content="https://www.pregen.org/assets/{card}">
<meta property="og:type" content="website">
<meta property="og:url" content="{url}">
<meta name="twitter:card" content="summary_large_image">
<link rel="canonical" href="{url}">
<link rel="icon" type="image/png" href="/assets/pregen-logo.png">
<link rel="apple-touch-icon" href="/assets/apple-touch-icon.png">
<link rel="stylesheet" href="/styles.css">
<link rel="stylesheet" href="/tog.css">
<script src="/theme.js"></script>
<script src="/site.js" defer></script>
</head>
<body>
""" + _LICENCE + """<main id="main"><div class="wrap tl-wrap">
"""
FOOT = "</div></main>\n" + _REST
# Above every page of 1.0; the text of 1.0 itself is never touched.
EARLIER = ('<p class="note">'
           "<strong>Earlier version.</strong> Statements that cite ToG-L 1.0 stay valid under it. Registration for PRE-GEN "
           'checks still uses it. The current licence is <a href="/tog">ToG-L 2.0</a>.</p>\n')


def hash_block(h: str) -> str:
    return (f'<p class="tl-hash mono">{LABEL} · SHA-256 <span>{h}</span></p>\n'
            '<p class="tl-links"><a href="/tog/1.0/legal-code.txt">The hashed text, plain</a>'
            '<a href="/tog/1.0">Legal code</a><a href="/tog/1.0/deed">Deed</a><a href="/downloads">PDF and examples</a>'
            '<a href="/register">Register for PRE-GEN checks</a></p>')


def legal_page() -> str:
    h = sha256()
    return (HEAD.format(title="ToG-L 1.0 legal code (Terms of Generation Licence) — PRE-GEN", url=URL, card="og-tog.png",
                        description="Terms of Generation Licence 1.0, ToG-L 1.0: one common licence text for a person's likeness "
                                    "and voice and for what a person or a company owns, identical for everyone, fixed by "
                                    "its SHA-256.")
            + EARLIER + '<p class="tl-kicker mono">TERMS OF GENERATION · LEGAL CODE · ToG-L 1.0</p>\n'
            + "<h1>Terms of Generation Licence 1.0</h1>\n"
            + '<p class="tl-lede">One common text, the same for every person and company. Each holder adds its own '
              "pages after it: its ToG code, its rules, its deals.</p>\n"
            + hash_block(h) + "\n"
            + '<article class="tl-text" id="legal-code">\n' + markdown(legal_text()) + "\n</article>\n" + FOOT)


def deed_page() -> str:
    h = sha256()
    src = (DIR / "deed.md").read_text(encoding="utf-8")
    title, body = src.split("\n", 1)
    assert title == "# ToG-L 1.0 deed" and "[hash]" not in body.split("\n")[-2], "the deed names the hash, filled in"
    return (HEAD.format(title="ToG-L 1.0 in plain words — PRE-GEN", url=URL + "/deed", card="og-tog.png",
                        description="Terms of Generation Licence 1.0 (ToG-L 1.0) in plain words: a summary of the legal code, not "
                                    "the licence.")
            + EARLIER + '<p class="tl-kicker mono">TERMS OF GENERATION · DEED · ToG-L 1.0</p>\n'
            + "<h1>ToG-L 1.0 deed</h1>\n" + hash_block(h) + "\n"
            + '<article class="tl-text">\n' + markdown(body) + "\n</article>\n" + FOOT)


# ---- ToG-L 2.0: tog/2.0/ToG-L-2.0.md is the source; /tog (the current licence), /tog/2.0 (this version, for good) and
# the plain text are built from it. tog/files/ToG-L-2.0.pdf is printed from the same source.
DIR2 = ROOT / "tog" / "2.0"


def source2() -> str:
    return (DIR2 / "ToG-L-2.0.md").read_text(encoding="utf-8")


def text2() -> str:
    """The plain text: the words of the source, without the Markdown signs, at most 78 characters a line."""
    out = []
    for block in re.split(r"\n\s*\n", re.sub(r"\*+", "", source2()).strip()):
        lines = block.split("\n")
        if block.startswith("|"):
            rows = [[c.strip() for c in ln.strip("|").split("|")] for ln in lines[2:]]
            out += [textwrap.fill(f"{a}:  {b}", 78, subsequent_indent="    ", break_on_hyphens=False) for a, b in rows]
        else:
            out += ["\n".join(textwrap.fill(ln, 78, subsequent_indent=re.match(r"\d+\. |", ln)[0] and "   ",
                                            break_on_hyphens=False, break_long_words=False) for ln in lines)
                    if not block.startswith("#") else block.lstrip("# ")]
    return "\n\n".join(out) + "\n"


def licence2() -> str:
    head, rest = source2().split("\n**This licence is my answer", 1)
    curly = lambda t: re.sub(r'"([^"\n]*)"', "\u201c\\1\u201d", t).replace("'", "\u2019")  # noqa: E731
    body = markdown(curly("**This licence is my answer" + rest))
    body = re.sub(r'<h2 id="[^"]*">(\d+)\. ', r'<h2 id="section-\1">\1. ', body)                     # and #section-8 a section
    body = re.sub(r"<p>(\d+\.\d+) ", r'<p class="tl-n" id="\1"><span>\1</span> ', body)       # /tog/2.0#2.8 is a clause
    body = body.replace("<p>END OF TERMS", '<p class="tl-end">END OF TERMS').replace("<p>Written by", '<p class="tl-end">Written by')
    return '<header class="tl-head">\n' + markdown(head) + "\n</header>\n" + body


def page2() -> str:
    return (HEAD.format(title="ToG-L 2.0: Terms of Generation Licence", url="https://www.pregen.org/tog", card="og-tog-2.png",
                        description="The full text of ToG-L 2.0. One licence for people and companies: yes, ask or no to "
                                    "each use of what is theirs.")
            .replace("</head>", '<script type="application/ld+json">{"@context": "https://schema.org", "@type": "CreativeWork", '
                     '"name": "Terms of Generation Licence, Version 2.0", "alternateName": ["ToG-L 2.0", "ToG-L-2.0"], '
                     '"version": "2.0", "url": "https://www.pregen.org/tog/2.0", "inLanguage": "en", "author": {"@type": "Person", '
                     '"name": "Valerii Egorov"}}</script>\n</head>')
            + "<h1>Terms of Generation Licence</h1>\n"
            '<p class="lede">Version 2.0. Four pages of terms, the same text for everyone. Your own terms stand on a separate page, '
            "never in this text.</p>\n"
            '<p>ToG stands for Terms of Generation: this licence, and the one line that gives your answer.</p>\n'
            '<p class="actions"><a class="btn primary" href="/tog/create">Create your ToG</a>'
            '<a class="btn" href="/tog/files/ToG-L-2.0.pdf">PDF</a><a class="btn" href="/tog/2.0/ToG-L-2.0.txt">Plain text</a>'
            '<a class="btn" href="/downloads#how-to-check">Check that your copy is exact</a></p>\n'
            '<div class="note tl-before"><p><strong>Before you release under a "yes".</strong> The licence asks for a ToG Record '
            'first <a href="#section-3">(section 3)</a>. No registry keeps ToG Records yet, so a public "yes" is not open for releases '
            'today. "No" and "ask" work now. When an owner says yes to someone who asked, the two can agree in writing that no '
            'record is needed <a href="#2.8">(2.8)</a>.</p></div>\n'
            '<p class="meta"><strong>Version.</strong> Corrected on 24 December 2026. Private use without AI is free <a href="#2.4">(2.4)</a>, '
            'release is defined <a href="#3.3">(3.3)</a>, the line says whether selling is allowed, and whoever is only in a work, such as '
            'a passer-by, need not be named <a href="#5.1">(5.1)</a>. Smaller corrections stand in sections 1, 3, 4, 5, 6, 8 and 9. '
            '<a href="/tog/files/history/ToG-L-2.0-2026-12-23.txt">The text of 23 December</a> is kept, '
            'and work made under it stays under it <a href="#10.5">(10.5)</a>. Any later change gets a new number. Earlier version: '
            '<a href="/tog/1.0">ToG-L 1.0</a>.</p>\n'
            '<h2>Contents</h2>\n<ol class="lic-toc">\n' + "\n".join(f'<li><a href="#section-{n}">{t}</a></li>' for n, t in
                re.findall(r'<h2 id="section-(\d+)">\d+\. (.*?)</h2>', licence2())) + "\n</ol>\n"
            '<h2>Apply it</h2>\n<ul class="lic-apply">\n'
            '<li><a href="/tog/create">Create your ToG</a><span>Owners: a person or a company</span></li>\n'
            '<li><a href="/connect">Connect your AI</a><span>AI services</span></li>\n'
            '<li><a href="#3.6">Section 3.6</a><span>Services and platforms that checked the answer</span></li>\n'
            '<li><a href="/record">ToG Record</a><span>Whoever releases a work under a "yes"</span></li>\n</ul>\n'
            '<article class="tl-text tl-doc" id="licence">\n' + licence2() + "\n</article>\n" + FOOT)


def main():
    if sys.argv[1:2] == ["--from"]:
        extract(Path(sys.argv[2]))
    (DIR / "index.html").write_text(legal_page(), encoding="utf-8")
    (DIR / "deed.html").write_text(deed_page(), encoding="utf-8")
    (DIR2 / "ToG-L-2.0.txt").write_text(text2(), encoding="utf-8")
    for f in (ROOT / "tog.html", DIR2 / "index.html"):
        f.write_text(page2(), encoding="utf-8")
    print(sha256())


if __name__ == "__main__":
    sys.exit(main())
