#!/usr/bin/env python3
"""Build the Word guides from their Markdown sources.

Sources:  how-to-use/src/guide-en.md, guide-ar.md   (pictures in images/)
Output:   the files named in DOCS below

    pip install python-docx
    python3 scripts/build_guides.py            # build everything

To rename the product, change NAME below and build again. {{NAME}} is the
product name and {{CMD}} the command, everywhere in the sources.

The sources use a small part of Markdown: headings, paragraphs, "-" and "1."
lists, tables, ``` code, "> " notes, pictures, **bold** and `code`.
A source that starts with <div dir="rtl"> is Arabic: it runs right to left, and
Latin words, numbers and code in it run left to right.
"""
import pathlib
import re
import sys

from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.image.image import Image
from docx.opc.constants import RELATIONSHIP_TYPE
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Emu, Pt, RGBColor

NAME = "DalilDNS"
CMD = "dnsrel"

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = {
    "how-to-use": {"DalilDNS-guide-en.docx": "guide-en.md", "DalilDNS-guide-ar.docx": "guide-ar.md"},
}
FONT, MONO = "Arial", "Courier New"
DARK, ACCENT, GREY = "17324D", "0B6E75", "5B6770"
TEXT_WIDTH_CM = 16.5

# A left-to-right stretch: ASCII tokens that hold a letter or digit, joined by
# single spaces ("GitHub Actions", "v0.9.0-rc1", "#18", "54/56").
TOKEN = r"[#~$@/\-.]*[A-Za-z0-9](?:[!-~–→]*[A-Za-z0-9/%+*_])?"
LTR = re.compile(rf"{TOKEN}(?: (?:[=+&|/-] )?{TOKEN})*")
LRM = "\u200e"
RTL = True  # direction of the document being built
INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+`|\[[^\]]+\]\(https?://[^)]+\))")


def el(tag, **attrs):
    e = OxmlElement(tag)
    for k, v in attrs.items():
        e.set(qn("w:" + k), str(v))
    return e


def add_run(p, text, rtl, bold=False, mono=False, color=None, size=None):
    if not rtl and not size and re.search(r"[A-Za-z]|^\W|\W$", text):
        # A left-to-right mark keeps "10." or "2001:db8::20" in order in every
        # editor. Commands start and end with letters, so they paste cleanly.
        text = ("" if text[0].isalpha() else LRM) + text + ("" if text[-1].isalpha() else LRM)
    r = p.add_run(text)
    pr = r._r.get_or_add_rPr()
    if mono:
        pr.append(el("w:rFonts", ascii=MONO, hAnsi=MONO, cs=MONO))
    if bold:
        pr.append(el("w:b"))
        pr.append(el("w:bCs"))
    if mono:
        pr.append(el("w:noProof"))
    if color:
        pr.append(el("w:color", val=color))
    if size:
        pr.append(el("w:sz", val=int(size * 2)))
        pr.append(el("w:szCs", val=int(size * 2)))
    if mono and not size:
        pr.append(el("w:shd", val="clear", color="auto", fill="EEF2F4"))
    if rtl:
        pr.append(el("w:rtl"))
    return r


def add_mixed(p, text, **fmt):
    """Split text into right-to-left Arabic and left-to-right Latin runs."""
    if not RTL:
        r = add_run(p, text, False, **fmt)
        r.text = text  # no direction marks needed
        return
    pos = 0
    for m in LTR.finditer(text):
        if m.start() > pos:
            add_run(p, text[pos:m.start()], True, **fmt)
        add_run(p, m.group(), False, **fmt)
        pos = m.end()
    if pos < len(text):
        add_run(p, text[pos:], True, **fmt)


def add_inline(p, text, **fmt):
    for part in INLINE.split(text):
        if part.startswith("**") and len(part) > 4:
            add_mixed(p, part[2:-2], **{**fmt, "bold": True})
        elif part.startswith("`") and len(part) > 2:
            add_run(p, part[1:-1], False, mono=True)
        elif m := re.fullmatch(r"\[(.+)\]\((https?://.+)\)", part):
            link(p, m.group(1), url=m.group(2))
        elif part:
            add_mixed(p, part, **fmt)


def bidi(p):
    ppr = p._p.get_or_add_pPr()
    if RTL and ppr.find(qn("w:bidi")) is None:
        # Schema order: bidi comes before spacing, ind, jc and rPr.
        b = el("w:bidi")
        later = [c for c in ppr if c.tag in {qn("w:" + t) for t in (
            "adjustRightInd", "snapToGrid", "spacing", "ind", "contextualSpacing",
            "jc", "outlineLvl", "rPr", "sectPr")}]
        later[0].addprevious(b) if later else ppr.append(b)
    return p


def style(doc, name, size, color=None, bold=False, before=0, after=6, base=None, keep=False, line=None):
    try:
        s = doc.styles[name]
    except KeyError:
        s = doc.styles.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
        s.base_style = doc.styles[base or "Normal"]
    f = s.font
    f.size, f.bold, f.italic = Pt(size), bold, False
    if color:
        f.color.rgb = RGBColor.from_string(color)
    pr = s.element.get_or_add_rPr()
    old = pr.find(qn("w:rFonts"))
    if old is not None:
        pr.remove(old)
    pr.insert(0, el("w:rFonts", ascii=FONT, hAnsi=FONT, cs=FONT, eastAsia=FONT))
    for t in ("w:bCs", "w:szCs", "w:lang"):
        old = pr.find(qn(t))
        if old is not None:
            pr.remove(old)
    b, sz = pr.find(qn("w:b")), pr.find(qn("w:sz"))
    if bold and b is not None:
        b.addnext(el("w:bCs"))
    sz.addnext(el("w:szCs", val=int(size * 2)))
    pr.append(el("w:lang", val="en-US", bidi="ar-EG"))
    pf = s.paragraph_format
    pf.space_before, pf.space_after, pf.keep_with_next = Pt(before), Pt(after), keep
    if line:
        pf.line_spacing = line
    return s


class Numbering:
    """Own bullet and number lists; every numbered list restarts at 1."""

    def __init__(self, doc):
        self.root = doc.part.numbering_part.element
        for c in list(self.root):
            self.root.remove(c)
        for aid, fmt, text in ((1, "bullet", "•"), (2, "decimal", "%1.")):
            a = el("w:abstractNum", abstractNumId=aid)
            a.append(el("w:multiLevelType", val="singleLevel"))
            lvl = el("w:lvl", ilvl=0)
            for t, v in (("start", 1), ("numFmt", fmt), ("lvlText", text), ("lvlJc", "left")):
                lvl.append(el("w:" + t, val=v))
            ppr = el("w:pPr")
            ppr.append(el("w:ind", left=560, hanging=380))
            lvl.append(ppr)
            rpr = el("w:rPr")
            rpr.append(el("w:rFonts", ascii=FONT, hAnsi=FONT, cs=FONT))
            rpr.append(el("w:b"))
            rpr.append(el("w:color", val=ACCENT))
            lvl.append(rpr)
            a.append(lvl)
            self.root.append(a)
        self.next = 1
        self.bullet = self.new(1)

    def new(self, abstract=2):
        n = el("w:num", numId=self.next)
        n.append(el("w:abstractNumId", val=abstract))
        if abstract == 2:
            o = el("w:lvlOverride", ilvl=0)
            o.append(el("w:startOverride", val=1))
            n.append(o)
        self.root.append(n)
        self.next += 1
        return self.next - 1

    @staticmethod
    def apply(p, num):
        ppr = p._p.get_or_add_pPr()
        n = el("w:numPr")
        n.append(el("w:ilvl", val=0))
        n.append(el("w:numId", val=num))
        b = ppr.find(qn("w:bidi"))
        b.addprevious(n) if b is not None else ppr.append(n)


def shade(cell, fill):
    cell._tc.get_or_add_tcPr().append(el("w:shd", val="clear", color="auto", fill=fill))


def borders(kind, spec):
    b = el("w:" + kind)
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        if side in spec:
            sz, color = spec[side]
            b.append(el("w:" + side, val="single" if sz else "nil", sz=sz, space=0, color=color))
    return b


def table(doc, rows):
    cols = len(rows[0])
    t = doc.add_table(rows=0, cols=cols)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    pr = t._tbl.tblPr
    if RTL:
        pr.find(qn("w:tblStyle")).addnext(el("w:bidiVisual")) if pr.find(qn("w:tblStyle")) is not None else pr.insert(0, el("w:bidiVisual"))
    line = (4, "C9D3D9")
    look = pr.find(qn("w:tblLook"))
    b = borders("tblBorders", {k: line for k in ("top", "left", "bottom", "right", "insideH", "insideV")})
    mar = el("w:tblCellMar")
    for side, w in (("top", 50), ("left", 90), ("bottom", 50), ("right", 90)):
        mar.append(el("w:" + side, w=w, type="dxa"))
    lay = pr.find(qn("w:tblLayout"))
    anchor = lay if lay is not None else look
    anchor.addprevious(b)
    anchor.addnext(mar) if anchor is lay else anchor.addprevious(mar)
    # Every column fits its longest word; the rest is shared by text length.
    plain = [[re.sub(r"[*`]", "", c) for c in r] for r in rows]
    least = [max(max(len(w) * (0.25 if w.isupper() or r is plain[0] else 0.2) for r in plain for w in r[i].split() or [""]) + 0.45, 1.5)
             for i in range(cols)]
    want = [min(max(len(r[i]) for r in plain) * 0.19 + 0.45, 11) for i in range(cols)]
    extra = [max(w - m, 0.05) for w, m in zip(want, least)]
    spare = max(TEXT_WIDTH_CM - sum(least), 0)
    widths = [m + spare * e / sum(extra) for m, e in zip(least, extra)]
    widths = [TEXT_WIDTH_CM * w / sum(widths) for w in widths]
    for grid, w in zip(t._tbl.tblGrid.findall(qn("w:gridCol")), widths):
        grid.set(qn("w:w"), str(int(w * 567)))
    for ri, r in enumerate(rows):
        row = t.add_row()
        trpr = row._tr.get_or_add_trPr()
        trpr.append(el("w:cantSplit"))
        if ri == 0:
            trpr.append(el("w:tblHeader"))
        for i, c in enumerate(r):
            cell = row.cells[i]
            cell.width = Cm(widths[i])
            p = bidi(cell.paragraphs[0])
            p.style = doc.styles["Cell"]
            if ri == 0:
                shade(cell, DARK)
                p.paragraph_format.keep_with_next = True  # the header never stays alone
                add_mixed(p, re.sub(r"[*`]", "", c), bold=True, color="FFFFFF")
            else:
                if ri % 2 == 0:
                    shade(cell, "F5F8F9")
                add_inline(p, c)
    doc.add_paragraph(style="Gap")


def box(doc, lines, fill, bar, code=False):
    """A one-cell table: a coloured note, or a left-to-right code block."""
    t = doc.add_table(rows=1, cols=1)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    if RTL and not code:
        t._tbl.tblPr.insert(1, el("w:bidiVisual"))
    t.rows[0]._tr.get_or_add_trPr().append(el("w:cantSplit"))
    cell = t.rows[0].cells[0]
    cell.width = Cm(TEXT_WIDTH_CM)
    t._tbl.tblGrid.find(qn("w:gridCol")).set(qn("w:w"), str(int(TEXT_WIDTH_CM * 567)))
    # In a right-to-left table Word calls the right-hand side "left".
    if bar:
        cell._tc.get_or_add_tcPr().append(borders("tcBorders", {"left": (24, bar)}))
    shade(cell, fill)
    for i, line in enumerate(lines):
        p = cell.paragraphs[0] if i == 0 else cell.add_paragraph()
        if code:
            p.style = doc.styles["CodeBlock"]
            add_run(p, line or " ", False, mono=True, size=9)
        else:
            p.style = doc.styles["Cell"]
            add_inline(bidi(p), line)
    doc.add_paragraph(style="Gap")


def field(p, code):
    for kind in ("begin", None, "end"):
        r = p.add_run()
        if kind:
            r._r.append(el("w:fldChar", fldCharType=kind))
        else:
            i = el("w:instrText")
            i.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
            i.text = code
            r._r.append(i)


def link(p, text, anchor=None, url=None):
    """A link to a heading of this document, or to a web page."""
    h = el("w:hyperlink", history=1)
    if anchor:
        h.set(qn("w:anchor"), anchor)
    else:
        h.set(qn("r:id"), p.part.relate_to(url, RELATIONSHIP_TYPE.HYPERLINK, is_external=True))
    tmp = p.add_run()
    before = len(p._p)
    add_mixed(p, text, color=ACCENT)
    for r in list(p._p)[before:]:
        h.append(r)
    p._p.remove(tmp._r)
    p._p.append(h)


def read(srcs):
    """The lines of one guide, or of a book: its first file is the title page
    text, and every later file becomes a chapter one heading level lower."""
    lines, folder = [], srcs[0].parent
    for n, src in enumerate(srcs):
        text = src.read_text(encoding="utf-8").replace("{{NAME}}", NAME).replace("{{CMD}}", CMD)
        code = False
        for ln in text.splitlines():
            code ^= ln.startswith("```")
            if re.fullmatch(r"</?div[^>]*>", ln.strip()):
                continue
            if n and ln.strip() == "[[contents]]":
                continue
            if n and not code and ln.startswith("# "):
                ln = f"# الباب {n}: {ln[2:]}"
            lines.append("#" + ln if n and not code and re.match(r"#+ ", ln) else ln)
    return lines, folder


def build(srcs, out):
    global RTL
    RTL = '<div dir="rtl">' in srcs[0].read_text(encoding="utf-8")
    lines, folder = read(srcs)
    title = next(ln[2:] for ln in lines if ln.startswith("# "))
    book = len(srcs) > 1

    doc = Document()
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21), Cm(29.7)
    sec.left_margin = sec.right_margin = Cm(2.25)
    sec.top_margin, sec.bottom_margin = Cm(2.2), Cm(2)
    if RTL:
        sec._sectPr.append(el("w:bidi"))
    doc.core_properties.title = re.sub(r"[*`]", "", title)
    doc.core_properties.author = NAME
    doc.core_properties.comments = ""

    style(doc, "Normal", 11.5, after=7, line=1.25)
    style(doc, "Title", 24, DARK, True, 0, 4)
    old = doc.styles["Title"].element.pPr.find(qn("w:pBdr"))
    if old is not None:
        doc.styles["Title"].element.pPr.remove(old)
    style(doc, "Heading 1", 17, DARK, True, 20, 7, keep=True)
    style(doc, "Heading 2", 13.5, ACCENT, True, 13, 4, keep=True)
    style(doc, "Heading 3", 12, DARK, True, 9, 3, keep=True)
    style(doc, "Cell", 10.5, after=2, line=1.15)
    style(doc, "ListItem", 11.5, after=4, line=1.2)
    style(doc, "Caption", 9.5, GREY, False, 2, 12)
    style(doc, "CodeBlock", 9, after=0, line=1.05)
    style(doc, "Gap", 5, after=2)
    style(doc, "Contents", 11.5, after=3)
    num = Numbering(doc)

    hp = bidi(sec.header.paragraphs[0])
    add_mixed(hp, re.sub(r"[*`]", "", title), color=GREY, size=9)
    fp = bidi(sec.footer.paragraphs[0])
    add_run(fp, "صفحة " if RTL else "Page ", RTL, color=GREY, size=9)
    field(fp, "PAGE")

    heads = [ln.split(" ", 1) for ln in lines if ln.startswith("## ") or book and ln.startswith("### ")]
    hi, i, current = 0, 0, None
    while i < len(lines):
        ln = lines[i]
        s = ln.strip()
        if not s:
            i += 1
            continue
        numbered = re.match(r"(\d+)\. (.+)", s)
        if s.startswith("```"):
            code = []
            i += 1
            while not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            box(doc, code, "F0F3F5", None, code=True)
        elif s.startswith("# "):
            add_inline(bidi(doc.add_paragraph(style="Title")), s[2:])
        elif s.startswith("#### "):
            add_mixed(bidi(doc.add_paragraph(style="Heading 3")), s[5:])
        elif s.startswith("## ") or book and s.startswith("### "):
            p = bidi(doc.add_paragraph(style="Heading 1" if s.startswith("## ") else "Heading 2"))
            if book and s.startswith("## "):
                p.paragraph_format.page_break_before = True
            hi += 1
            p._p.append(el("w:bookmarkStart", id=hi, name=f"h{hi}"))
            add_mixed(p, s.split(" ", 1)[1])
            p._p.append(el("w:bookmarkEnd", id=hi))
        elif s.startswith("### "):
            add_mixed(bidi(doc.add_paragraph(style="Heading 2")), s[4:])
        elif s == "[[contents]]":
            add_mixed(bidi(doc.add_paragraph(style="Heading 2")), "المحتويات (دوس على أي سطر)" if RTL else "Contents (click a line)")
            for n, (level, h) in enumerate(heads, 1):
                p = bidi(doc.add_paragraph(style="Contents"))
                if level == "###":
                    p.paragraph_format.left_indent = Cm(0.8)
                    p.paragraph_format.space_after = Pt(1)
                elif book:
                    p.paragraph_format.space_before = Pt(7)
                link(p, h, f"h{n}")
        elif s.startswith("!["):
            cap, pic = re.fullmatch(r"!\[(.*)\]\((.+)\)", s).groups()
            p = doc.add_paragraph()
            p.alignment = 1
            p.paragraph_format.keep_with_next = True
            p.paragraph_format.space_after = Pt(2)
            file = str((folder / pic).resolve())
            shape = p.add_run().add_picture(file, width=Cm(TEXT_WIDTH_CM))
            natural = Emu(int(Image.from_file(file).px_width / 144 * 914400)) if re.search(r"/(en|ar)-", pic) else shape.width
            if natural < shape.width:  # a small part of the page stays small
                shape.height = Emu(int(shape.height * natural / shape.width))
                shape.width = natural
            if shape.height > Cm(13.5):
                shape.width = Emu(int(shape.width * Cm(13.5) / shape.height))
                shape.height = Cm(13.5)
            shape._inline.docPr.set("descr", cap)
            c = bidi(doc.add_paragraph(style="Caption"))
            c.alignment = 1
            add_mixed(c, cap)
        elif s.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", lines[i].strip()[1:-1])]
                if not all(re.fullmatch(r":?-+:?", c) for c in cells):
                    rows.append(cells)
                i += 1
            assert len({len(r) for r in rows}) == 1, (out, rows[0])
            table(doc, rows)
            continue
        elif s.startswith("> "):
            note = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                if t := lines[i].strip()[1:].strip():
                    note.append(t)
                i += 1
            box(doc, note, "E8F4F4", ACCENT)
            continue
        elif s.startswith("- "):
            p = bidi(doc.add_paragraph(style="ListItem"))
            num.apply(p, num.bullet)
            add_inline(p, s[2:])
        elif numbered:
            if current is None or numbered.group(1) == "1":  # else: goes on after a code block
                current = num.new()
            p = bidi(doc.add_paragraph(style="ListItem"))
            num.apply(p, current)
            add_inline(p, numbered.group(2))
        else:
            add_inline(bidi(doc.add_paragraph()), s)
        i += 1
    doc.settings.element.find(qn("w:zoom")).set(qn("w:percent"), "100")
    for root in (doc.element, doc.styles.element, doc.part.numbering_part.element, sec.header._element, sec.footer._element):
        fix_order(root)
    doc.save(out)


# Word insists on the child order of the OOXML schema.
ORDER = {
    "rPr": "rStyle rFonts b bCs i iCs caps strike noProof color spacing kern sz szCs u shd rtl cs lang",
    "pPr": "pStyle keepNext keepLines pageBreakBefore widowControl numPr pBdr shd tabs bidi spacing ind "
           "contextualSpacing jc outlineLvl rPr sectPr",
    "tblPr": "tblStyle tblpPr bidiVisual tblW jc tblInd tblBorders shd tblLayout tblCellMar tblLook",
    "tcPr": "tcW gridSpan vMerge tcBorders shd tcMar vAlign",
    "sectPr": "headerReference footerReference footnotePr type pgSz pgMar pgNumType cols titlePg bidi rtlGutter docGrid",
}


def fix_order(root):
    for name, order in ORDER.items():
        rank = {qn("w:" + t): i for i, t in enumerate(order.split())}
        for e in root.iter(qn("w:" + name)):
            if all(c.tag in rank for c in e):
                e[:] = sorted(e, key=lambda c: rank[c.tag])


def main():
    for name in sys.argv[1:] or DOCS:
        for out, pattern in DOCS[name].items():
            build(sorted((ROOT / name / "src").glob(pattern)), ROOT / name / out)
            print(f"{name}/{out}")


if __name__ == "__main__":
    main()
