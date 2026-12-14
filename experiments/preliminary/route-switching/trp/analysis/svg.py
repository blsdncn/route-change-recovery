"""Tiny deterministic SVG plotting helpers (standard library only).

Colors are role tokens with light and dark values; text never uses a series color. Lines break
at missing values instead of being connected across gaps.
"""

import math
from xml.sax.saxutils import escape

STYLE = """
.viz{--surface:#fcfcfb;--ink:#0b0b0b;--ink2:#52514e;--grid:#e4e3df;--s1:#2a78d6;--s2:#eb6834;--s3:#1baf7a;
--s4:#6250d6;--muted:#a9a8a2;--good:#0ca30c;--warn:#fab219;--crit:#d03b3b;--span:#2a78d61f;--span2:#eb683422}
@media (prefers-color-scheme: dark){.viz{--surface:#1a1a19;--ink:#f0efec;--ink2:#c3c2b7;--grid:#34332f;
--s1:#3987e5;--s2:#d95926;--s3:#199e70;--s4:#9085e9;--muted:#6f6e68;--span:#3987e533;--span2:#d9592633}}
.viz text{font:11px system-ui,-apple-system,Segoe UI,sans-serif;fill:var(--ink2)}
.viz .title{font-size:13px;font-weight:600;fill:var(--ink)} .viz .bg{fill:var(--surface)}
.viz .grid{stroke:var(--grid);stroke-width:1} .viz .axis{stroke:var(--ink2);stroke-width:1}
.viz .l1{stroke:var(--s1);stroke-width:2;fill:none} .viz .l2{stroke:var(--s2);stroke-width:2;fill:none}
.viz .l3{stroke:var(--s3);stroke-width:2;fill:none} .viz .lmuted{stroke:var(--muted);stroke-width:1;fill:none}
.viz .lref{stroke:var(--ink2);stroke-width:1.5;stroke-dasharray:6 4;fill:none}
.viz .lnom{stroke:var(--muted);stroke-width:1;stroke-dasharray:2 3;fill:none}
.viz .vmark{stroke:var(--ink);stroke-width:1.5} .viz .vmark2{stroke:var(--ink2);stroke-width:1;stroke-dasharray:4 3}
.viz .span{fill:var(--span)} .viz .span2{fill:var(--span2)} .viz .band{fill:var(--grid);opacity:.6}
.viz .f1{fill:var(--s1)} .viz .f2{fill:var(--s2)} .viz .f3{fill:var(--s3)} .viz .f4{fill:var(--s4)}
.viz .fmuted{fill:var(--muted)} .viz .fcrit{fill:var(--crit)} .viz .fwarn{fill:var(--warn)}
.viz .scrit{stroke:var(--crit);stroke-width:2} .viz .sgood{stroke:var(--good);stroke-width:2}
.viz .ring{stroke:var(--surface);stroke-width:2}
"""


def fmt(value):
    if value is None:
        return "n/a"
    if type(value) is float:
        if value != 0 and (abs(value) >= 1e5 or abs(value) < 1e-3):
            return "{:.3g}".format(value)
        return "{:.3f}".format(value).rstrip("0").rstrip(".")
    return str(value)


def nice_ticks(lo, hi, count=6):
    if hi <= lo:
        hi = lo + 1.0
    raw = (hi - lo) / max(1, count)
    mag = 10 ** math.floor(math.log10(raw))
    step = next(m * mag for m in (1, 2, 2.5, 5, 10) if m * mag >= raw)
    first = math.ceil(lo / step - 1e-9) * step
    ticks = []
    t = first
    while t <= hi + 1e-9 * step:
        ticks.append(round(t, 10))
        t += step
    return ticks


class Figure:
    def __init__(self, width, height, title, subtitle=None, desc=None):
        self.width, self.height = width, height
        self.parts = []
        self.title, self.subtitle, self.desc = title, subtitle, desc

    def add(self, markup):
        self.parts.append(markup)

    def text(self, x, y, value, cls=None, anchor="start", size=None):
        style = ' style="font-size:{}px"'.format(size) if size else ""
        self.add('<text x="{:.1f}" y="{:.1f}" text-anchor="{}"{}{}>{}</text>'.format(
            x, y, anchor, ' class="{}"'.format(cls) if cls else "", style, escape(str(value))))

    def render(self):
        head = ['<svg xmlns="http://www.w3.org/2000/svg" class="viz" width="{w}" height="{h}" '
                'viewBox="0 0 {w} {h}" role="img">'.format(w=self.width, h=self.height),
                "<title>{}</title>".format(escape(self.title))]
        if self.desc:
            head.append("<desc>{}</desc>".format(escape(self.desc)))
        head.append("<style>{}</style>".format(STYLE))
        head.append('<rect class="bg" x="0" y="0" width="{}" height="{}"/>'.format(self.width, self.height))
        head.append('<text class="title" x="12" y="20">{}</text>'.format(escape(self.title)))
        if self.subtitle:
            head.append('<text x="12" y="36">{}</text>'.format(escape(self.subtitle)))
        return "\n".join(head + self.parts + ["</svg>"]) + "\n"


class Panel:
    """A rectangular plot area with linear x/y scales inside a Figure."""

    def __init__(self, fig, x, y, w, h, xlim, ylim, xlabel, ylabel, yticks=True):
        self.fig, self.x, self.y, self.w, self.h = fig, x, y, w, h
        self.x0, self.x1 = xlim if xlim[1] > xlim[0] else (xlim[0], xlim[0] + 1.0)
        self.y0, self.y1 = ylim if ylim[1] > ylim[0] else (ylim[0], ylim[0] + 1.0)
        for t in nice_ticks(self.x0, self.x1):
            px = self.px(t)
            fig.add('<line class="grid" x1="{0:.1f}" y1="{1:.1f}" x2="{0:.1f}" y2="{2:.1f}"/>'.format(px, y, y + h))
            fig.text(px, y + h + 14, fmt(float(t)), anchor="middle")
        if yticks:
            for t in nice_ticks(self.y0, self.y1, 4):
                py = self.py(t)
                fig.add('<line class="grid" x1="{0:.1f}" y1="{1:.1f}" x2="{2:.1f}" y2="{1:.1f}"/>'.format(x, py, x + w))
                fig.text(x - 6, py + 4, fmt(float(t)), anchor="end")
        fig.add('<line class="axis" x1="{0}" y1="{1}" x2="{2}" y2="{1}"/>'.format(x, y + h, x + w))
        fig.text(x + w / 2, y + h + 30, xlabel, anchor="middle")
        fig.add('<text x="{0:.1f}" y="{1:.1f}" transform="rotate(-90 {0:.1f} {1:.1f})" text-anchor="middle">{2}'
                '</text>'.format(x - 42, y + h / 2, escape(ylabel)))

    def px(self, v):
        return self.x + (v - self.x0) / (self.x1 - self.x0) * self.w

    def py(self, v):
        return self.y + self.h - (v - self.y0) / (self.y1 - self.y0) * self.h

    def _clip_x(self, v):
        return min(max(v, self.x0), self.x1)

    def line(self, xs, ys, cls, tip=None):
        """Polyline segments; a None y (missing/censored) breaks the line."""
        segment = []
        segments = []
        for xv, yv in zip(xs, ys):
            if yv is None or xv is None or not (self.x0 <= xv <= self.x1):
                if segment:
                    segments.append(segment)
                segment = []
                continue
            segment.append("{:.1f},{:.1f}".format(self.px(xv), self.py(min(max(yv, self.y0), self.y1))))
        if segment:
            segments.append(segment)
        for seg in segments:
            if len(seg) == 1:
                cx, cy = seg[0].split(",")
                self.fig.add('<circle class="{}" cx="{}" cy="{}" r="1.5"/>'.format(cls.replace("l", "f", 1), cx, cy))
                continue
            title = "<title>{}</title>".format(escape(tip)) if tip else ""
            self.fig.add('<polyline class="{}" points="{}">{}</polyline>'.format(cls, " ".join(seg), title))

    def hline(self, v, cls, label=None):
        if v is None or not (self.y0 <= v <= self.y1):
            return
        py = self.py(v)
        self.fig.add('<line class="{}" x1="{:.1f}" y1="{:.1f}" x2="{:.1f}" y2="{:.1f}"/>'.format(
            cls, self.x, py, self.x + self.w, py))
        if label:
            self.fig.text(self.x + self.w - 4, py - 4, label, anchor="end")

    def vline(self, v, cls, label=None, row=0):
        if v is None or not (self.x0 <= v <= self.x1):
            return
        px = self.px(v)
        self.fig.add('<line class="{}" x1="{:.1f}" y1="{:.1f}" x2="{:.1f}" y2="{:.1f}"><title>{}</title></line>'.format(
            cls, px, self.y, px, self.y + self.h, escape(label or "")))
        if label:
            self.fig.text(px + 3, self.y + 11 + 12 * row, label)

    def span(self, a, b, cls, label=None):
        if a is None or b is None:
            return
        a, b = self._clip_x(a), self._clip_x(b)
        if b <= a:
            b = min(self.x1, a + (self.x1 - self.x0) * 0.002)
        self.fig.add('<rect class="{}" x="{:.1f}" y="{:.1f}" width="{:.1f}" height="{:.1f}"><title>{}</title></rect>'
                     .format(cls, self.px(a), self.y, max(1.0, self.px(b) - self.px(a)), self.h, escape(label or "")))

    def hband(self, lo, hi, cls, label=None):
        lo, hi = max(lo, self.y0), min(hi, self.y1)
        if hi <= lo:
            return
        self.fig.add('<rect class="{}" x="{:.1f}" y="{:.1f}" width="{:.1f}" height="{:.1f}"><title>{}</title></rect>'
                     .format(cls, self.x, self.py(hi), self.w, self.py(lo) - self.py(hi), escape(label or "")))

    def point(self, xv, yv, cls, tip, shape="circle"):
        if xv is None or yv is None:
            return
        px, py = self.px(self._clip_x(xv)), self.py(min(max(yv, self.y0), self.y1))
        if shape == "x":
            self.fig.add('<path class="scrit" d="M{0:.1f} {1:.1f}l8 8m0 -8l-8 8"><title>{2}</title></path>'.format(
                px - 4, py - 4, escape(tip)))
        else:
            self.fig.add('<circle class="{} ring" cx="{:.1f}" cy="{:.1f}" r="4"><title>{}</title></circle>'.format(
                cls, px, py, escape(tip)))

    def bar(self, xa, xb, yrow, height, cls, tip):
        xa, xb = self._clip_x(xa), self._clip_x(xb)
        self.fig.add('<rect class="{}" x="{:.1f}" y="{:.1f}" width="{:.1f}" height="{:.1f}" rx="2"><title>{}</title>'
                     '</rect>'.format(cls, self.px(xa), yrow, max(1.5, self.px(xb) - self.px(xa)), height, escape(tip)))


def legend(fig, x, y, items):
    """items: [(css class for a swatch, label, kind)] where kind is 'line', 'fill' or 'x'."""
    cx = x
    for cls, label, kind in items:
        if kind == "line":
            fig.add('<line class="{}" x1="{}" y1="{}" x2="{}" y2="{}"/>'.format(cls, cx, y - 4, cx + 16, y - 4))
        elif kind == "x":
            fig.add('<path class="scrit" d="M{} {}l8 8m0 -8l-8 8"/>'.format(cx + 4, y - 8))
        else:
            fig.add('<rect class="{}" x="{}" y="{}" width="12" height="10" rx="2"/>'.format(cls, cx, y - 9))
        fig.text(cx + 20, y, label)
        cx += 28 + 6.2 * len(label)
