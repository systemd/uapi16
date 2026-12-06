#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Writes the animated illustrations of docs/.

Each illustration is an SVG file that plays by itself, with CSS
animations and no script, so that it also plays where GitHub shows it as
an image. Each is made from a model of what the library does, on an
example small enough to watch, and each model checks itself against what
the tests of the library pin. Run it from anywhere, with the names of the
illustrations to write, or with none for all of them:

    python3 docs/images/generate.py [NAME...]

It writes the SVG files next to itself.
"""

import os
import sys
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))

FONT = '-apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans", Helvetica, Arial, sans-serif'
MONO = 'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace'

# The categorical palette of the dataviz reference, light and dark steps,
# in its fixed order.
SERIES_LIGHT = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
SERIES_DARK = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"]

STYLE = """
text { font-family: %(font)s; }
.mono { font-family: %(mono)s; }
.card { fill: #ffffff; stroke: rgba(11,11,11,0.12); }
.panel { fill: #f5f5f5; stroke: #dcdcdc; }
.slot { fill: #ffffff; stroke: #c4c4c4; }
.ink { fill: #191919; }
.muted { fill: #666666; }
.on { fill: #ffffff; }
.on4 { fill: #0b0b0b; }
.neutral { fill: #6b6b6b; }
.outline { fill: none; stroke: #191919; stroke-width: 2; }
.alert { fill: none; stroke: #ec4647; stroke-width: 2; }
.dash { fill: none; stroke: #8f8f8f; stroke-dasharray: 4 3; }
.line { fill: none; stroke: #8f8f8f; stroke-width: 1.5; }
.hatchline { stroke: #b4b4b4; stroke-width: 2; }
.hole { fill: url(#hatch); stroke: #c8c8c8; }
.holebg { fill: #f5f5f5; }
.mark { fill: #ec4647; }
%(series_light)s
@media (prefers-color-scheme: dark) {
  .card { fill: #191919; stroke: rgba(255,255,255,0.14); }
  .panel { fill: #232323; stroke: #3a3a3a; }
  .slot { fill: #191919; stroke: #4a4a4a; }
  .ink { fill: #efefef; }
  .muted { fill: #9c9c9c; }
  .neutral { fill: #5c5c5c; }
  .outline { stroke: #efefef; }
  .alert { stroke: #eb6263; }
  .dash { stroke: #6f6f6f; }
  .line { stroke: #6f6f6f; }
  .hatchline { stroke: #4e4e4e; }
  .hole { stroke: #444444; }
  .holebg { fill: #232323; }
  .mark { fill: #eb6263; }
%(series_dark)s
}
"""


def series_css(colors, indent):
    return "\n".join("%s.s%d { fill: %s; }" % (indent, i + 1, c) for i, c in enumerate(colors))


class Element:
    """Something drawn that moves, grows and fades. It is drawn where it
    is made, and moves by a translation from there. One that grows
    scales its width from `origin`."""

    def __init__(self, anim, number, svg, x, y, opacity, origin):
        self.anim = anim
        self.id = "e%d" % number
        self.svg = svg
        self.home = (x, y)
        self.x, self.y = x, y
        self.sx = 1.0
        self.first_sx = 1.0
        self.origin = origin
        self.opacity = opacity
        self.first_opacity = opacity
        self.changes = {"transform": [], "opacity": []}

    def _transform(self):
        return (self.x - self.home[0], self.y - self.home[1], self.sx)

    def _change(self, prop, start, duration, old, new):
        duration = max(duration, 0.02)
        changes = self.changes[prop]
        if changes and start < changes[-1][1] - 1e-9:
            raise ValueError("%s: %s changes at %.3f before its last change ended at %.3f"
                             % (self.anim.name, self.id, start, changes[-1][1]))
        changes.append((start, start + duration, old, new))

    def move(self, x, y, at=None, duration=0.5):
        start = self.anim.t if at is None else at
        old = self._transform()
        self.x, self.y = x, y
        if old != self._transform():
            self._change("transform", start, duration, old, self._transform())
        return self

    def shift(self, dx, dy, at=None, duration=0.5):
        return self.move(self.x + dx, self.y + dy, at, duration)

    def scale(self, sx, at=None, duration=0.5):
        if self.origin is None:
            raise ValueError("%s: %s grows without an origin" % (self.anim.name, self.id))
        start = self.anim.t if at is None else at
        old = self._transform()
        self.sx = sx
        if old != self._transform():
            self._change("transform", start, duration, old, self._transform())
        return self

    def fade(self, opacity, at=None, duration=0.3):
        start = self.anim.t if at is None else at
        if opacity != self.opacity:
            self._change("opacity", start, duration, self.opacity, opacity)
        self.opacity = opacity
        return self

    def show(self, at=None, duration=0.3):
        return self.fade(1.0, at, duration)

    def hide(self, at=None, duration=0.3):
        return self.fade(0.0, at, duration)

    def transform_text(self, value):
        tx, ty, sx = value
        text = "translate(%.1fpx,%.1fpx)" % (tx, ty)
        if self.origin is not None:
            text += " scale(%.4f,1)" % sx
        return text

    def keyframes(self, total):
        """The @keyframes of the element over the loop of `total` seconds:
        it fades in at the start of the loop and out at its end."""
        points = {"transform": [], "opacity": []}
        first = (0.0, 0.0, self.first_sx)
        points["transform"].append((0.0, first))
        for start, end, old, new in self.changes["transform"]:
            points["transform"].append((start, old))
            points["transform"].append((end, new))
        points["transform"].append((total, self._transform()))
        intro, outro = Anim.INTRO, Anim.OUTRO
        points["opacity"].append((0.0, 0.0))
        points["opacity"].append((intro, self.first_opacity))
        for start, end, old, new in self.changes["opacity"]:
            if start < intro:
                raise ValueError("%s: %s fades before the intro is over" % (self.anim.name, self.id))
            points["opacity"].append((start, old))
            points["opacity"].append((end, new))
        last = max([end for changes in self.changes.values() for _, end, _, _ in changes] or [0.0])
        if last > total - outro + 1e-9:
            raise ValueError("%s: %s changes until %.2f, into the outro" % (self.anim.name, self.id, last))
        points["opacity"].append((total - outro, self.opacity))
        points["opacity"].append((total, 0.0))
        blocks = {}
        for prop, values in points.items():
            seen = {}
            for time, value in values:
                offset = "%.3f" % (100.0 * time / total)
                text = self.transform_text(value) if prop == "transform" else "%.3g" % value
                if offset in seen and seen[offset] != text:
                    raise ValueError("%s: %s jumps at %s%%" % (self.anim.name, self.id, offset))
                seen[offset] = text
                blocks.setdefault(offset, {})[prop] = text
        lines = ["@keyframes k%s {" % self.id[1:]]
        for offset in sorted(blocks, key=float):
            props = blocks[offset]
            body = " ".join("%s: %s;" % (prop, props[prop]) for prop in sorted(props))
            lines.append("  %s%% { %s }" % (offset, body))
        lines.append("}")
        return "\n".join(lines)


class Anim:
    """An illustration: still things drawn on a card, and elements that
    move and fade over a loop, with a caption that changes as they do."""

    INTRO = 0.5
    OUTRO = 0.6

    def __init__(self, name, width, height, title, desc):
        self.name = name
        self.width = width
        self.height = height
        self.title = title
        self.desc = desc
        self.static = []
        self.elements = []
        self.layers = {}
        self.t = Anim.INTRO + 0.1
        self.poster = None
        self.open_caption = None

    # Drawing.

    def under(self, svg):
        """Draws `svg` under everything that moves, and never moves it."""
        self.static.append(svg)

    def add(self, svg, x=0.0, y=0.0, opacity=1.0, layer=1, origin=None):
        element = Element(self, len(self.elements), svg, x, y, opacity, origin)
        self.elements.append(element)
        self.layers[element.id] = layer
        return element

    def text(self, x, y, text, cls="ink", size=13, weight=None, anchor=None, opacity=1.0, layer=1, mono=False):
        return self.add(text_svg(x, y, text, cls, size, weight, anchor, mono), x, y, opacity, layer)

    def cell(self, x, y, w, h, label, series=None, cls=None, size=13, opacity=1.0, layer=1):
        return self.add(cell_svg(x, y, w, h, label, series, cls, size), x, y, opacity, layer)

    def bar(self, x, y, w, h, cls, sx=0.0, opacity=1.0, layer=1, rx=3):
        """A bar that grows from its left end, `sx` of it to begin with."""
        element = self.add(rect_svg(x, y, w, h, cls, rx=rx), x, y, opacity, layer, origin=(x, y))
        element.sx = element.first_sx = sx
        return element

    # Time.

    def wait(self, seconds):
        self.t += seconds

    def caption(self, text):
        """Shows `text`, of one or two lines, as the caption from now until
        the next caption, or until the loop ends."""
        if self.open_caption is not None:
            self.open_caption.hide(at=self.t - 0.25, duration=0.25)
        lines = text.split("\n")
        y = self.height - 20 - 19 * (len(lines) - 1)
        svg = "".join(text_svg(24, y + 19 * i, line, "ink", 14) for i, line in enumerate(lines))
        element = self.add(svg, opacity=0.0, layer=9)
        element.show(at=self.t, duration=0.3)
        self.open_caption = element
        return element

    def mark_poster(self):
        """Makes now the moment that a viewer who asks for reduced motion
        sees, still."""
        self.poster = self.t

    # Output.

    def render(self):
        total = self.t + Anim.OUTRO
        css = [STYLE % {
            "font": FONT,
            "mono": MONO,
            "series_light": series_css(SERIES_LIGHT, ""),
            "series_dark": series_css(SERIES_DARK, "  "),
        }]
        css.append(".a { animation-duration: %.2fs; animation-iteration-count: infinite;"
                   " animation-timing-function: ease-in-out; animation-fill-mode: both; }" % total)
        for element in self.elements:
            origin = ""
            if element.origin is not None:
                origin = " transform-origin: %.1fpx %.1fpx;" % element.origin
            css.append("#%s { animation-name: k%s;%s }" % (element.id, element.id[1:], origin))
            css.append(element.keyframes(total))
        poster = self.poster if self.poster is not None else total / 2
        css.append("@media (prefers-reduced-motion: reduce) { .a { animation-delay: -%.2fs !important;"
                   " animation-play-state: paused !important; } }" % poster)
        out = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d"'
               ' role="img" aria-labelledby="title desc">' % (self.width, self.height, self.width, self.height)]
        out.append('<title id="title">%s</title>' % escape(self.title))
        out.append('<desc id="desc">%s</desc>' % escape(self.desc))
        out.append('<defs><pattern id="hatch" patternUnits="userSpaceOnUse" width="6" height="6"'
                   ' patternTransform="rotate(45)"><rect class="holebg" width="6" height="6"/>'
                   '<line class="hatchline" x1="0" y1="0" x2="0" y2="6"/></pattern></defs>')
        out.append("<style>\n%s\n</style>" % "\n".join(css))
        out.append('<rect class="card" x="0.5" y="0.5" width="%d" height="%d" rx="8"/>'
                   % (self.width - 1, self.height - 1))
        out.extend(self.static)
        for layer in sorted(set(self.layers.values())):
            for element in self.elements:
                if self.layers[element.id] == layer:
                    out.append('<g id="%s" class="a">%s</g>' % (element.id, element.svg))
        out.append("</svg>")
        return "\n".join(out) + "\n"

    def write(self):
        path = os.path.join(HERE, self.name + ".svg")
        with open(path, "w") as f:
            f.write(self.render())
        total = self.t + Anim.OUTRO
        print("%s: %d elements, %.1f s, %d bytes" % (path, len(self.elements), total, os.path.getsize(path)))


def text_svg(x, y, text, cls="ink", size=13, weight=None, anchor=None, mono=False):
    attrs = ['x="%.1f"' % x, 'y="%.1f"' % y, 'class="%s%s"' % (cls, " mono" if mono else ""),
             'font-size="%d"' % size]
    if weight:
        attrs.append('font-weight="%s"' % weight)
    if anchor:
        attrs.append('text-anchor="%s"' % anchor)
    return "<text %s>%s</text>" % (" ".join(attrs), escape(text))


def rect_svg(x, y, w, h, cls, rx=4):
    return '<rect class="%s" x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%g"/>' % (cls, x, y, w, h, rx)


def cell_svg(x, y, w, h, label, series=None, cls=None, size=13):
    """A box filled with the color of `series` or of the class `cls`, with
    `label` in it."""
    fill = cls or ("s%d" % series)
    ink = "on4" if series == 4 else ("ink" if cls == "slot" else "on")
    return (rect_svg(x, y, w, h, fill, rx=4)
            + text_svg(x + w / 2, y + h / 2 + 4.5, label, ink, size, "600", "middle"))


def arrow_svg(x, y, size=9, cls="ink"):
    """A triangle at `x`, `y` that points right."""
    return '<path class="%s" d="M%.1f %.1fl%.1f %.1fl%.1f %.1fz"/>' % (
        cls, x, y - size / 2, size, size / 2, -size, size / 2)


def title(anim, text):
    anim.under(text_svg(24, 34, text, "ink", 17, "600"))


# The order of the names. A record of the sort has the name of its file
# object as its key, with a 0 byte for every separator, see
# Order::sort_key() in listing.rs.

ESP_NAMES = ["EFI/BOOT/BOOTX64.EFI", "loader", "EFI.bak", "EFI", "EFI-old", "EFI/BOOT"]


def name_key(name):
    return name.encode().replace(b"/", b"\0")


def name_order(name):
    """The order of name.rs: component by component, each by its bytes."""
    return [component.encode() for component in name.split("/")]


def sort_order():
    anim = Anim("sort-order", 880, 456,
                "The order of the names in a manifest",
                "Six names are sorted twice: by their bytes, which puts EFI-old and EFI.bak between EFI "
                "and the files in it, and by the keys the sort uses, which have a 0 byte for every "
                "separator, so that a directory is followed by everything in it.")
    title(anim, "The order of the names: the separator sorts before any other byte")
    cols = [24, 312, 600]
    for x, head in zip(cols, ["added, in any order", "sorted by their bytes", "sorted by their keys"]):
        anim.under(text_svg(x, 66, head, "muted", 12))
    w, h = 256, 30

    def row(i):
        return 76 + i * 38

    def name_svg(x, y, name, key=False):
        parts = []
        for ch in name:
            if key and ch == "/":
                parts.append('<tspan class="mark" font-weight="700">/</tspan>')
            else:
                parts.append(escape(ch))
        return (rect_svg(x, y, w, h, "slot")
                + '<text x="%.1f" y="%.1f" class="ink mono" font-size="13">%s</text>' % (x + 10, y + 20, "".join(parts)))

    by_bytes = sorted(ESP_NAMES, key=lambda name: name.encode())
    by_keys = sorted(ESP_NAMES, key=name_key)
    assert by_bytes == ["EFI", "EFI-old", "EFI.bak", "EFI/BOOT", "EFI/BOOT/BOOTX64.EFI", "loader"]
    assert by_keys == ["EFI", "EFI/BOOT", "EFI/BOOT/BOOTX64.EFI", "EFI-old", "EFI.bak", "loader"]
    # The keys are in the order of name.rs: a/x before a-b.
    assert by_keys == sorted(ESP_NAMES, key=name_order)

    for i, name in enumerate(ESP_NAMES):
        anim.add(name_svg(cols[0], row(i), name), cols[0], row(i))
    anim.caption("Names come in any order. The manifest lists them sorted, and every directory\n"
                 "right before what is in it.")
    anim.wait(3.6)
    anim.caption("Sorted by their bytes, EFI-old and EFI.bak land between EFI and the files in it:\n"
                 "'-' is 0x2d and '.' is 0x2e, both smaller than '/', which is 0x2f.")
    for i, name in enumerate(ESP_NAMES):
        copy = anim.add(name_svg(cols[0], row(i), name), cols[0], row(i), opacity=0.0, layer=2)
        copy.show(at=anim.t, duration=0.2)
        copy.move(cols[1], row(by_bytes.index(name)), at=anim.t + 0.2 + 0.15 * i, duration=0.9)
    anim.wait(2.3)
    for name in ["EFI-old", "EFI.bak"]:
        i = by_bytes.index(name)
        anim.add(rect_svg(cols[1] - 3, row(i) - 3, w + 6, h + 6, "alert", rx=6), opacity=0.0, layer=3).show()
    anim.wait(3.4)
    anim.caption("So the key a record is sorted by has a 0 byte where its name has a '/'. No name has\n"
                 "a 0 byte, so the separator sorts before any other byte, and the end of a name before it.")
    table = [("-", "0x2d"), (".", "0x2e"), ("/", "0x2f"), ("/ in a key", "0x00")]
    for i, (char, value) in enumerate(table):
        y = 322 + i * 20
        cls = "mark" if i == 3 else "ink"
        anim.text(cols[0] + 10, y, char, cls, 13, "700" if i == 3 else None, mono=True, opacity=0.0).show(
            at=anim.t + 0.2 * i)
        anim.text(cols[0] + 110, y, value, cls, 13, "700" if i == 3 else None, mono=True, opacity=0.0).show(
            at=anim.t + 0.2 * i)
    anim.wait(4.8)
    anim.caption("Sorted by their keys, a directory comes right before everything in it, and\n"
                 "names that only begin like it come after: component by component, as name.rs orders.")
    for i, name in enumerate(ESP_NAMES):
        copy = anim.add(name_svg(cols[0], row(i), name, key=True), cols[0], row(i), opacity=0.0, layer=2)
        copy.show(at=anim.t, duration=0.2)
        copy.move(cols[2], row(by_keys.index(name)), at=anim.t + 0.2 + 0.15 * i, duration=0.9)
    anim.wait(2.6)
    anim.mark_poster()
    anim.wait(3.4)
    return anim


# The sort: records gather in memory and go out to the scratch file as
# sorted runs, see Sorter in sort.rs.

# The records of the example, in the order they are added: a key and how
# wide the record is drawn, for its size. Records with the same key carry
# the order they came in as a subscript.
RECORDS = [
    ("m", 52), ("c₁", 44), ("x", 60), ("a", 48),
    ("q", 56), ("c₂", 44), ("f", 60), ("c₃", 52),
    ("z", 48), ("e", 56), ("k", 44), ("b", 60),
    ("h", 52), ("c₄", 48),
]
MEMORY_RECORDS = 4


def key_of(index):
    """The key record `index` is sorted by: its letter, without the
    subscript."""
    return RECORDS[index][0][0]


def stable_sorted(indices):
    """Where each record starts, sorted as Sorter::sort() sorts it: by
    key, and by where it starts, which is the order it came in."""
    return sorted(indices, key=lambda index: (key_of(index), index))


def runs_of_records():
    """The runs the example makes and what stays in memory at the end, as
    Sorter::push() makes them: a run once memory is full and another
    record comes."""
    runs, memory = [], []
    for index in range(len(RECORDS)):
        if len(memory) == MEMORY_RECORDS:
            runs.append(stable_sorted(memory))
            memory = []
        memory.append(index)
    return runs, stable_sorted(memory)


def merged(runs, leftover):
    """The order the last merge hands the records out in, as
    Merge::move_on() picks them: the smallest key of what the runs have
    next, of the earlier run where keys are equal, and what was in memory
    after the runs where keys are equal."""
    heads = {number: list(run) for number, run in enumerate(runs, start=1)}
    memory = list(leftover)
    out = []
    while any(heads.values()) or memory:
        live = [number for number in heads if heads[number]]
        run = min(live, key=lambda number: (key_of(heads[number][0]), number)) if live else None
        if run is not None and (not memory or key_of(heads[run][0]) <= key_of(memory[0])):
            out.append((run, heads[run].pop(0)))
        else:
            out.append(("memory", memory.pop(0)))
    return out


def check_sort():
    runs, leftover = runs_of_records()
    assert [[RECORDS[i][0] for i in run] for run in runs] == [
        ["a", "c₁", "m", "x"], ["c₂", "c₃", "f", "q"], ["b", "e", "k", "z"]]
    assert [RECORDS[i][0] for i in leftover] == ["c₄", "h"]
    out = [index for _, index in merged(runs, leftover)]
    # What a stable sort of the records comes to, as the test sorts() in
    # sort.rs has it.
    assert out == sorted(range(len(RECORDS)), key=lambda index: (key_of(index), index))
    return runs, leftover


def file_layout(runs, x0):
    """Where each record of `runs` is in the scratch file, drawn from
    `x0`: one behind the other, and the runs one behind the other."""
    places = {}
    spans = []
    x = x0
    for run in runs:
        start = x
        for index in run:
            places[index] = x
            x += RECORDS[index][1] + 2
        spans.append((start, x - 2))
        x += 6
    return places, spans


def sort_runs():
    anim = Anim("sort-runs", 880, 470,
                "Records gather in memory and go to the scratch file as sorted runs",
                "Records come in any order and gather in memory. Once memory is full, where each "
                "record starts is sorted by key, and the records are written in that order to the end "
                "of one scratch file, as a run. What is in memory at the end is sorted there.")
    title(anim, "The sort: records gather in memory and go out as sorted runs")
    anim.under(text_svg(24, 64, "added, in any order", "muted", 12))
    anim.under(rect_svg(24, 128, 560, 128, "panel", rx=6))
    anim.under(text_svg(572, 148, "memory: 4 records here, 32 MiB", "muted", 12, anchor="end"))
    anim.under(text_svg(36, 186, "records", "muted", 12))
    anim.under(text_svg(36, 232, "starts", "muted", 12))
    anim.under(text_svg(24, 298, "the scratch file", "muted", 12))
    anim.under(rect_svg(24, 306, 832, 46, "panel", rx=6))

    runs, leftover = check_sort()
    h = 30
    queue_x, x = [], 24
    for _, w in RECORDS:
        queue_x.append(x)
        x += w + 6
    queue_y, arena_x0, arena_y = 72, 104, 166
    tag_x0, tag_y, tag_w, tag_h = 104, 214, 40, 26
    places, spans = file_layout(runs, 28)
    file_y = 314

    records = [anim.cell(queue_x[i], queue_y, w, h, label, cls="neutral") for i, (label, w) in enumerate(RECORDS)]
    memory = []
    tags = {}
    arena = {"end": arena_x0}

    def take(index, beat):
        """Record `index` is appended to memory, behind the last one, and
        where it starts is appended to the starts."""
        label, w = RECORDS[index]
        records[index].move(arena["end"], arena_y, duration=beat * 0.8)
        slot = len(memory)
        x = tag_x0 + slot * (tag_w + 6)
        tag = anim.cell(x, tag_y, tag_w, tag_h, label, cls="slot", size=12, opacity=0.0)
        tag.show(at=anim.t + beat * 0.6, duration=beat * 0.3)
        tags[index] = tag
        memory.append((index, arena["end"]))
        arena["end"] += w + 4
        anim.wait(beat)

    def sort_tags(beat):
        order = stable_sorted([index for index, _ in memory])
        for slot, index in enumerate(order):
            tags[index].move(tag_x0 + slot * (tag_w + 6), tag_y, duration=beat * 0.8)
        anim.wait(beat)
        return order

    def write_run(number, order, beat):
        """The records go to the end of the scratch file in the order of
        the starts, in the color of their run."""
        at_arena = dict(memory)
        for step, index in enumerate(order):
            label, w = RECORDS[index]
            copy = anim.cell(at_arena[index], arena_y, w, h, label, series=number, opacity=0.0, layer=2)
            at = anim.t + step * beat * 0.25
            copy.show(at=at, duration=0.2)
            copy.move(places[index], file_y, at=at + 0.2, duration=beat * 0.5)
        anim.wait(beat * 0.25 * len(order) + beat * 0.6)
        start, end = spans[number - 1]
        anim.text((start + end) / 2, 370, "run %d" % number, "muted", 12, anchor="middle", opacity=0.0).show()
        for index, _ in memory:
            records[index].hide(duration=0.4)
            tags[index].hide(duration=0.4)
        anim.wait(0.6)

    for number, run in enumerate(runs, start=1):
        first = number == 1
        beat = 0.9 if first else 0.55
        if first:
            anim.caption("Records come in any order. Each is appended to memory behind the last one,\n"
                         "and where it starts is noted below it.")
        else:
            anim.caption("The next records gather in memory the same way.")
        memory.clear()
        arena["end"] = arena_x0
        for index in range((number - 1) * MEMORY_RECORDS, number * MEMORY_RECORDS):
            take(index, beat)
        anim.wait(0.4)
        if first:
            anim.caption("Memory is full. Before the next record is taken, the starts are sorted by key.\n"
                         "The records stay where they are. Equal keys keep the order they came in.")
            order = sort_tags(2.2)
            assert order == run
            anim.wait(0.8)
            anim.caption("The records are written in that order to the scratch file, as run 1.")
            write_run(number, order, 1.0)
        else:
            anim.caption("Full again: sorted, and written as run %d, behind run %d in the same file."
                         % (number, number - 1))
            order = sort_tags(1.2)
            assert order == run
            write_run(number, order, 0.6)
    anim.caption("No more records come. The last ones are sorted in memory and stay there:\n"
                 "the merge takes them together with the runs.")
    memory.clear()
    arena["end"] = arena_x0
    for index in range(len(runs) * MEMORY_RECORDS, len(RECORDS)):
        take(index, 0.7)
    anim.wait(0.3)
    assert sort_tags(1.4) == leftover
    anim.wait(1.3)
    anim.caption("One scratch file holds all runs, one behind the other.\n"
                 "A manifest whose records fit into memory never makes one.")
    anim.wait(0.6)
    anim.mark_poster()
    anim.wait(4.0)
    return anim


def sort_merge():
    anim = Anim("sort-merge", 880, 540,
                "The merge hands the records out in order",
                "Three runs in the scratch file and two records in memory are merged. Each run is read "
                "through a buffer of its own, and what was read leaves a hole in the scratch file. The "
                "next record is always the smallest of what the runs have next; with equal keys the "
                "earlier run goes first, and what was in memory goes last.")
    title(anim, "The merge: the next record is the smallest of those the runs have next")
    anim.under(text_svg(24, 64, "out: the file objects of the manifest, in order", "muted", 12))
    anim.under(rect_svg(24, 118, 560, 196, "panel", rx=6))
    rows = {1: 132, 2: 176, 3: 220, "memory": 264}
    for source, y in rows.items():
        label = "memory" if source == "memory" else "run %d" % source
        anim.under(text_svg(36, y + 20, label, "muted", 12))
        if source != "memory":
            anim.under(rect_svg(98, y - 5, 140, 40, "slot", rx=6))
    anim.under(text_svg(572, 154, "a buffer of each run:", "muted", 12, anchor="end"))
    anim.under(text_svg(572, 170, "two records here,", "muted", 12, anchor="end"))
    anim.under(text_svg(572, 186, "64 KiB in the library", "muted", 12, anchor="end"))
    anim.under(text_svg(24, 356, "the scratch file", "muted", 12))
    anim.under(rect_svg(24, 364, 832, 46, "panel", rx=6))

    runs, leftover = check_sort()
    h = 30
    places, spans = file_layout(runs, 28)
    file_y = 372
    for number, (start, end) in enumerate(spans, start=1):
        anim.under(text_svg((start + end) / 2, 428, "run %d" % number, "muted", 12, anchor="middle"))
    run_of = {index: number for number, run in enumerate(runs, start=1) for index in run}
    elements, holes = {}, {}
    for index, number in run_of.items():
        label, w = RECORDS[index]
        holes[index] = anim.add(rect_svg(places[index], file_y, w, h, "hole"), opacity=0.0, layer=0)
        elements[index] = anim.cell(places[index], file_y, w, h, label, series=number)
    x = 102
    for index in leftover:
        label, w = RECORDS[index]
        elements[index] = anim.cell(x, rows["memory"], w, h, label, cls="neutral")
        x += w + 4
    marker = anim.add(arrow_svg(82, rows[1] + 15), 82, rows[1] + 15, opacity=0.0, layer=2)

    pending = {number: list(run) for number, run in enumerate(runs, start=1)}
    buffers = {number: [] for number in pending}
    memory = list(leftover)
    out_x = 24

    def slot_x(indices, k):
        x = 102
        for index in indices[:k]:
            x += RECORDS[index][1] + 4
        return x

    def refill(number, at, duration):
        """The buffer of run `number` reads the next records of the run:
        two here. Their room in the file is given back."""
        for k in range(2):
            if not pending[number]:
                break
            index = pending[number].pop(0)
            buffers[number].append(index)
            elements[index].move(slot_x(buffers[number], len(buffers[number]) - 1), rows[number],
                                 at=at + 0.1 * k, duration=duration)
            holes[index].show(at=at + 0.1 * k + duration * 0.6, duration=0.3)

    anim.caption("Each run is read through a buffer of its own. What was read is given back\n"
                 "to the file system: it leaves a hole in the scratch file.")
    for number in pending:
        refill(number, anim.t + 0.5 * (number - 1), 0.8)
    anim.wait(3.2)

    expected = merged(runs, leftover)
    captions = {
        0: "The next record is the smallest of what the runs have next, which a heap of\n"
           "the runs finds, and of what is left in memory.",
        2: "Equal keys: the record of the earlier run goes first, so records with the same key\n"
           "go out in the order they came. An empty buffer reads the next part of its run.",
        5: "What was in memory came last of all: with equal keys, the runs go first.",
        9: "The merge hands out one record at a time, and reads a run only when its buffer\n"
           "runs empty.",
    }
    for step, (source, index) in enumerate(expected):
        if step in captions:
            anim.caption(captions[step])
        beat = 1.0 if step < 6 else 0.75
        # Which source has the next record, from what the buffers show.
        live = [number for number in buffers if buffers[number]]
        run = min(live, key=lambda number: (key_of(buffers[number][0]), number)) if live else None
        if run is not None and (not memory or key_of(buffers[run][0]) <= key_of(memory[0])):
            chosen = run
        else:
            chosen = "memory"
        assert chosen == source and (buffers[chosen][0] if chosen != "memory" else memory[0]) == index
        if step == 0:
            marker.move(82, rows[chosen] + 15, duration=0.01)
            marker.show(duration=0.3)
        else:
            marker.move(82, rows[chosen] + 15, duration=0.3 * beat)
        anim.wait(0.45 * beat)
        label, w = RECORDS[index]
        elements[index].move(out_x, 72, duration=0.7 * beat)
        out_x += w + 3
        anim.wait(0.75 * beat)
        if chosen == "memory":
            memory.pop(0)
            for k, other in enumerate(memory):
                elements[other].move(slot_x(memory, k), rows["memory"], duration=0.3 * beat)
        else:
            buffers[chosen].pop(0)
            for k, other in enumerate(buffers[chosen]):
                elements[other].move(slot_x(buffers[chosen], k), rows[chosen], duration=0.3 * beat)
            if not buffers[chosen] and pending[chosen]:
                anim.wait(0.3 * beat)
                refill(chosen, anim.t, 0.6)
                anim.wait(0.7)
        anim.wait(0.3 * beat)
    marker.hide()
    anim.caption("Every record was written to the scratch file once and read from it once,\n"
                 "and the file gave its room back while the merge went on.")
    anim.wait(0.6)
    anim.mark_poster()
    anim.wait(4.0)
    return anim


# The passes, see Passes in sort.rs.

def merge_target(runs, most):
    """Passes::target(): the largest power of `most` below `runs`."""
    target = most
    while target * most < runs:
        target *= most
    return target


def merge_plan(count, most):
    """How many runs each merge of each pass takes, as Passes::next_merge()
    picks them, for `count` runs of which a merge takes `most` at once."""
    most = max(most, 2)
    runs, made, following, target = count, 0, 0, count
    plan = []
    while True:
        if made + (runs - following) == target:
            runs, made, following = target, 0, 0
            if runs <= most:
                return plan
            target = merge_target(runs, most)
            plan.append([])
        over = made + (runs - following) - target
        rest = over % (most - 1)
        size = most if rest == 0 else rest + 1
        plan[-1].append(size)
        following += size
        made += 1


def check_merge_plan():
    # What the test passes() in sort.rs pins.
    for few in [0, 1, 2, 511, 512]:
        assert merge_plan(few, 512) == []
    assert merge_plan(513, 512) == [[2]]
    assert merge_plan(600, 512) == [[89]]
    assert merge_plan(1023, 512) == [[512]]
    assert merge_plan(1024, 512) == [[2, 512]]
    assert merge_plan(10_000, 512) == [[291] + [512] * 18]
    assert merge_plan(512 * 512, 512) == [[512] * 512]
    assert merge_plan(512 * 512 + 1, 512) == [[2], [512] * 512]
    assert merge_plan(11, 2) == [[2] * 3, [2] * 4, [2] * 2]
    assert merge_plan(3, 2) == [[2]]
    assert merge_plan(5, 0) == merge_plan(5, 2)


def sort_passes():
    check_merge_plan()
    most, count = 4, 9
    plan = merge_plan(count, most)
    assert plan == [[3, 4]]
    anim = Anim("sort-passes", 880, 400,
                "A pass merges some of the runs first when there are too many for one merge",
                "Nine runs, and a merge takes four at most. A pass merges runs 1 to 3 and then runs 4 to 7, "
                "each into a new run at the end of the scratch file, which stands where they stood, while "
                "their room is given back. Then four runs are left, and the last merge takes all of them.")
    title(anim, "Passes: more runs than one merge takes")
    anim.under(text_svg(24, 64, "the runs, in the order of their records", "muted", 12))
    anim.under(text_svg(856, 64, "a merge takes 4 runs here, 512 in the library", "muted", 12, anchor="end"))
    anim.under(text_svg(24, 156, "the scratch file", "muted", 12))
    anim.under(rect_svg(24, 164, 832, 52, "panel", rx=6))
    unit = 44
    file_y, cell_h = 172, 36

    def file_x(position):
        return 28 + position * unit

    box_w, box_h, box_y = 56, 30, 72

    def box_x(slot):
        return 24 + slot * (box_w + 6)

    boxes = [anim.cell(box_x(i), box_y, box_w, box_h, "%d" % (i + 1), cls="neutral") for i in range(count)]
    holes = []
    for i in range(count):
        anim.add(cell_svg(file_x(i), file_y, unit - 2, cell_h, "%d" % (i + 1), cls="neutral"))
        holes.append(anim.bar(file_x(i), file_y, unit - 2, cell_h, "hole", rx=4, layer=2))
    ahead = anim.add(rect_svg(file_x(count), file_y, 2 * unit - 2, cell_h, "dash"), file_x(count), file_y,
                     opacity=0.0)
    ahead_label = anim.text(file_x(count) + unit - 1, file_y + cell_h + 20, "taken ahead", "muted", 11,
                            anchor="middle", opacity=0.0)
    meter = 18
    anim.under(text_svg(24, 268, "length of the file", "muted", 12))
    anim.under(text_svg(24, 298, "room it takes", "muted", 12))
    anim.under(rect_svg(150, 256, 16 * meter, 16, "dash", rx=3))
    anim.under(rect_svg(150, 286, 16 * meter, 16, "dash", rx=3))
    length = anim.bar(150, 256, 16 * meter, 16, "s7", sx=count / 16)
    room = anim.bar(150, 286, 16 * meter, 16, "s1", sx=count / 16)

    anim.caption("Nine runs, and a merge takes four: four buffers of runs fit where the records were.\n"
                 "In the library that is 512 runs, 64 KiB for each in the 32 MiB of the records.")
    anim.wait(4.6)
    anim.caption("Too many for one merge. A merge of n runs leaves n - 1 fewer, and the last merge is to\n"
                 "take four: from nine that is five fewer, a merge of three and one of four.")
    anim.wait(4.8)

    order = list(range(count))
    position = count
    for size_index, size in enumerate(plan[0]):
        first = size_index == 0
        if first:
            anim.caption("The smaller merge comes first: runs 1 to 3 become one, written to the end of the file.\n"
                         "What the merge read is given back as it goes, so the file takes about the same room.")
        else:
            anim.caption("Then a full merge, runs 4 to 7. Each new run stands where the runs it was made of\n"
                         "stood, so the runs stay in the order of their records.")
        start_slot = size_index
        taken = order[start_slot:start_slot + size]
        outlines = []
        for slot in range(start_slot, start_slot + size):
            outline = anim.add(rect_svg(box_x(slot) - 3, box_y - 3, box_w + 6, box_h + 6, "outline", rx=6),
                               opacity=0.0, layer=3)
            outline.show()
            outlines.append(outline)
        ahead.move(file_x(position), file_y, duration=0.01)
        ahead_label.move(file_x(position) + unit - 1, file_y + cell_h + 20, duration=0.01)
        ahead.show(at=anim.t + 0.2)
        ahead_label.show(at=anim.t + 0.2)
        anim.wait(0.8)
        new = anim.bar(file_x(position), file_y, size * unit - 2, cell_h, "s%d" % (size_index + 1), rx=4)
        label = anim.text(file_x(position) + (size * unit - 2) / 2, file_y + 23,
                          "runs %d-%d" % (taken[0] + 1, taken[-1] + 1), "on", 13, "600", "middle", opacity=0.0,
                          layer=2)
        for step in range(1, size + 1):
            for run in taken:
                holes[run].scale(step / size, duration=0.8)
            new.scale(step / size, duration=0.8)
            ahead.move(file_x(position + step), file_y, duration=0.8)
            ahead_label.move(file_x(position + step) + unit - 1, file_y + cell_h + 20, duration=0.8)
            length.scale((position + step) / 16, duration=0.8)
            anim.wait(1.0)
        label.show()
        position += size
        for outline in outlines:
            outline.hide()
        for run in taken:
            boxes[run].hide()
        box = anim.cell(box_x(start_slot), box_y, box_w, box_h, "%d-%d" % (taken[0] + 1, taken[-1] + 1),
                        series=size_index + 1, opacity=0.0, size=12)
        box.show(at=anim.t + 0.3)
        for slot, run in enumerate(order[start_slot + size:], start=start_slot + 1):
            boxes[run].move(box_x(slot), box_y, at=anim.t + 0.3, duration=0.6)
        order = order[:start_slot] + [("merged", size_index)] + order[start_slot + size:]
        anim.wait(3.0 if first else 1.2)
    anim.caption("The pass is over: four runs are left, and runs 8 and 9 were not touched. Nothing more\n"
                 "is written, so the room the file system took past the end of the file is given back.")
    anim.wait(1.0)
    ahead.hide()
    ahead_label.hide()
    anim.wait(4.0)
    anim.caption("The last merge takes all four runs and writes the manifest, and gives back\n"
                 "the room of what it read as it goes.")
    assert order == [("merged", 0), ("merged", 1), 7, 8]
    outlines = []
    for slot in range(4):
        outline = anim.add(rect_svg(box_x(slot) - 3, box_y - 3, box_w + 6, box_h + 6, "outline", rx=6),
                           opacity=0.0, layer=3)
        outline.show()
        outlines.append(outline)
    anim.wait(0.8)
    merged_holes = [anim.bar(file_x(9), file_y, 3 * unit - 2, cell_h, "hole", rx=4, layer=3),
                    anim.bar(file_x(12), file_y, 4 * unit - 2, cell_h, "hole", rx=4, layer=3)]
    for step in range(1, 5):
        for hole in merged_holes + [holes[7], holes[8]]:
            hole.scale(step / 4, duration=0.8)
        room.scale(count * (1 - step / 4) / 16, duration=0.8)
        anim.wait(1.0)
    for outline in outlines:
        outline.hide()
    anim.wait(0.6)
    anim.caption("Every record was written once and read once, and once more for each pass it was in:\n"
                 "those of runs 1 to 7 once more, those of runs 8 and 9 not again.")
    anim.wait(0.6)
    anim.mark_poster()
    anim.wait(4.4)
    return anim


# The scratch space, see scratch.rs and OwnFiles and ScratchFile in
# sys.rs.

class Card:
    """A scratch file as a card: its number, what it holds now, and how
    much it holds. All of it moves together."""

    W, H = 124, 66

    def __init__(self, anim, number, x, y):
        self.anim = anim
        self.box = anim.add(rect_svg(x, y, Card.W, Card.H, "slot", rx=6)
                            + text_svg(x + 10, y + 21, "#%d" % number, "ink", 15, "700"), x, y, opacity=0.0)
        self.size = anim.bar(x + 10, y + Card.H - 16, Card.W - 20, 8, "s1", sx=0.0, opacity=0.0, layer=2)
        self.parts = [self.box, self.size]
        self.roles = {}
        self.role = None
        self.x, self.y = x, y

    def role_text(self, text):
        if text not in self.roles:
            element = self.anim.text(self.x + 10, self.y + 39, text, "muted", 11, opacity=0.0, layer=2)
            # A role that is shown later is moved to where the card is.
            element.move(self.box.x + 10, self.box.y + 39, at=self.anim.t, duration=0.01)
            self.roles[text] = element
            self.parts.append(element)
        return self.roles[text]

    def show(self, role, at=None):
        at = self.anim.t if at is None else at
        self.box.show(at=at)
        self.size.show(at=at)
        self.set_role(role, at)

    def set_role(self, role, at=None):
        at = self.anim.t if at is None else at
        if self.role is not None:
            self.roles[self.role].hide(at=at)
        element = self.role_text(role)
        element.show(at=at + 0.3)
        self.role = role

    def move(self, x, y, at=None, duration=0.8):
        dx, dy = x - self.box.x, y - self.box.y
        for part in self.parts:
            part.shift(dx, dy, at=at, duration=duration)

    def fill(self, fraction, at=None, duration=0.8):
        self.size.scale(fraction, at=at, duration=duration)

    def hide(self, at=None):
        for part in self.parts:
            if part.opacity > 0:
                part.hide(at=at)


class ScratchModel:
    """Scratch::hand_out() and Scratch::take_back(): a file that was given
    back is emptied and handed out again before a new file is made."""

    def __init__(self):
        self.made = 0
        self.given_back = []

    def hand_out(self):
        if self.given_back:
            return self.given_back.pop(), False
        self.made += 1
        return self.made, True

    def take_back(self, number):
        self.given_back.append(number)


def scratch_files():
    anim = Anim("scratch-files", 880, 516,
                "Scratch files are made without a name, kept open, emptied and handed out again",
                "The sort and the table of the hard links take scratch files from the scratch space as "
                "they need them. A file is made without a name. One that is given back is emptied, stays "
                "open, and is handed out again before a new file is made. A walk of a tree passes over "
                "these files, which it knows by inode and status.")
    title(anim, "Scratch files: made without a name, kept open, and handed out again")
    anim.under(rect_svg(24, 52, 250, 250, "panel", rx=6))
    anim.under(text_svg(36, 74, "the directory they are made in", "muted", 12))
    anim.under(text_svg(36, 96, "where the manifest is made, or", "muted", 11))
    anim.under(text_svg(36, 112, "$TMPDIR, or /var/tmp", "muted", 11))
    for i, entry in enumerate(["cache/", "spool/", "notes.txt"]):
        anim.under(text_svg(48, 146 + 22 * i, entry, "ink", 13, mono=True))
    anim.under(rect_svg(290, 52, 566, 250, "panel", rx=6))
    anim.under(text_svg(302, 74, "in use", "muted", 12))
    anim.under(text_svg(302, 194, "given back: emptied, and still open", "muted", 12))
    anim.under(rect_svg(24, 316, 832, 124, "panel", rx=6))
    anim.under(text_svg(36, 338, "a walk of a tree that the directory is in, on NFS", "muted", 12))

    def slot(column, given_back=False):
        return 302 + column * 136, 206 if given_back else 86

    scratch = ScratchModel()
    cards = {}
    columns = {}

    def hand_out(role, column):
        number, new = scratch.hand_out()
        if new:
            x, y = slot(column)
            cards[number] = Card(anim, number, x, y)
            columns[number] = column
            cards[number].show(role)
        else:
            x, y = slot(columns[number])
            cards[number].move(x, y)
            cards[number].set_role(role, at=anim.t + 0.4)
        return number, new

    def take_back(number):
        scratch.take_back(number)
        x, y = slot(columns[number], given_back=True)
        cards[number].move(x, y)
        cards[number].fill(0.0, at=anim.t + 0.85, duration=0.6)
        cards[number].set_role("empty", at=anim.t + 0.4)

    anim.caption("Nothing is opened until something does not fit into memory: the scratch space\n"
                 "of a small manifest never makes a file.")
    anim.wait(3.6)
    anim.caption("The sort writes its first run. No file was given back, so one is made with O_TMPFILE:\n"
                 "it has no name in the directory, and it is gone once it is closed.")
    note = anim.text(149, 236, "no new name here", "mark", 12, "600", "middle", opacity=0.0)
    number, new = hand_out("the sort's runs", 0)
    assert (number, new) == (1, True)
    note.show(at=anim.t + 0.6)
    cards[1].fill(0.35, at=anim.t + 0.6)
    anim.wait(3.6)
    note.hide()
    anim.caption("Where the file system can't do that, as FAT, the file gets a name nobody can guess,\n"
                 "and loses it at once.")
    fat = anim.text(48, 212, ".uapi16-Xq3f8k", "ink", 13, mono=True, opacity=0.0)
    strike = anim.add('<line class="line" x1="44" y1="208" x2="168" y2="208" style="stroke-width:2"/>',
                      opacity=0.0, layer=2)
    fat.show(at=anim.t + 0.3)
    strike.show(at=anim.t + 1.4)
    fat.hide(at=anim.t + 2.6)
    strike.hide(at=anim.t + 2.6)
    anim.wait(3.6)
    anim.caption("The table of the hard links outgrows memory. It takes two files:\n"
                 "one for its pages and one for the first names of its groups.")
    assert hand_out("pages of the table", 1) == (2, True)
    assert hand_out("first names", 2) == (3, True)
    cards[2].fill(0.4, at=anim.t + 0.6)
    cards[3].fill(0.2, at=anim.t + 0.6)
    anim.wait(3.8)
    anim.caption("The table doubles. Its groups are placed again in a table of twice the pages,\n"
                 "in another file: none was given back, so a new one is made.")
    assert hand_out("pages, twice as many", 3) == (4, True)
    cards[4].fill(0.8, at=anim.t + 0.8, duration=2.0)
    anim.wait(3.4)
    anim.caption("Once the groups are all there, the old file is given back: it is emptied,\n"
                 "which gives its room back, and it stays open.")
    take_back(2)
    anim.wait(3.6)
    anim.caption("The next doubling is handed that file again instead of a new one. The two files\n"
                 "take turns, and the one that is not used is empty.")
    assert hand_out("pages, twice again", 1) == (2, False)
    cards[2].fill(1.0, at=anim.t + 0.9, duration=1.6)
    anim.wait(2.6)
    take_back(4)
    anim.wait(2.6)
    anim.caption("The directory can be in a tree that a manifest lists. NFS shows a file that was unlinked\n"
                 "while it is open under a name, and so does FUSE. A walk can come to such a name.")
    entries = ["cache/", ".nfs000000000a4f0001", "spool/"]
    for i, entry in enumerate(entries):
        anim.text(48, 366 + 22 * i, entry, "ink", 13, mono=True, opacity=0.0).show(at=anim.t + 0.2 * i)
    walker = anim.add(arrow_svg(36, 362), opacity=0.0, layer=2)
    walker.show(at=anim.t + 0.6)
    walker.move(0, 22, at=anim.t + 2.0, duration=0.5)
    anim.wait(3.8)
    anim.caption("The walk knows the files of the manifest's own by inode and status,\n"
                 "and passes over them.")
    verdict = anim.text(250, 388, "inode and status of #1: passed over", "mark", 12, "600", opacity=0.0)
    verdict.show(at=anim.t + 0.3)
    link = anim.add('<path class="line" d="M240 384 C 300 384, 330 160, 364 154"/>', opacity=0.0)
    link.show(at=anim.t + 0.3)
    walker.move(0, 44, at=anim.t + 2.6, duration=0.5)
    anim.wait(3.6)
    anim.caption("That is also why a file that was given back is not closed: NFS and FUSE remove such a name\n"
                 "some time after the close, and a walk in between would list the file, or fail on it.")
    anim.wait(5.0)
    verdict.hide()
    link.hide()
    walker.hide()
    anim.caption("The manifest is written: every file is given back, emptied, and closed with the writer.\n"
                 "No more files are made than are used at one time, here four.")
    take_back(1)
    take_back(2)
    take_back(3)
    anim.wait(1.6)
    anim.mark_poster()
    anim.wait(3.4)
    for card in cards.values():
        card.hide()
    anim.wait(0.8)
    assert scratch.made == 4
    return anim


# The table of the hard links, see HardlinkTable in hardlink.rs, with
# pages of three slots instead of 23.

SLOTS = 3


class TableModel:
    """The pages of the table: a group goes into the page its hash gives
    it, or into the next page with room, and a page it did not fit into
    gets the mark of a page that overflowed, see Store::place()."""

    def __init__(self, pages):
        self.pages = [[] for _ in range(pages)]
        self.marks = [False] * pages

    def count(self):
        return sum(len(page) for page in self.pages)

    def is_full(self):
        """HardlinkTable::is_full(): one more group takes it over three
        quarters of its room."""
        return (self.count() + 1) * 4 > len(self.pages) * SLOTS * 3

    def place(self, key, hashed):
        """Places `key`, and returns its page and slot and the pages it
        marked."""
        pages = len(self.pages)
        number = hashed % pages
        marked = []
        for _ in range(pages):
            if len(self.pages[number]) < SLOTS:
                self.pages[number].append(key)
                return number, len(self.pages[number]) - 1, marked
            if not self.marks[number]:
                self.marks[number] = True
                marked.append(number)
            number = (number + 1) % pages
        raise ValueError("the table is full")

    def find(self, key, hashed):
        """HardlinkTable::find(): the pages a lookup goes through, and
        whether it found the group."""
        pages = len(self.pages)
        number = hashed % pages
        path = []
        for _ in range(pages):
            path.append(number)
            if key in self.pages[number]:
                return path, True
            if not self.marks[number]:
                return path, False
            number = (number + 1) % pages
        return path, False

    def doubled(self, hashes):
        """The table of twice the pages, with the groups of the pages
        placed again one page after the other, see place_again(). Returns
        it with where each group went, in the order they were placed."""
        new = TableModel(2 * len(self.pages))
        moves = []
        for number, page in enumerate(self.pages):
            for key in page:
                target, slot, _ = new.place(key, hashes[key])
                moves.append((key, number, target, slot))
        return new, moves


HASHES = {"A": 2, "B": 4, "C": 6, "D": 3, "E": 10, "F": 14, "G": 5, "H": 7, "I": 11, "J": 9}


def hardlink_table():
    anim = Anim("hardlink-table", 880, 600,
                "The table of the hard links keeps a group for every inode with more than one name",
                "Groups go into pages by a hash of their inode, and into the next page with room where "
                "their page is full, which is then marked. A lookup goes on past a marked page and stops "
                "at one without the mark. Before the table gets over three quarters full, it doubles, "
                "and every group is placed again by its hash.")
    title(anim, "The hard links: a group for every inode with more than one name")
    anim.under(text_svg(24, 64, "next", "muted", 12))
    page_w, cell_w, cell_h = 172, 48, 30

    def page_x(number):
        return 24 + (number % 4) * 186

    def page_y(number, doubled):
        if not doubled:
            return 160
        return 318 if number < 4 else 398

    def slot_x(number, slot):
        return page_x(number) + 8 + slot * (cell_w + 6)

    old_pages = []
    for number in range(4):
        old_pages.append(anim.add(rect_svg(page_x(number), 160, page_w, 46, "slot", rx=6)))
        old_pages.append(anim.text(page_x(number), 152, "page %d" % number, "muted", 12))
    anim.under(text_svg(856, 118, "4 KiB pages, 23 groups each: 3 here", "muted", 12, anchor="end"))
    marks = {}
    for number in range(4):
        marks[number] = anim.add('<circle class="mark" cx="%.1f" cy="160" r="7"/>' % (page_x(number) + page_w - 4),
                                 opacity=0.0, layer=3)
    anim.under('<circle class="mark" cx="36" cy="236" r="6"/>')
    anim.under(text_svg(50, 241, "overflowed: a group of this page can be in the next one", "muted", 12))

    table = TableModel(4)
    groups = {}
    incoming_y = 72

    def bring(key, beat, caption=None):
        """Shows `key` and its hash as the next group, and places it."""
        if caption:
            anim.caption(caption)
        element = anim.cell(60, incoming_y, cell_w, cell_h, key, series=1, opacity=0.0, layer=2)
        element.show()
        pages = len(table.pages)
        info = anim.text(60 + cell_w + 12, incoming_y + 20,
                         "inode %s: hash %d, page %d mod %d = %d" % (key, HASHES[key], HASHES[key], pages,
                                                                       HASHES[key] % pages),
                         "ink", 13, opacity=0.0)
        info.show()
        anim.wait(beat * 0.6)
        number, slot, marked = table.place(key, HASHES[key])
        for page in marked:
            marks[page].show(at=anim.t + 0.2)
        element.move(slot_x(number, slot), page_y(number, False) + 8, duration=beat * 0.6)
        info.hide(at=anim.t + beat * 0.2)
        anim.wait(beat * 0.8)
        groups[key] = element
        return number, marked

    anim.caption("A group holds an inode's key, its token, where its first name is, and what its file is\n"
                 "like. It goes into the page its hash gives it.")
    for key in "ABCDE":
        bring(key, 1.4 if key == "A" else 0.9)
    assert table.pages == [["B"], [], ["A", "C", "E"], ["D"]]
    number, marked = bring("F", 2.4,
                           "Page 2 is full, so F goes into the next page with room, and page 2 gets a mark: a lookup\n"
                           "that does not find its group there goes on to the next page.")
    assert (number, marked) == (3, [2])
    anim.wait(1.6)
    bring("G", 0.9, "More groups come.")
    bring("H", 0.9)
    number, marked = bring("I", 2.4, "From the last page a group goes on at the first.")
    assert (number, marked) == (0, [3])
    anim.wait(1.4)
    anim.caption("Another name of F: the lookup starts at its page and goes on past the mark until\n"
                 "it finds F. If the name does not show the same file, the error names both.")
    path, found = table.find("F", HASHES["F"])
    assert (path, found) == ([2, 3], True)
    frame = anim.add(rect_svg(page_x(2) - 4, 156, page_w + 8, 54, "outline", rx=8), opacity=0.0, layer=3)
    frame.show(at=anim.t + 0.3)
    frame.move(page_x(3) - page_x(2), 0, at=anim.t + 1.6, duration=0.6)
    hit = anim.add(rect_svg(slot_x(3, 1) - 3, 165, cell_w + 6, cell_h + 6, "outline", rx=5), opacity=0.0, layer=3)
    hit.show(at=anim.t + 2.4)
    anim.wait(4.2)
    frame.hide()
    hit.hide()
    anim.caption("A new inode, J: its page has no mark, so the lookup stops there and J is new.\n"
                 "But with J the table would be over three quarters full.")
    path, found = table.find("J", HASHES["J"])
    assert (path, found) == ([1], False) and table.is_full()
    element = anim.cell(60, incoming_y, cell_w, cell_h, "J", series=1, opacity=0.0, layer=2)
    element.show()
    info = anim.text(60 + cell_w + 12, incoming_y + 20, "inode J: hash 9, page 9 mod 4 = 1", "ink", 13,
                     opacity=0.0)
    info.show()
    frame = anim.add(rect_svg(page_x(1) - 4, 156, page_w + 8, 54, "outline", rx=8), opacity=0.0, layer=3)
    frame.show(at=anim.t + 0.6)
    anim.wait(4.0)
    frame.hide()
    info.hide()
    anim.caption("So the table doubles first: every group is placed again, by its hash mod 8, in twice the\n"
                 "pages. A group of page i goes to page i or i + 4, unless it had overflowed.")
    for number in range(8):
        y = page_y(number, True)
        anim.add(rect_svg(page_x(number), y, page_w, 46, "slot", rx=6), opacity=0.0).show(at=anim.t + 0.05 * number)
        anim.text(page_x(number), y - 8, "page %d" % number, "muted", 12, opacity=0.0).show(at=anim.t + 0.05 * number)
    anim.wait(1.2)
    new, moves = table.doubled(HASHES)
    assert [(key, old, target) for key, old, target, _ in moves] == [
        ("B", 0, 4), ("I", 0, 3), ("G", 1, 5), ("A", 2, 2), ("C", 2, 6), ("E", 2, 2),
        ("D", 3, 3), ("F", 3, 6), ("H", 3, 7)]
    for key, old, target, slot in moves:
        groups[key].move(slot_x(target, slot), page_y(target, True) + 8, duration=0.7)
        anim.wait(0.75)
    for number in range(4):
        if table.marks[number]:
            marks[number].hide()
    for old in old_pages:
        old.hide(duration=0.6)
    anim.wait(0.6)
    anim.caption("Then J goes in. The old pages are dropped: in memory that is all,\n"
                 "and groups are never taken out again.")
    number, slot, marked = new.place("J", HASHES["J"])
    assert (number, marked) == (1, [])
    info = anim.text(60 + cell_w + 12, incoming_y + 20, "inode J: hash 9, page 9 mod 8 = 1", "ink", 13,
                     opacity=0.0)
    info.show()
    anim.wait(1.0)
    element.move(slot_x(number, slot), page_y(number, True) + 8, duration=0.7)
    info.hide(at=anim.t + 0.3)
    anim.wait(2.6)
    anim.caption("Up to 8 MiB the table stays in memory. Past that its pages and the first names\n"
                 "move to scratch files, and a doubling goes from one file into another.")
    anim.wait(0.6)
    anim.mark_poster()
    anim.wait(4.0)
    return anim


MORE_HASHES = {"K": 8, "L": 16, "M": 12, "N": 13, "O": 17, "P": 15, "Q": 24, "R": 21}


def hardlink_disk():
    anim = Anim("hardlink-disk", 880, 520,
                "A table of the hard links on disk doubles into a second scratch file, and the two take turns",
                "The pages of the table are in scratch file A, and memory keeps a few of them. When the "
                "table doubles, it is handed scratch file B, places every group again in twice the pages "
                "there, and gives A back, emptied but open. The next doubling is handed A again.")
    title(anim, "A table on disk doubles into the other of two files")
    anim.under(rect_svg(24, 50, 832, 102, "panel", rx=6))
    anim.under(text_svg(36, 70, "memory: 5 places for pages, 251 in the library, a prime: page n goes to place n mod 5",
                        "muted", 12))
    page_w, page_h = 92, 46

    def place_x(place):
        return 36 + place * 106

    for place in range(5):
        anim.under(rect_svg(place_x(place), 80, page_w + 4, page_h + 4, "slot", rx=5))
        anim.under(text_svg(place_x(place) + (page_w + 4) / 2, 145, "place %d" % place, "muted", 10,
                            anchor="middle"))
    rows = {"A": [184, 236], "B": [322]}
    anim.under(text_svg(24, 172, "scratch file A", "muted", 12))
    anim.under(rect_svg(24, 180, 832, 108, "panel", rx=6))
    anim.under(text_svg(24, 310, "scratch file B", "muted", 12))
    anim.under(rect_svg(24, 318, 832, 54, "panel", rx=6))
    anim.under(text_svg(24, 396, "scratch file of the first names", "muted", 12))
    anim.under(rect_svg(24, 404, 420, 34, "panel", rx=6))

    def page_xy(name, number):
        return 28 + (number % 8) * 100, rows[name][number // 8]

    def page_svg(name, number, dashed=False, at=None):
        x, y = at or page_xy(name, number)
        return (rect_svg(x, y, page_w, page_h, "dash" if dashed else "slot", rx=4)
                + text_svg(x + 6, y + 14, "%d" % number, "muted", 10))

    def dot_xy(name, number, slot):
        x, y = page_xy(name, number)
        return x + 24 + slot * 24, y + 29

    def dot_svg(x, y, key):
        return ('<circle class="s1" cx="%.1f" cy="%.1f" r="9"/>' % (x, y)
                + text_svg(x, y + 4, key, "on", 11, "700", "middle"))

    def dot(name, number, slot, key):
        x, y = dot_xy(name, number, slot)
        return anim.add(dot_svg(x, y, key), x, y, opacity=0.0, layer=2)

    hashes = dict(HASHES)
    table = TableModel(4)
    for key in "ABCDEFGHI":
        table.place(key, hashes[key])
    assert table.pages == [["B", "I"], ["G"], ["A", "C", "E"], ["D", "F", "H"]]
    pages_a = [anim.add(page_svg("A", number), opacity=0.0) for number in range(4)]
    dots = {}
    for number, page in enumerate(table.pages):
        for slot, key in enumerate(page):
            dots[key] = dot("A", number, slot, key)
    names = anim.text(36, 426, "A's name, B's name, ... I's name", "ink", 12, mono=True, opacity=0.0)

    anim.caption("The table outgrew memory: its pages are written to scratch file A as they are,\n"
                 "and the first names to a file of their own.")
    for number, element in enumerate(pages_a):
        element.show(at=anim.t + 0.15 * number)
    for i, key in enumerate("ABCDEFGHI"):
        dots[key].show(at=anim.t + 0.6 + 0.05 * i)
    names.show(at=anim.t + 1.0)
    anim.wait(4.0)
    anim.caption("Memory keeps a few pages, each in the place its number gives it. A lookup reads its page\n"
                 "there, and the page that was there is written back first if it changed.")
    cached = []
    for number in [2, 0]:
        x, y = page_xy("A", number)
        svg = page_svg("A", number)
        for slot, key in enumerate(table.pages[number]):
            svg += dot_svg(*dot_xy("A", number, slot), key)
        copy = anim.add(svg, x, y, opacity=0.0, layer=3)
        copy.show()
        copy.move(place_x(number % 5) + 2, 82, at=anim.t + 0.3, duration=0.9)
        cached.append(copy)
        anim.wait(1.8)
    anim.wait(1.8)
    anim.caption("Full: the table doubles. It is handed file B for the new table, which is made twice as\n"
                 "long. Until pages are written there, that takes no room: the file is all holes.")
    for copy in cached:
        copy.hide()
    pages_b = []
    for number in range(8):
        element = anim.add(page_svg("B", number, dashed=True), opacity=0.0)
        element.show(at=anim.t + 0.08 * number)
        pages_b.append(element)
    anim.wait(3.8)
    anim.caption("The pages of A are read in order, and every group is placed again in B by its hash mod 8,\n"
                 "through the places in memory. A is only read, so it still has every group.")
    new, moves = table.doubled(hashes)
    for key, old, target, slot in moves:
        dots[key].move(*dot_xy("B", target, slot), duration=0.7)
        anim.wait(0.5)
    for number, element in enumerate(pages_b):
        solid = anim.add(page_svg("B", number), opacity=0.0)
        solid.show(at=anim.t + 0.05 * number)
        element.hide(at=anim.t + 0.05 * number)
        pages_b[number] = solid
    anim.wait(1.4)
    anim.caption("Had the disk filled up half way, B would have been given back instead: the table goes on\n"
                 "with A as it was, and the next attempt begins again.")
    anim.wait(5.0)
    anim.caption("All groups are in B, so A is given back: emptied, which gives its room back,\n"
                 "and kept open, as every scratch file is.")
    for number, element in enumerate(pages_a):
        element.hide(at=anim.t + 0.05 * number)
    empty_a = anim.text(40, 214, "empty, open", "muted", 13, opacity=0.0)
    empty_a.show(at=anim.t + 0.6)
    anim.wait(3.6)
    anim.caption("More groups come.")
    hashes.update(MORE_HASHES)
    table = new
    for i, key in enumerate(["J"] + list(MORE_HASHES)):
        number, slot, marked = table.place(key, hashes[key])
        assert marked == []
        dots[key] = dot("B", number, slot, key)
        dots[key].show(at=anim.t + 0.2 * i)
    anim.text(300, 426, "... R's name", "ink", 12, mono=True, opacity=0.0).show(at=anim.t + 1.0)
    anim.wait(2.6)
    assert table.count() == 18 and table.is_full()
    anim.caption("Full again. The next doubling is handed A again, the file that was given back,\n"
                 "and makes it four times as long as it was. The two files take turns.")
    empty_a.hide()
    pages_a2 = []
    for number in range(16):
        element = anim.add(page_svg("A", number, dashed=True), opacity=0.0)
        element.show(at=anim.t + 0.05 * number)
        pages_a2.append(element)
    anim.wait(1.6)
    newer, moves = table.doubled(hashes)
    for key, old, target, slot in moves:
        dots[key].move(*dot_xy("A", target, slot), duration=0.5)
        anim.wait(0.22)
    anim.wait(0.6)
    for number, element in enumerate(pages_a2):
        solid = anim.add(page_svg("A", number), opacity=0.0)
        solid.show(at=anim.t + 0.03 * number)
        element.hide(at=anim.t + 0.03 * number)
    for number, element in enumerate(pages_b):
        element.hide(at=anim.t + 0.6 + 0.05 * number)
    anim.text(40, 350, "empty, open", "muted", 13, opacity=0.0).show(at=anim.t + 1.2)
    anim.wait(2.4)
    anim.caption("So the pages take two files at most, and the names one. If the sort was handed the\n"
                 "empty file in between, the next doubling has to make a new one.")
    anim.wait(0.6)
    anim.mark_poster()
    anim.wait(4.6)
    return anim


ILLUSTRATIONS = {
    "sort-order": sort_order,
    "sort-runs": sort_runs,
    "sort-merge": sort_merge,
    "sort-passes": sort_passes,
    "scratch-files": scratch_files,
    "hardlink-table": hardlink_table,
    "hardlink-disk": hardlink_disk,
}


def main(names):
    for name in names or ILLUSTRATIONS:
        ILLUSTRATIONS[name]().write()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
