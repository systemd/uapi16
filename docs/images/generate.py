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


# How wide a block of the scratch file is drawn: each run of the example
# takes a block of its own, which it fills only as far as it goes.
BLOCK_WIDTH = 240


def file_layout(runs, x0):
    """Where each record of `runs` is in the scratch file, drawn from
    `x0`: each run in a block of its own, its records one behind the other.
    Returns where each record is, and where each block is."""
    places = {}
    spans = []
    for number, run in enumerate(runs):
        start = x0 + number * (BLOCK_WIDTH + 8)
        x = start + 4
        for index in run:
            places[index] = x
            x += RECORDS[index][1] + 2
        assert x - 2 <= start + BLOCK_WIDTH - 4
        spans.append((start, start + BLOCK_WIDTH))
    return places, spans


def sort_runs():
    anim = Anim("sort-runs", 880, 470,
                "Records gather in memory and go to the scratch file as sorted runs",
                "Records come in any order and gather in memory. Once memory is full, where each "
                "record starts is sorted by key, and the records are written in that order to blocks "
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
        """The records go to a block of the scratch file of their own, in
        the order of the starts, in the color of their run."""
        start, end = spans[number - 1]
        block = anim.add(rect_svg(start, file_y - 4, end - start, h + 8, "dash", rx=5), opacity=0.0)
        block.show()
        at_arena = dict(memory)
        for step, index in enumerate(order):
            label, w = RECORDS[index]
            copy = anim.cell(at_arena[index], arena_y, w, h, label, series=number, opacity=0.0, layer=2)
            at = anim.t + step * beat * 0.25
            copy.show(at=at, duration=0.2)
            copy.move(places[index], file_y, at=at + 0.2, duration=beat * 0.5)
        anim.wait(beat * 0.25 * len(order) + beat * 0.6)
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
            anim.caption("The records are written in that order to a block of the scratch file: run 1.")
            write_run(number, order, 1.0)
        else:
            anim.caption("Full again: sorted, and written as run %d, into the next block of the same file."
                         % number)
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
    anim.caption("One scratch file holds all runs, each in blocks of its own.\n"
                 "A manifest whose records fit into memory never makes one.")
    anim.wait(0.6)
    anim.mark_poster()
    anim.wait(4.0)
    return anim


def sort_merge():
    anim = Anim("sort-merge", 880, 540,
                "The merge hands the records out in order",
                "Three runs in the scratch file and two records in memory are merged. Each run is read "
                "through a buffer of its own, and a block it has read goes back to the scratch space. The "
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
    for number, (start, end) in enumerate(spans, start=1):
        anim.under(rect_svg(start, file_y - 4, end - start, h + 8, "dash", rx=5))
        holes[number] = anim.add(rect_svg(start, file_y - 4, end - start, h + 8, "hole", rx=5), opacity=0.0,
                                 layer=0)
    for index, number in run_of.items():
        label, w = RECORDS[index]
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
        two here. Once it has read past the end of the run's block, the
        block goes back to the scratch space."""
        for k in range(2):
            if not pending[number]:
                break
            index = pending[number].pop(0)
            buffers[number].append(index)
            elements[index].move(slot_x(buffers[number], len(buffers[number]) - 1), rows[number],
                                 at=at + 0.1 * k, duration=duration)
        if not pending[number]:
            holes[number].show(at=at + duration + 0.2, duration=0.3)

    anim.caption("Each run is read through a buffer of its own. Once the merge has read past the end of a\n"
                 "block, it gives the block back to the scratch space, which punches it where it can.")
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
                 "and the file gave its blocks back while the merge went on.")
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


class BlockStore:
    """The blocks of the scratch file as scratch.rs hands them out: a block
    that was given back is taken again before the file grows, the one given
    back last first."""

    def __init__(self, count=0):
        self.count = count
        self.free = []

    def take(self):
        if self.free:
            return self.free.pop()
        self.count += 1
        return self.count - 1

    def give(self, number):
        self.free.append(number)

    def in_use(self):
        return self.count - len(self.free)


def merge_blocks(store, inputs):
    """What a merge of a pass does with the blocks of `store`, for the runs
    `inputs`, which are lists of blocks: it reads the runs side by side,
    gives a block back once it has read past it, and writes the run it
    makes into the blocks it takes as it goes, see sort.rs. Returns the
    blocks of the new run, and what happened in order, a list for every
    block it took of the blocks given back before it was taken."""
    total = sum(len(run) for run in inputs)
    read = [0] * len(inputs)
    made, steps = [], []
    for j in range(total):
        given = []
        for i, run in enumerate(inputs):
            while read[i] < (j * len(run)) // total:
                store.give(run[read[i]])
                given.append(run[read[i]])
                read[i] += 1
        block = store.take()
        made.append(block)
        steps.append((given, block))
    given = []
    for i, run in enumerate(inputs):
        while read[i] < len(run):
            store.give(run[read[i]])
            given.append(run[read[i]])
            read[i] += 1
    steps.append((given, None))
    return made, steps


def check_merge_blocks():
    store = BlockStore(18)
    runs = [[2 * i, 2 * i + 1] for i in range(9)]
    first, _ = merge_blocks(store, runs[0:3])
    assert first == [18, 19, 20, 4, 2, 0] and store.count == 21 and store.free == [1, 3, 5]
    second, _ = merge_blocks(store, runs[3:7])
    assert second == [5, 3, 1, 21, 12, 10, 8, 6] and store.count == 22 and store.free == [7, 9, 11, 13]


def sort_passes():
    check_merge_plan()
    check_merge_blocks()
    most, count, per_run = 4, 9, 2
    plan = merge_plan(count, most)
    assert plan == [[3, 4]]
    anim = Anim("sort-passes", 880, 440,
                "A pass merges some of the runs first when there are too many for one merge",
                "Nine runs of two blocks each, and a merge takes four at most. A pass merges runs 1 to 3 and "
                "then runs 4 to 7, each into a new run that stands where they stood. The merges give the "
                "blocks they read back, and the runs they write take those blocks before the file grows. "
                "Then four runs are left, and the last merge takes all of them.")
    title(anim, "Passes: more runs than one merge takes")
    anim.under(text_svg(24, 64, "the runs, in the order of their records", "muted", 12))
    anim.under(text_svg(856, 64, "a merge takes 4 runs here, 512 in the library", "muted", 12, anchor="end"))
    anim.under(text_svg(24, 152, "the scratch file, in blocks: 2 a run here, 32 MiB of them in the library",
                        "muted", 12))
    anim.under(rect_svg(24, 160, 832, 48, "panel", rx=6))
    block_w, cell_h, file_y = 32, 34, 167

    def block_x(number):
        return 30 + number * (block_w + 2)

    box_w, box_h, box_y = 56, 30, 72

    def box_x(slot):
        return 24 + slot * (box_w + 6)

    boxes = [anim.cell(box_x(i), box_y, box_w, box_h, "%d" % (i + 1), cls="neutral") for i in range(count)]
    store = BlockStore(count * per_run)
    runs = [[per_run * i + k for k in range(per_run)] for i in range(count)]
    contents = {}
    holes = {}
    for i, run in enumerate(runs):
        for block in run:
            contents[block] = anim.cell(block_x(block), file_y, block_w, cell_h, "%d" % (i + 1), cls="neutral",
                                        size=11)

    def hole(block):
        if block not in holes:
            holes[block] = anim.add(rect_svg(block_x(block), file_y, block_w, cell_h, "hole", rx=4), opacity=0.0,
                                    layer=2)
        return holes[block]

    meter = 16
    anim.under(text_svg(24, 262, "length of the file", "muted", 12))
    anim.under(text_svg(24, 292, "blocks in use", "muted", 12))
    anim.under(rect_svg(160, 250, 24 * meter, 16, "dash", rx=3))
    anim.under(rect_svg(160, 280, 24 * meter, 16, "dash", rx=3))
    length = anim.bar(160, 250, 24 * meter, 16, "s7", sx=store.count / 24)
    in_use = anim.bar(160, 280, 24 * meter, 16, "s1", sx=store.in_use() / 24)
    ahead = anim.add(rect_svg(block_x(store.count), file_y, 2 * block_w + 2, cell_h, "dash"), block_x(store.count),
                     file_y, opacity=0.0)
    ahead_label = anim.text(block_x(store.count) + block_w + 1, file_y + cell_h + 22, "taken ahead", "muted", 11,
                            anchor="middle", opacity=0.0)

    def meters(duration=0.4):
        length.scale(store.count / 24, duration=duration)
        in_use.scale(store.in_use() / 24, duration=duration)

    anim.caption("Nine runs of two blocks each, and a merge takes four: four buffers of runs fit where the\n"
                 "records were. In the library that is 512 runs, 64 KiB for each in the 32 MiB of the records.")
    anim.wait(4.6)
    anim.caption("Too many for one merge. A merge of n runs leaves n - 1 fewer, and the last merge is to\n"
                 "take four: from nine that is five fewer, a merge of three and one of four.")
    anim.wait(4.6)

    order = list(range(count))
    captions = [
        ("The smaller merge comes first: runs 1 to 3 become one. It reads them side by side, and once\n"
         "it has read past a block, it gives the block back. Its run takes blocks as it writes."),
        ("Then a full merge of runs 4 to 7. It takes the blocks the first merge gave back before the\n"
         "file grows: for its eight blocks the file grows by one."),
    ]
    for size_index, size in enumerate(plan[0]):
        anim.caption(captions[size_index])
        start_slot = size_index
        taken = order[start_slot:start_slot + size]
        outlines = []
        for slot in range(start_slot, start_slot + size):
            outline = anim.add(rect_svg(box_x(slot) - 3, box_y - 3, box_w + 6, box_h + 6, "outline", rx=6),
                               opacity=0.0, layer=3)
            outline.show()
            outlines.append(outline)
        ahead.move(block_x(store.count), file_y, duration=0.01)
        ahead_label.move(block_x(store.count) + block_w + 1, file_y + cell_h + 22, duration=0.01)
        ahead.show(at=anim.t + 0.2)
        ahead_label.show(at=anim.t + 0.2)
        anim.wait(1.0)
        label = "%d-%d" % (taken[0] + 1, taken[-1] + 1)
        made, steps = merge_blocks(store, [runs[run] for run in taken])
        for given, block in steps:
            for number in given:
                contents[number].hide(duration=0.3)
                hole(number).show(duration=0.3)
            if block is not None:
                if block in holes:
                    holes[block].hide(at=anim.t + 0.3, duration=0.3)
                contents[block] = anim.cell(block_x(block), file_y, block_w, cell_h, label,
                                            series=size_index + 1, opacity=0.0, size=10, layer=3)
                contents[block].show(at=anim.t + 0.3, duration=0.3)
                ahead.move(block_x(store.count), file_y, at=anim.t + 0.3, duration=0.4)
                ahead_label.move(block_x(store.count) + block_w + 1, file_y + cell_h + 22, at=anim.t + 0.3,
                                 duration=0.4)
            meters()
            anim.wait(0.8)
        for outline in outlines:
            outline.hide()
        for run in taken:
            boxes[run].hide()
        box = anim.cell(box_x(start_slot), box_y, box_w, box_h, label, series=size_index + 1, opacity=0.0, size=12)
        box.show(at=anim.t + 0.3)
        for slot, run in enumerate(order[start_slot + size:], start=start_slot + 1):
            boxes[run].move(box_x(slot), box_y, at=anim.t + 0.3, duration=0.6)
        order = order[:start_slot] + [("merged", size_index, made)] + order[start_slot + size:]
        anim.wait(2.2)
    anim.caption("The pass is over: four runs are left, and runs 8 and 9 were not touched. Nothing more\n"
                 "is written, so the room the file system took past the end of the file is given back.")
    anim.wait(1.0)
    ahead.hide()
    ahead_label.hide()
    anim.wait(0.6)
    anim.mark_poster()
    anim.wait(3.4)
    anim.caption("The last merge takes all four runs and writes the manifest. It gives back every block it\n"
                 "read, and once every block is back, the scratch file is emptied.")
    assert [entry if isinstance(entry, int) else entry[:2] for entry in order] == [
        ("merged", 0), ("merged", 1), 7, 8]
    last = [order[0][2], order[1][2], runs[7], runs[8]]
    outlines = []
    for slot in range(4):
        outline = anim.add(rect_svg(box_x(slot) - 3, box_y - 3, box_w + 6, box_h + 6, "outline", rx=6),
                           opacity=0.0, layer=3)
        outline.show()
        outlines.append(outline)
    anim.wait(0.8)
    read = [0] * len(last)
    for step in range(1, 5):
        for i, run in enumerate(last):
            while read[i] < (step * len(run)) // 4:
                block = run[read[i]]
                contents[block].hide(duration=0.3)
                hole(block).show(duration=0.3)
                store.give(block)
                read[i] += 1
        meters()
        anim.wait(1.0)
    assert store.in_use() == 0
    for outline in outlines:
        outline.hide()
    for block in holes:
        holes[block].hide(at=anim.t + 0.4)
    store.count, store.free = 0, []
    meters(duration=0.6)
    anim.wait(1.2)
    anim.caption("The passes wrote 14 blocks, and the file grew by 4, where writing at its end would have\n"
                 "grown it by 14. So it takes about the room of the records, also on FAT, which can't punch.")
    anim.wait(5.2)
    return anim


# The scratch space, see scratch.rs, and OwnFiles and ScratchFile in
# sys.rs.

def scratch_files():
    anim = Anim("scratch-files", 880, 516,
                "The scratch file is made without a name, handed out in blocks, and kept open",
                "The sort and the table of the hard links take blocks of one scratch file as they need them. "
                "The file is made without a name. A block that is given back is punched and handed out again "
                "before the file grows. Once every block is back the file is emptied. A walk of a tree passes "
                "over the file, which it knows by inode and status.")
    title(anim, "Scratch files: one file without a name, handed out in blocks")
    anim.under(rect_svg(24, 52, 250, 250, "panel", rx=6))
    anim.under(text_svg(36, 74, "the directory it is made in", "muted", 12))
    beside = anim.text(36, 96, "where the manifest is made, or", "muted", 11)
    anim.under(text_svg(36, 112, "$TMPDIR, or /var/tmp", "muted", 11))
    for i, entry in enumerate(["cache/", "spool/", "notes.txt"]):
        anim.under(text_svg(48, 146 + 22 * i, entry, "ink", 13, mono=True))
    anim.under(rect_svg(290, 52, 566, 250, "panel", rx=6))
    anim.under(text_svg(302, 74, "the scratch file, in blocks of 1 MiB", "muted", 12))
    legend = [("s1", "runs of the sort"), ("s2", "pages of the table"), ("s3", "first names")]
    for i, (cls, text) in enumerate(legend):
        anim.under(rect_svg(302 + i * 140, 190, 14, 14, cls, rx=3))
        anim.under(text_svg(322 + i * 140, 202, text, "ink", 12))
    anim.under(rect_svg(302, 220, 14, 14, "hole", rx=3))
    anim.under(text_svg(322, 232, "given back: punched where the file system can", "ink", 12))
    anim.under(rect_svg(24, 316, 832, 124, "panel", rx=6))
    anim.under(text_svg(36, 338, "a walk of a tree that the directory is in, on NFS", "muted", 12))
    block_w = 48

    def block_x(number):
        return 302 + number * (block_w + 4)

    store = BlockStore()
    contents = {}
    holes = {}
    users = {"run": "s1", "pages": "s2", "names": "s3"}

    def take(user, label, at=None):
        block = store.take()
        if block in holes:
            holes[block].hide(at=at)
        element = anim.cell(block_x(block), 100, block_w, 40, label, cls=users[user], size=11, opacity=0.0,
                            layer=2)
        element.show(at=None if at is None else at + 0.1)
        contents[block] = element
        return block

    def give(block, at=None):
        store.give(block)
        contents[block].hide(at=at)
        if block not in holes:
            holes[block] = anim.add(rect_svg(block_x(block), 100, block_w, 40, "hole", rx=4), opacity=0.0)
        holes[block].show(at=at)

    anim.caption("Nothing is opened until something does not fit into memory: the scratch space\n"
                 "of a small manifest never makes a file.")
    anim.wait(3.6)
    anim.caption("The sort writes its first run. The first block makes the file, with O_TMPFILE: it has\n"
                 "no name in the directory, and it is gone once it is closed.")
    note = anim.text(149, 236, "no new name here", "mark", 12, "600", "middle", opacity=0.0)
    run1 = [take("run", "run", at=anim.t + 0.3 * i) for i in range(3)]
    assert run1 == [0, 1, 2]
    note.show(at=anim.t + 0.6)
    anim.wait(3.6)
    note.hide()
    anim.caption("Where the file system can't do that, as FAT, the file goes to $TMPDIR, and where that\n"
                 "can't either, it gets a name nobody can guess there, and loses it at once.")
    # A name only ever in $TMPDIR or /var/tmp, never next to the manifest.
    beside.hide(at=anim.t)
    fat = anim.text(48, 212, ".uapi16-Xq3f8k", "ink", 13, mono=True, opacity=0.0)
    strike = anim.add('<line class="line" x1="44" y1="208" x2="168" y2="208" style="stroke-width:2"/>',
                      opacity=0.0, layer=2)
    fat.show(at=anim.t + 0.3)
    strike.show(at=anim.t + 1.4)
    fat.hide(at=anim.t + 2.6)
    strike.hide(at=anim.t + 2.6)
    anim.wait(3.6)
    beside.show(at=anim.t)
    anim.caption("The table of the hard links outgrows memory: its pages and its first names take\n"
                 "blocks of the same file, and so does the next run of the sort.")
    take("pages", "pages", at=anim.t)
    take("pages", "pages", at=anim.t + 0.3)
    take("names", "names", at=anim.t + 0.6)
    take("run", "run", at=anim.t + 1.2)
    take("run", "run", at=anim.t + 1.5)
    anim.wait(4.0)
    anim.caption("The merge gives back the blocks it has read. The scratch space punches them where the\n"
                 "file system can, and hands them out again before the file grows.")
    for i, block in enumerate(run1):
        give(block, at=anim.t + 0.4 * i)
    anim.wait(2.2)
    again = take("pages", "pages", at=anim.t)
    assert again == 2 and store.count == 8
    anim.wait(0.8)
    anim.mark_poster()
    anim.wait(2.2)
    anim.caption("The directory can be in a tree that a manifest lists. NFS shows a file that was unlinked\n"
                 "while it is open under a name, and so does FUSE. A walk can come to such a name.")
    entries = ["cache/", ".nfs000000000a4f0001", "spool/"]
    for i, entry in enumerate(entries):
        anim.text(48, 366 + 22 * i, entry, "ink", 13, mono=True, opacity=0.0).show(at=anim.t + 0.2 * i)
    walker = anim.add(arrow_svg(36, 362), opacity=0.0, layer=2)
    walker.show(at=anim.t + 0.6)
    walker.move(0, 22, at=anim.t + 2.0, duration=0.5)
    anim.wait(3.8)
    anim.caption("The walk knows the scratch file by its inode and its status, as one of the files\n"
                 "of the manifest's own, and passes over it.")
    verdict = anim.text(250, 388, "inode and status of the scratch file: passed over", "mark", 12, "600",
                        opacity=0.0)
    verdict.show(at=anim.t + 0.3)
    walker.move(0, 44, at=anim.t + 2.6, duration=0.5)
    anim.wait(3.6)
    anim.caption("That is also why the file is not closed before the manifest is written: NFS and FUSE remove\n"
                 "such a name some time after the close, and a walk in between would list the file, or fail.")
    anim.wait(5.0)
    verdict.hide()
    walker.hide()
    anim.caption("Once every block is back, the file is emptied, and it is closed with the writer.\n"
                 "So a manifest makes one scratch file at most.")
    for i, block in enumerate(sorted(contents)):
        if contents[block].opacity > 0:
            give(block, at=anim.t + 0.15 * i)
    anim.wait(1.6)
    assert store.in_use() == 0
    for block in holes:
        holes[block].hide()
    anim.wait(4.4)
    return anim


# The table of the hard links, see HardlinkTable in hardlink.rs, with
# pages of three slots instead of 23.

SLOTS = 3


class LinearModel:
    """The pages of the table, which grows by linear hashing: a group goes
    into the page its key belongs into, or into the next page with room,
    past the last page into one behind it but never back to the first, and
    a page it did not fit into gets the mark of a page that overflowed. A
    split places the groups of the page it splits and of the pages behind
    it that groups pass again, see split_once() in hardlink.rs."""

    def __init__(self, level):
        self.level = level
        self.split = 0
        self.pages = [[] for _ in range(level)]
        self.marks = [False] * level
        self.round = None

    def address(self, hashed, split=None):
        split = self.split if split is None else split
        wide = hashed & (2 * self.level - 1)
        return wide if wide < self.level + split else wide - self.level

    def ensure(self, number):
        while len(self.pages) <= number:
            self.pages.append([])
            self.marks.append(False)

    def count(self):
        return sum(len(page) for page in self.pages)

    def place(self, key, number=None):
        """Places `key`, and returns its page and slot, and the pages it
        marked."""
        number = self.address(HASHES[key]) if number is None else number
        marked = []
        while True:
            self.ensure(number)
            if len(self.pages[number]) < SLOTS:
                self.pages[number].append(key)
                return number, len(self.pages[number]) - 1, marked
            if not self.marks[number]:
                self.marks[number] = True
                marked.append(number)
            number += 1

    def find(self, key):
        """The pages a lookup goes through, and whether it found the
        group."""
        number = self.address(HASHES[key])
        path = []
        while number < len(self.pages):
            path.append(number)
            if key in self.pages[number]:
                return path, True
            if not self.marks[number]:
                return path, False
            number += 1
        return path, False

    def splits_due(self):
        """HardlinkTable::splits_due() with PACE 2."""
        began = self.round
        if began is None:
            if (self.count() + 1) * 4 <= self.level * SLOTS * 3:
                return 0
            began = self.count()
        return min(self.level, 2 * (self.count() + 1 - began))

    def split_once(self):
        """Splits the next page. Returns the pages it took the groups out
        of, where each went, the marks it cleared and set, the page it
        added, and whether the level grew."""
        split = self.split
        first = split
        last = split
        while self.marks[last]:
            last += 1
        taken, cleared = [], []
        for number in range(first, last + 1):
            taken.extend((key, number) for key in self.pages[number])
            self.pages[number] = []
            if self.marks[number]:
                cleared.append(number)
                self.marks[number] = False
        moves, marked = [], []
        for key, old in taken:
            number, slot, more = self.place(key, self.address(HASHES[key], split + 1))
            marked.extend(more)
            moves.append((key, old, number, slot))
        added = self.level + split
        self.ensure(added)
        if self.round is None:
            self.round = self.count()
        self.split += 1
        grew = self.split == self.level
        if grew:
            self.level *= 2
            self.split = 0
            self.round = None
        return (first, last), moves, cleared, marked, added, grew


HASHES = {"A": 2, "B": 4, "C": 6, "D": 3, "E": 10, "F": 14, "G": 5, "H": 7, "I": 11, "J": 9, "K": 8}


def check_linear():
    table = LinearModel(4)
    for key in "ABCDEFGHI":
        table.place(key)
    assert table.pages == [["B"], ["G"], ["A", "C", "E"], ["D", "F", "H"], ["I"]]
    assert table.marks == [False, False, True, True, False]
    assert table.find("F") == ([2, 3], True) and table.find("J") == ([1], False)
    # J begins a round and owes two splits.
    assert table.splits_due() == 2
    cluster, moves, _, _, added, _ = table.split_once()
    assert cluster == (0, 0) and moves == [("B", 0, 4, 1)] and added == 4
    cluster, moves, _, _, added, _ = table.split_once()
    assert cluster == (1, 1) and moves == [("G", 1, 5, 0)] and added == 5
    assert table.splits_due() == 2 and table.split == 2
    assert table.place("J")[0] == 1
    # K owes the two splits that end the round.
    assert table.splits_due() == 4
    cluster, moves, cleared, marked, added, _ = table.split_once()
    assert cluster == (2, 4) and cleared == [2, 3] and marked == [] and added == 6
    cluster, moves, _, _, added, grew = table.split_once()
    assert cluster == (3, 3) and added == 7 and grew
    assert table.place("K")[0] == 0
    # The pages a doubling of the old table would have made.
    assert [sorted(page) for page in table.pages] == [
        ["K"], ["J"], ["A", "E"], ["D", "I"], ["B"], ["G"], ["C", "F"], ["H"]]


def hardlink_table():
    check_linear()
    anim = Anim("hardlink-table", 880, 580,
                "The table of the hard links keeps a group for every inode with more than one name",
                "Groups go into pages by a hash of their inode, and into the next page with room where their "
                "page is full, which is then marked. Past the last page they go into one behind it. A lookup "
                "goes on past a marked page. From three quarters full on, every new group first splits two "
                "pages, and the table grows a page at a time.")
    title(anim, "The hard links: a group for every inode with more than one name")
    anim.under(text_svg(24, 64, "next", "muted", 12))
    anim.under(text_svg(856, 64, "4 KiB pages, 23 groups each: 3 here", "muted", 12, anchor="end"))
    page_w, cell_w, cell_h = 172, 48, 30

    def page_x(number):
        return 24 + (number % 4) * 186

    def page_y(number):
        return 168 if number < 4 else 300

    def slot_x(number, slot):
        return page_x(number) + 8 + slot * (cell_w + 6)

    pages, labels, marks = {}, {}, {}

    def add_page(number, at=None, label=None):
        y = page_y(number)
        element = anim.add(rect_svg(page_x(number), y, page_w, 46, "slot", rx=6), opacity=0.0)
        element.show(at=at)
        text = anim.text(page_x(number), y - 8, label or "page %d" % number, "muted", 12, opacity=0.0)
        text.show(at=at)
        pages[number] = element
        labels[number] = text

    def mark(number, show=True, at=None):
        if number not in marks:
            marks[number] = anim.add('<circle class="mark" cx="%.1f" cy="%.1f" r="7"/>'
                                     % (page_x(number) + page_w - 4, page_y(number)), opacity=0.0, layer=3)
        if show:
            marks[number].show(at=at)
        else:
            marks[number].hide(at=at)

    for number in range(4):
        add_page(number)
    anim.under('<circle class="mark" cx="36" cy="388" r="6"/>')
    anim.under(text_svg(50, 393, "overflowed: a group of this page can be in the next one", "muted", 12))
    pointer = anim.add(arrow_svg(0, 0, 10, "mark"), 0, 0, opacity=0.0, layer=3)
    pointer_label = anim.text(0, 0, "split", "mark", 12, "600", opacity=0.0, layer=3)

    table = LinearModel(4)
    groups = {}

    def bring(key, beat):
        element = anim.cell(60, 72, cell_w, cell_h, key, series=1, opacity=0.0, layer=2)
        element.show()
        info = anim.text(60 + cell_w + 12, 92, "inode %s: hash %d, page %d" % (key, HASHES[key],
                                                                              table.address(HASHES[key])),
                         "ink", 13, opacity=0.0)
        info.show()
        anim.wait(beat * 0.6)
        number, slot, marked = table.place(key)
        if number not in pages:
            add_page(number, at=anim.t, label="page %d, behind the last" % number)
        for page in marked:
            mark(page, at=anim.t + 0.2)
        element.move(slot_x(number, slot), page_y(number) + 8, duration=beat * 0.6)
        info.hide(at=anim.t + beat * 0.2)
        anim.wait(beat * 0.8)
        groups[key] = element
        return number, marked

    def frame(number):
        return anim.add(rect_svg(page_x(number) - 4, page_y(number) - 4, page_w + 8, 54, "outline", rx=8),
                        opacity=0.0, layer=3)

    anim.caption("A group holds an inode's key, its token, where its first name is, and what its file is\n"
                 "like. It goes into the page the hash of its key gives it.")
    for key in "ABCDE":
        bring(key, 1.3 if key == "A" else 0.85)
    anim.caption("Page 2 is full, so F goes into the next page with room, and page 2 gets a mark: a lookup\n"
                 "that does not find its group there goes on to the next page.")
    number, marked = bring("F", 2.4)
    assert (number, marked) == (3, [2])
    anim.wait(1.2)
    anim.caption("More groups come.")
    bring("G", 0.85)
    bring("H", 0.85)
    anim.caption("Page 3 is full too, and it is the last page. So I goes on into a page behind it,\n"
                 "never back to page 0.")
    number, marked = bring("I", 2.4)
    assert (number, marked) == (4, [3])
    anim.wait(1.6)
    anim.caption("Another name of F: the lookup starts at the page its key belongs into, page 2, and goes\n"
                 "on past the mark to page 3. If the name doesn't show the same file, the error names both.")
    found = frame(2)
    found.show(at=anim.t + 0.3)
    found.move(page_x(3) - page_x(2), 0, at=anim.t + 1.6, duration=0.6)
    anim.wait(4.0)
    found.hide()
    anim.caption("A new inode, J: page 1 has no mark, so the lookup stops there, and J is new. With J the\n"
                 "table would be over three quarters full, so a round of splits begins.")
    j = anim.cell(60, 72, cell_w, cell_h, "J", series=1, opacity=0.0, layer=2)
    j.show()
    looked = frame(1)
    looked.show(at=anim.t + 0.4)
    looked.hide(at=anim.t + 2.6)
    anim.wait(4.2)

    def point_at(number, at=None, duration=0.5):
        x, y = page_x(number) + page_w / 2 - 4, page_y(number) + 64
        pointer.move(x, y, at=at, duration=duration)
        pointer_label.move(x + 14, y + 4, at=at, duration=duration)

    def split(caption, beat=1.0):
        if caption:
            anim.caption(caption)
        number = table.split
        level = table.level
        point_at(number)
        anim.wait(0.6)
        (first, last), moves, cleared, marked, added, grew = table.split_once()
        frames = []
        for page in range(first, last + 1):
            outline = frame(page)
            outline.show()
            frames.append(outline)
        anim.wait(0.8 * beat)
        assert added == level + number
        if added not in pages:
            add_page(added, at=anim.t)
        elif labels[added] is not None and number == 0:
            labels[added].hide(at=anim.t)
            anim.text(page_x(added), page_y(added) - 8, "page %d" % added, "muted", 12, opacity=0.0).show(
                at=anim.t + 0.3)
        for page in cleared:
            mark(page, show=False, at=anim.t)
        for page in marked:
            mark(page, at=anim.t + 0.4)
        for key, old, target, slot in moves:
            groups[key].move(slot_x(target, slot), page_y(target) + 8, duration=0.7 * beat)
        anim.wait(1.2 * beat)
        for outline in frames:
            outline.hide()
        anim.wait(0.4)
        return moves, grew

    point_at(0, duration=0.01)
    pointer.show()
    pointer_label.show()
    moves, _ = split("Split page 0: its groups go in again with one more page counted. B hashes to page 4\n"
                     "now, so it moves there. Page 4 is a page of the table from here on.")
    assert moves == [("B", 0, 4, 1)]
    anim.wait(1.6)
    moves, _ = split("Split page 1: G goes to page 5, which the split adds behind the others.")
    assert moves == [("G", 1, 5, 0)]
    anim.wait(1.4)
    anim.caption("Then J goes in, into page 1 now. A group that comes during a round waits for\n"
                 "two splits at most.")
    number, slot, _ = table.place("J")
    j.move(slot_x(number, slot), page_y(number) + 8, duration=0.7)
    anim.wait(3.0)
    k = anim.cell(60, 72, cell_w, cell_h, "K", series=1, opacity=0.0, layer=2)
    k.show()
    split("K comes and splits the last two pages. Page 2 is marked, so the split runs on to page 4, the\n"
          "first page without a mark, and their groups all go in again, which keeps every mark exact.", 1.3)
    anim.wait(2.4)
    _, grew = split("Split page 3: H goes to page 7. All four pages are split, so the table has eight, and\n"
                    "the next round begins when it is three quarters full again.")
    assert grew
    pointer.hide()
    pointer_label.hide()
    anim.wait(2.0)
    anim.caption("K goes into page 0. Every group is where a doubling of the table would have put it,\n"
                 "but no page was copied, and the table never held two copies of its pages.")
    number, slot, _ = table.place("K")
    k.move(slot_x(number, slot), page_y(number) + 8, duration=0.7)
    anim.wait(0.6)
    anim.mark_poster()
    anim.wait(5.0)
    return anim


def hardlink_disk():
    anim = Anim("hardlink-disk", 880, 560,
                "On disk the pages of the table are in blocks of the scratch file, and a split writes its new "
                "page first",
                "The pages of the table are in blocks of the one scratch file, between blocks of the sort and "
                "of the first names, and memory keeps a few of them. A split works on copies of the pages it "
                "changes. It writes the page it adds to the file first, and only then do the copies take the "
                "places of the pages, which writes nothing. A page whose place holds another page that "
                "changed waits beside the cache until the next split writes it out.")
    title(anim, "On disk: the pages in blocks of the scratch file")
    anim.under(rect_svg(24, 50, 832, 104, "panel", rx=6))
    anim.under(text_svg(36, 70, "memory: 3 places for pages here, 251 in the library; page n goes to place n mod 3",
                        "muted", 12))
    page_w, page_h = 60, 44

    def place_x(place):
        return 36 + place * 80

    for place in range(3):
        anim.under(rect_svg(place_x(place), 82, page_w + 8, page_h + 8, "slot", rx=5))
        anim.under(text_svg(place_x(place) + (page_w + 8) / 2, 146, "place %d" % place, "muted", 10,
                            anchor="middle"))
    anim.under(rect_svg(300, 82, 2 * (page_w + 8) + 16, page_h + 8, "dash", rx=5))
    anim.under(text_svg(300 + (2 * (page_w + 8) + 16) / 2, 146, "beside the cache", "muted", 10,
                        anchor="middle"))
    anim.under(rect_svg(24, 168, 832, 92, "panel", rx=6))
    anim.under(text_svg(36, 188, "copies of the pages a split changes", "muted", 12))
    anim.under(text_svg(24, 290, "the scratch file, in blocks: two pages a block here, 256 in the library",
                        "muted", 12))
    anim.under(rect_svg(24, 298, 832, 66, "panel", rx=6))
    block_w = 130

    def block_x(block):
        return 30 + block * (block_w + 8)

    # The blocks of the file: the sort's, the table's pages, its first
    # names. The table's pages are in blocks 1, 2 and 5: page n in the
    # n / 2-th of them.
    blocks = {0: ("s1", "run"), 3: ("s3", "first names"), 4: ("s1", "run")}
    page_blocks = [1, 2, 5]
    for block, (cls, label) in blocks.items():
        anim.under(cell_svg(block_x(block), 306, block_w, 50, label, cls=cls, size=12))
    for block in page_blocks:
        anim.under(rect_svg(block_x(block), 306, block_w, 50, "panel", rx=4))

    def file_xy(number):
        block = page_blocks[number // 2]
        return block_x(block) + 3 + (number % 2) * (page_w + 4), 309

    def page_svg(x, y, number, keys):
        svg = rect_svg(x, y, page_w, page_h, "slot", rx=4) + text_svg(x + 5, y + 13, "%d" % number, "muted", 10)
        for slot, key in enumerate(keys):
            cx, cy = x + 14 + slot * 17, y + 29
            svg += '<circle class="s2" cx="%.1f" cy="%.1f" r="8"/>' % (cx, cy)
            svg += text_svg(cx, cy + 4, key, "on", 10, "700", "middle")
        return svg

    def page(number, keys, at=None, opacity=0.0, layer=2):
        x, y = at or file_xy(number)
        return anim.add(page_svg(x, y, number, keys), x, y, opacity=opacity, layer=layer)

    table = LinearModel(4)
    for key in "ABCDEFGHI":
        table.place(key)
    contents = {number: list(keys) for number, keys in enumerate(table.pages)}
    on_disk = {number: page(number, keys, opacity=1.0, layer=1) for number, keys in contents.items()}
    changed_mark = {}

    def changed(element, x, y):
        mark = anim.add('<circle class="mark" cx="%.1f" cy="%.1f" r="5"/>' % (x + page_w - 6, y + 7), x, y,
                        opacity=0.0, layer=4)
        mark.show(at=anim.t + 0.6)
        changed_mark[element] = mark
        return mark

    anim.caption("The table is on disk. Its pages are in blocks of the one scratch file, which it takes as it\n"
                 "grows, between the blocks of the sort and the block of its first names.")
    anim.wait(4.6)
    anim.caption("Memory keeps a few pages, each in the place its number gives it. A lookup reads its page\n"
                 "into that place, and writes the page there out first if it changed.")
    looked = page(2, contents[2], layer=3)
    looked.show()
    looked.move(place_x(2) + 4, 86, at=anim.t + 0.3, duration=0.9)
    anim.wait(3.6)
    anim.caption("Split page 0. A split works on copies of the pages it changes, here page 0 and page 4:\n"
                 "B hashes to page 4 now. Read pages come from the cache or the file.")
    (first, last), moves, _, _, added, _ = table.split_once()
    assert (first, last) == (0, 0) and moves == [("B", 0, 4, 1)] and added == 4
    copy0 = page(0, contents[0], layer=3)
    copy0.show()
    copy0.move(36, 198, at=anim.t + 0.3, duration=0.8)
    copy4 = page(4, contents[4], layer=3)
    copy4.show(at=anim.t + 0.4)
    copy4.move(116, 198, at=anim.t + 0.7, duration=0.8)
    anim.wait(1.8)
    copy0.hide()
    new0 = page(0, [], at=(36, 198), layer=3)
    new0.show()
    copy4.hide()
    new4 = page(4, ["I", "B"], at=(116, 198), layer=3)
    new4.show()
    anim.wait(2.6)
    anim.caption("No page is new, so nothing is written. The copies take the places of pages 0 and 4,\n"
                 "as pages that changed, which can't fail.")
    new0.move(place_x(0) + 4, 86, duration=0.8)
    new4.move(place_x(1) + 4, 86, at=anim.t + 0.2, duration=0.8)
    changed(new0, place_x(0) + 4, 86)
    changed(new4, place_x(1) + 4, 86)
    anim.wait(3.8)
    anim.caption("Split page 1: G goes to page 5, which is new. A page the split adds is written to the\n"
                 "file first, behind the pages it holds, into a block the table takes when the last is full.")
    (first, last), moves, _, _, added, _ = table.split_once()
    assert (first, last) == (1, 1) and moves == [("G", 1, 5, 0)] and added == 5
    copy1 = page(1, contents[1], layer=3)
    copy1.show()
    copy1.move(36, 198, at=anim.t + 0.3, duration=0.8)
    new5 = page(5, [], at=(116, 198), layer=3)
    new5.show(at=anim.t + 0.6)
    anim.wait(1.8)
    copy1.hide()
    new1 = page(1, [], at=(36, 198), layer=3)
    new1.show()
    new5.hide()
    filled5 = page(5, ["G"], at=(116, 198), layer=3)
    filled5.show()
    anim.wait(1.2)
    filled5.move(*file_xy(5), duration=0.9)
    anim.wait(2.6)
    anim.caption("Only then does page 1 take its place. That place holds page 4, which changed, so page 1\n"
                 "waits beside the cache. Had the write of page 5 failed, nothing would have changed.")
    new1.move(304, 86, duration=0.9)
    changed(new1, 304, 86)
    anim.wait(4.8)
    anim.caption("J goes into page 1 where it waits. The next split writes the pages out that wait first,\n"
                 "so no more than those of one change ever wait.")
    assert table.place("J")[0] == 1
    new1.hide(at=anim.t + 0.6)
    with_j = page(1, ["J"], at=(304, 86), layer=3)
    with_j.show(at=anim.t + 0.6)
    changed_mark[new1].hide(at=anim.t + 0.6)
    anim.wait(2.6)
    with_j.move(*file_xy(1), duration=0.9)
    on_disk[1].hide(at=anim.t + 0.6)
    anim.wait(2.6)
    anim.caption("So the pages stay in the one scratch file, which only grows, a page at a time: nothing\n"
                 "is copied when the table grows, and a split that fails leaves the table as it was.")
    anim.wait(0.6)
    anim.mark_poster()
    anim.wait(5.0)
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
