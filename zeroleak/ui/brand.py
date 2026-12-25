"""The ZeroLeak symbol: a shield that carries a zero, and the opening of the zero is a drop.

``python -m zeroleak.ui.brand`` draws app.ico again after a change.

Everything is drawn from one set of shapes on a 100 x 100 grid. The same shapes are used as
SVG in ``web/index.html``; change both together.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

ICON_FILE = Path(__file__).resolve().parent / "app.ico"
ICON_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)

GREEN = (46, 196, 143)
_WHITE = (255, 255, 255)
_SAMPLES = 8

Point = tuple[float, float]


def _curve(start: Point, first: Point, second: Point, end: Point, steps: int = 40) -> list[Point]:
    """Points of a cubic Bezier curve, the same kind SVG draws with ``C``."""
    points = []
    for i in range(steps + 1):
        t = i / steps
        a, b, c, d = (1 - t) ** 3, 3 * t * (1 - t) ** 2, 3 * t * t * (1 - t), t**3
        points.append(tuple(a * p + b * q + c * r + d * s for p, q, r, s in zip(start, first, second, end, strict=True)))
    return points


def _mirror(right: list[Point]) -> list[Point]:
    """Complete a shape whose right half runs from the top to the bottom."""
    return right + [(100 - x, y) for x, y in reversed(right)]


# Right halves, from the top centre to the bottom centre
_SHIELD_RIGHT = (
    _curve((50, 3), (60, 11), (73, 15), (85, 15))
    + _curve((85, 15), (89, 15), (91, 17), (91, 21))
    + _curve((91, 21), (91, 60), (80, 84), (50, 97))
)
_DROP_RIGHT = _curve((50, 30), (54, 39), (61, 46), (61, 55)) + _curve((61, 55), (61, 62), (56, 66), (50, 66))
_ZERO = (50, 49, 24, 32)  # centre, horizontal and vertical radius


def draw(size: int, color: tuple[int, int, int] = GREEN) -> Any:
    """The symbol as a Pillow image with a transparent background."""
    from PIL import Image, ImageDraw

    large = size * _SAMPLES
    scale = large / 100

    def place(points: list[Point]) -> list[Point]:
        return [(x * scale, y * scale) for x, y in points]

    shade = tuple(int(c * 0.8) for c in color)
    outline = _mirror(_SHIELD_RIGHT)
    image = Image.new("RGBA", (large, large), (*color, 0))
    pen = ImageDraw.Draw(image)
    pen.polygon(place(outline), fill=(*color, 255))
    pen.polygon(place([*_SHIELD_RIGHT, (50, 3)]), fill=(*shade, 255))
    x, y, wide, high = _ZERO
    if size <= 24:
        wide += 3  # a little heavier, so the zero stays closed around the drop in the smallest icons
    pen.ellipse([(x - wide) * scale, (y - high) * scale, (x + wide) * scale, (y + high) * scale], fill=(*_WHITE, 255))
    pen.polygon(place(_mirror(_DROP_RIGHT)), fill=(*shade, 255))
    return image.resize((size, size), Image.Resampling.LANCZOS)


def write_icon(path: Path = ICON_FILE) -> None:
    """Write a Windows .ico with every size Explorer, the taskbar and the title bar ask for."""
    images = [draw(size) for size in reversed(ICON_SIZES)]
    images[0].save(path, format="ICO", sizes=[i.size for i in images], append_images=images[1:], bitmap_format="bmp")


if __name__ == "__main__":
    write_icon()
