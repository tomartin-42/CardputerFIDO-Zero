from functools import lru_cache
import numpy as np
from power import wake_screen
from version import VERSION
import os
import struct

from PIL import Image, ImageDraw, ImageFont

WIDTH = 320
HEIGHT = 170
FRAMEBUFFER = "/dev/fb_lcd"

BG = "#101613"
PANEL = "#1c2a22"
GREEN = "#62e99b"
WHITE = "#ffffff"
MUTED = "#a9b5ad"
RED = "#ff9999"
AMBER = "#eac77a"


@lru_cache(maxsize=64)
def font(size, bold=False):
    name = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"

    try:
        return ImageFont.truetype(name, size)
    except OSError:
        return ImageFont.load_default()



def rgb565_bytes(image):
    pixels = np.asarray(image, dtype=np.uint16)

    r = pixels[:, :, 0]
    g = pixels[:, :, 1]
    b = pixels[:, :, 2]

    packed = (
        ((r >> 3) << 11)
        | ((g >> 2) << 5)
        | (b >> 3)
    )

    return packed.astype("<u2").tobytes()


def render(image):
    wake_screen()
    image = image.convert("RGB")

    if image.size != (WIDTH, HEIGHT):
        raise ValueError("Invalid resolution")

    raw = rgb565_bytes(image)

    with open(FRAMEBUFFER, "r+b", buffering=0) as fb:
        fb.seek(0)
        written = fb.write(raw)

        if written != len(raw):
            raise IOError("Incomplete framebuffer write")


def base_screen(status="USB"):
    image = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(image)

    draw.rectangle((0, 0, 319, 27), fill=PANEL)

    draw.text(
        (10, 14),
        f"CardputerFIDO v{VERSION}",
        font=font(13, True),
        fill=GREEN,
        anchor="lm"
    )

    draw.ellipse((269, 11, 275, 17), fill=GREEN)

    draw.text(
        (282, 14),
        status,
        font=font(10),
        fill=GREEN,
        anchor="lm"
    )

    return image, draw


def show_ready(count=0):
    image, draw = base_screen()

    draw.polygon(
        [(140, 47), (160, 40), (180, 47),
         (180, 66), (174, 80), (160, 94),
         (146, 80), (140, 66)],
        fill="#1b3729",
        outline=GREEN,
        width=2
    )

    draw.line(
        [(149, 65), (157, 73), (172, 55)],
        fill=GREEN,
        width=3
    )

    draw.text(
        (160, 113),
        "USB READY",
        font=font(19, True),
        fill=WHITE,
        anchor="mm"
    )

    draw.text(
        (160, 133),
        "Waiting for FIDO2 / U2F",
        font=font(11),
        fill=MUTED,
        anchor="mm"
    )

    draw.rectangle((0, 146, 319, 169), fill=PANEL)

    draw.text(
        (10, 158),
        f"Credentials: {count}",
        font=font(10),
        fill=MUTED,
        anchor="lm"
    )

    draw.text(
        (310, 158),
        "VAULT UNLOCKED",
        font=font(10),
        fill=GREEN,
        anchor="rm"
    )

    render(image)


if __name__ == "__main__":
    show_ready(1)
    print("DISPLAY OK")


def fit_font(draw, text, max_width, size=22, minimum=10):
    for n in range(size, minimum - 1, -1):
        f = font(n, True)
        if draw.textlength(text, font=f) <= max_width:
            return f

    return font(minimum, True)



def fit_text(draw, text, max_width, selected_font):
    text = str(text)

    text = "".join(
        char if char.isprintable() else "?"
        for char in text
    )

    if draw.textlength(text, font=selected_font) <= max_width:
        return text

    while text:
        text = text[:-1]

        if draw.textlength(
            text + "...", font=selected_font
        ) <= max_width:
            return text + "..."

    return "..."


def request_id_lines(operation, rp_id):
    if operation in (
        "U2F Registration",
        "U2F Authentication"
    ):
        if (
            len(rp_id) != 64
            or any(
                c not in "0123456789abcdef"
                for c in rp_id
            )
        ):
            return None

        return [rp_id[:32], rp_id[32:]]

    return [rp_id]


def show_request(operation, rp_id, user, remaining=20, timeout=20):
    image, draw = base_screen()

    rp_lines = request_id_lines(operation, rp_id)
    user_font = fit_font(draw, user, 296, 12)

    rp_font = fit_font(
        draw,
        max(rp_lines, key=lambda line: draw.textlength(
            line, font=font(22, True)
        )) if rp_lines else "",
        296,
        14 if rp_lines and len(rp_lines) == 2 else 22
    )

    # Do not silently truncate the RP on an approval screen.
    if (
        rp_lines is None
        or any(not char.isprintable() for char in rp_id)
        or any(
            draw.textlength(line, font=rp_font) > 296
            for line in rp_lines
        )
    ):
        draw.text(
            (160, 65),
            "REQUEST REJECTED",
            font=font(16, True),
            fill=RED,
            anchor="mm"
        )
        draw.text(
            (160, 95),
            "Cannot display full domain",
            font=font(12),
            fill=WHITE,
            anchor="mm"
        )
        render(image)
        return False

    draw.text(
        (160, 43),
        operation.upper(),
        font=font(11, True),
        fill=AMBER,
        anchor="mm"
    )

    if len(rp_lines) == 2:
        for i, line in enumerate(rp_lines):
            draw.text(
                (160, 62 + i * 16),
                line,
                font=rp_font,
                fill=WHITE,
                anchor="mm"
            )
    else:
        draw.text(
            (160, 69),
            rp_id,
            font=rp_font,
            fill=WHITE,
            anchor="mm"
        )

    draw.text(
        (160, 91),
        fit_text(draw, user, 296, user_font),
        font=user_font,
        fill=MUTED,
        anchor="mm"
    )

    draw.rounded_rectangle(
        (10, 106, 155, 137),
        radius=4,
        fill="#214d34"
    )

    draw.rounded_rectangle(
        (165, 106, 310, 137),
        radius=4,
        fill="#432626"
    )

    draw.text(
        (82, 121),
        "ENTER: APPROVE",
        font=font(11, True),
        fill=GREEN,
        anchor="mm"
    )

    draw.text(
        (237, 121),
        "ESC: REJECT",
        font=font(11, True),
        fill=RED,
        anchor="mm"
    )

    progress = max(0, min(1, remaining / timeout))

    draw.rectangle(
        (10, 146, 310, 151),
        fill="#34443b"
    )

    draw.rectangle(
        (10, 146, 10 + int(300 * progress), 151),
        fill=GREEN if remaining > 5 else RED
    )

    draw.text(
        (10, 162),
        "FIDO2 / U2F / ES256",
        font=font(9),
        fill=MUTED,
        anchor="lm"
    )

    draw.text(
        (310, 162),
        f"{remaining:.0f} s",
        font=font(10),
        fill=AMBER,
        anchor="rm"
    )

    render(image)
    return True


def show_result(approved, rp_id):
    image, draw = base_screen()

    color = GREEN if approved else RED

    draw.ellipse(
        (135, 40, 185, 90),
        outline=color,
        width=3
    )

    if approved:
        draw.line(
            [(145, 65), (156, 76), (176, 54)],
            fill=color,
            width=4
        )
    else:
        draw.line((147, 52, 173, 78), fill=color, width=4)
        draw.line((173, 52, 147, 78), fill=color, width=4)

    draw.text(
        (160, 112),
        "APPROVED" if approved else "REJECTED",
        font=font(20, True),
        fill=color,
        anchor="mm"
    )

    draw.text(
        (160, 138),
        fit_text(draw, rp_id, 296, font(12, True)),
        font=font(12, True),
        fill=MUTED,
        anchor="mm"
    )

    render(image)
