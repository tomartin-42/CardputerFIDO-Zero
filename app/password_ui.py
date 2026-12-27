from navigation import EXIT_HOLD
from version import VERSION
import time
import select

from evdev import ecodes
from presence import find_keyboard
from display import base_screen, render, font
from display import GREEN, WHITE, MUTED, AMBER, PANEL

KEYS = {}

for letter in "abcdefghijklmnopqrstuvwxyz":
    code = getattr(ecodes, "KEY_" + letter.upper())
    KEYS[code] = (letter, letter.upper())

for normal, shifted in zip("1234567890", "!@#$%^&*()"):
    code = getattr(ecodes, "KEY_" + normal)
    KEYS[code] = (normal, shifted)

KEYS.update({
    ecodes.KEY_SPACE: (" ", " "),
    ecodes.KEY_MINUS: ("-", "_"),
    ecodes.KEY_EQUAL: ("=", "+"),
    ecodes.KEY_LEFTBRACE: ("[", "{"),
    ecodes.KEY_RIGHTBRACE: ("]", "}"),
    ecodes.KEY_BACKSLASH: ("\\", "|"),
    ecodes.KEY_SEMICOLON: (";", ":"),
    ecodes.KEY_APOSTROPHE: ("'", '"'),
    ecodes.KEY_GRAVE: ("`", "~"),
    ecodes.KEY_COMMA: (",", "<"),
    ecodes.KEY_DOT: (".", ">"),
    ecodes.KEY_SLASH: ("/", "?")
})

SHIFT_KEYS = {
    ecodes.KEY_LEFTSHIFT,
    ecodes.KEY_RIGHTSHIFT
}


SYMBOL_MODIFIER = ecodes.KEY_CD

SYMBOL_KEYS = {
    ecodes.KEY_LEFTBRACE: "!",
    ecodes.KEY_RIGHTBRACE: "@",
    ecodes.KEY_SEMICOLON: "#",
    ecodes.KEY_APOSTROPHE: "$",
    ecodes.KEY_GRAVE: "%",
    ecodes.KEY_BACKSLASH: "^",
    ecodes.KEY_COMMA: "&",
    ecodes.KEY_DOT: "*",
    ecodes.KEY_SLASH: "(",
    ecodes.KEY_MUHENKAN: ")"
}


from app_events import ExitApplication


def draw_password(title, password, shift=False):
    image, draw = base_screen()

    draw.rectangle((0, 0, 319, 27), fill=PANEL)

    draw.text(
        (10, 14),
        f"CardputerFIDO v{VERSION}",
        font=font(13, True),
        fill=GREEN,
        anchor="lm"
    )

    draw.text(
        (310, 14),
        "LOCKED",
        font=font(10),
        fill=AMBER,
        anchor="rm"
    )

    # Lock icon
    draw.arc(
        (150, 34, 170, 56),
        180, 360,
        fill=GREEN,
        width=2
    )

    draw.rounded_rectangle(
        (147, 45, 173, 65),
        radius=3,
        outline=GREEN,
        width=2
    )

    draw.text(
        (160, 80),
        title,
        font=font(14, True),
        fill=WHITE,
        anchor="mm"
    )

    draw.rounded_rectangle(
        (10, 93, 310, 126),
        radius=4,
        fill=PANEL,
        outline=GREEN
    )

    masked = "*" * min(len(password), 24)

    draw.text(
        (20, 109),
        masked,
        font=font(17),
        fill=WHITE,
        anchor="lm"
    )

    draw.text(
        (10, 140),
        f"{len(password)} characters",
        font=font(10),
        fill=MUTED,
        anchor="lm"
    )

    if shift:
        draw.text(
            (310, 140),
            "SHIFT",
            font=font(10, True),
            fill=AMBER,
            anchor="rm"
        )

    draw.rectangle((0, 150, 319, 169), fill=PANEL)

    draw.text(
        (8, 160),
        "ESC: Back",
        font=font(9),
        fill=MUTED,
        anchor="lm"
    )

    draw.text(
        (160, 160),
        "ESC 2s: Exit",
        font=font(9),
        fill=MUTED,
        anchor="mm"
    )

    draw.text(
        (312, 160),
        "ENTER: OK",
        font=font(9),
        fill=GREEN,
        anchor="rm"
    )

    render(image)


def read_password(title="Master Password"):
    device = find_keyboard()
    grabbed = False
    password = []
    shifts = set()
    esc_start = None

    try:
        device.grab()
        grabbed = True

        # Discard queued key presses.
        while True:
            try:
                list(device.read())
            except BlockingIOError:
                break

        held = set(device.active_keys())
        shifts = held & SHIFT_KEYS
        symbol_mode = SYMBOL_MODIFIER in held

        draw_password(title, password, bool(shifts))

        while True:
            ready, _, _ = select.select(
                [device], [], [], 0.05
            )

            if ready:
                for event in device.read():

                    if event.type != ecodes.EV_KEY:
                        continue

                    code = event.code
                    value = event.value

                    if code == SYMBOL_MODIFIER:
                        symbol_mode = value != 0
                        if value == 0:
                            held.discard(code)
                        continue

                    if code in SHIFT_KEYS:
                        if value == 0:
                            shifts.discard(code)
                        else:
                            shifts.add(code)

                    if value == 0:
                        held.discard(code)

                    if code == ecodes.KEY_ESC:
                        if value == 1 and code not in held:
                            esc_start = time.monotonic()

                        elif value == 0 and esc_start is not None:
                            elapsed = time.monotonic() - esc_start

                            if elapsed >= EXIT_HOLD:
                                raise ExitApplication()

                            return None

                        continue

                    if value != 1 or code in held:
                        if code in SHIFT_KEYS and value == 0:
                            draw_password(
                                title, password, bool(shifts)
                            )
                        continue

                    if esc_start is not None:
                        continue

                    if code == ecodes.KEY_ENTER:
                        return "".join(password)

                    elif code == ecodes.KEY_BACKSPACE:
                        if password:
                            password.pop()

                    elif symbol_mode and code in SYMBOL_KEYS:
                        if len(password) < 256:
                            password.append(SYMBOL_KEYS[code])

                    elif code in KEYS:
                        if len(password) < 256:
                            password.append(
                                KEYS[code][bool(shifts)]
                            )

                    draw_password(
                        title, password, bool(shifts)
                    )

            if esc_start is not None:
                if time.monotonic() - esc_start >= EXIT_HOLD:
                    raise ExitApplication()

    finally:
        password.clear()

        try:
            if grabbed:
                device.ungrab()
        finally:
            device.close()
