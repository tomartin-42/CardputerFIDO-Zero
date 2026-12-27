from credentials import credentials, save_credentials
from presence import find_keyboard
from navigation import Navigation
from password_ui import ExitApplication

from display import (
    base_screen, render, font,
    GREEN, WHITE, MUTED, RED, PANEL, AMBER, fit_text
)


def shorten(text, limit=34):
    text = str(text)
    text = "".join(
        c if c.isprintable() else "?"
        for c in text
    )

    if len(text) > limit:
        return text[:limit - 3] + "..."

    return text


def screen(title):
    image, draw = base_screen()

    draw.rectangle((0, 0, 319, 27), fill=PANEL)

    draw.text(
        (10, 14), title,
        font=font(13, True),
        fill=GREEN, anchor="lm"
    )

    return image, draw


def footer(draw, text):
    draw.rectangle((0, 150, 319, 169), fill=PANEL)

    draw.text(
        (160, 160), text,
        font=font(9),
        fill=MUTED, anchor="mm"
    )



def credential_type(entry):
    if entry.get("protocol") == "u2f":
        return "U2F"

    if entry.get("resident", False):
        return "PASSKEY"

    return "FIDO2"


def draw_list(items, selected):
    image, draw = screen("Manage Credentials")

    if not items:
        draw.text(
            (160, 85),
            "No credentials",
            font=font(15),
            fill=MUTED, anchor="mm"
        )
    else:
        start = (selected // 3) * 3

        for i, cid in enumerate(items[start:start + 3]):
            index = start + i
            entry = credentials[cid]
            y = 31 + i * 38

            active = index == selected

            if active:
                draw.rounded_rectangle(
                    (7, y, 313, y + 35),
                    radius=4, fill="#214d34"
                )

            draw.text(
                (15, y + 10),
                fit_text(
                    draw, entry["rp"], 205, font(13, True)
                ),
                font=font(13, True),
                fill=GREEN if active else WHITE,
                anchor="lm"
            )

            draw.text(
                (303, y + 10),
                credential_type(entry),
                font=font(9, True),
                fill=AMBER,
                anchor="rm"
            )

            draw.text(
                (15, y + 25),
                fit_text(
                    draw, entry["user"].get("name", ""),
                    286, font(10)
                ),
                font=font(10),
                fill=MUTED, anchor="lm"
            )

        draw.text(
            (310, 14),
            f"{selected + 1}/{len(items)}",
            font=font(10),
            fill=MUTED, anchor="rm"
        )

    footer(draw, "F/X: Navigate | ENTER: View | ESC: Back")
    render(image)


def draw_details(cid):
    entry = credentials[cid]

    image, draw = screen("Credential Details")

    lines = [
        ("Domain", shorten(entry["rp"])),
        ("User", shorten(entry["user"].get("name", ""))),
        ("Counter", str(entry["counter"])),
        ("Type", "U2F" if entry.get("protocol") == "u2f"
         else "PASSKEY" if entry.get("resident", False)
         else "FIDO2")
    ]

    for i, (label, value) in enumerate(lines):
        y = 30 + i * 29

        draw.text(
            (10, y), label,
            font=font(10), fill=MUTED
        )

        draw.text(
            (10, y + 14),
            fit_text(draw, value, 300, font(13, True)),
            font=font(13, True), fill=WHITE
        )

    footer(draw, "ENTER: Delete | ESC: Back")
    render(image)


def draw_delete(cid):
    image, draw = screen("Delete Credential")

    draw.text(
        (160, 50),
        "CONFIRM DELETION",
        font=font(15, True),
        fill=RED, anchor="mm"
    )

    draw.text(
        (160, 78),
        shorten(credentials[cid]["rp"]),
        font=font(13),
        fill=WHITE, anchor="mm"
    )

    draw.text(
        (160, 110),
        "This action cannot be undone",
        font=font(11),
        fill=RED, anchor="mm"
    )

    footer(draw, "ENTER: Delete | ESC: Cancel")
    render(image)


def next_action(nav):
    while True:
        action = nav.poll()

        if action == "EXIT":
            raise ExitApplication()

        if action:
            return action


def manage_credentials():
    device = find_keyboard()
    selected = 0

    try:
        device.grab()
        nav = Navigation(device)

        while True:
            items = sorted(
                credentials,
                key=lambda cid: (
                    credentials[cid]["rp"],
                    str(credentials[cid]["user"].get("name", ""))
                )
            )

            selected = min(
                selected, max(0, len(items) - 1)
            )

            draw_list(items, selected)
            action = next_action(nav)

            if action == "BACK":
                return

            if not items:
                continue

            if action == "UP":
                selected = (selected - 1) % len(items)

            elif action == "DOWN":
                selected = (selected + 1) % len(items)

            elif action == "ENTER":
                cid = items[selected]

                draw_details(cid)

                while True:
                    action = next_action(nav)

                    if action == "BACK":
                        break

                    if action == "ENTER":
                        draw_delete(cid)

                        while True:
                            action = next_action(nav)

                            if action == "BACK":
                                break

                            if action == "ENTER":
                                entry = credentials.pop(cid)

                                try:
                                    save_credentials()
                                except Exception:
                                    credentials[cid] = entry
                                    raise

                                print(
                                    "Credential deleted",
                                    flush=True
                                )
                                break

                        break

    finally:
        device.close()
