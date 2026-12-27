from navigation import Navigation
from credentials import credential_vault
from display import AMBER
from version import VERSION
from evdev import ecodes
from presence import find_keyboard
from display import base_screen, render, font
from display import GREEN, WHITE, MUTED, PANEL

OPTIONS = [
    "Start USB Security Key",
    "Manage Credentials",
    "Change Master Password",
    "Device Information",
    "Lock Vault",
    "Exit"
]


def draw_menu(selected, exit_step=0):
    image, draw = base_screen("MENU")

    draw.rectangle((0, 0, 319, 27), fill=PANEL)

    draw.text(
        (10, 14),
        f"CardputerFIDO v{VERSION}",
        font=font(13, True),
        fill=GREEN,
        anchor="lm"
    )

    unlocked = credential_vault.key is not None

    draw.text(
        (310, 14),
        "UNLOCKED" if unlocked else "LOCKED",
        font=font(9, True),
        fill=GREEN if unlocked else AMBER,
        anchor="rm"
    )

    for i, option in enumerate(OPTIONS):
        y = 31 + i * 19
        active = i == selected

        if active:
            draw.rounded_rectangle(
                (7, y, 313, y + 18),
                radius=4,
                fill="#214d34"
            )

            draw.polygon(
                [(14, y + 4), (14, y + 14), (21, y + 9)],
                fill=GREEN
            )

        draw.text(
            (29, y + 9),
            option,
            font=font(12, active),
            fill=GREEN if active else WHITE,
            anchor="lm"
        )

    draw.rectangle((0, 150, 319, 169), fill=PANEL)

    if exit_step:
        draw.text((8, 160), "Hold ESC to exit", font=font(10, True),
                  fill=AMBER, anchor="lm")
        draw.rectangle((111, 157, 311, 163), outline=MUTED)
        draw.rectangle((112, 158, 111 + 10 * exit_step, 162), fill=AMBER)
        render(image)
        return

    draw.text(
        (8, 160),
        "F/X: Navigate",
        font=font(10),
        fill=MUTED,
        anchor="lm"
    )

    draw.text(
        (160, 160),
        "ENTER: OK",
        font=font(10),
        fill=MUTED,
        anchor="mm"
    )

    draw.text(
        (312, 160),
        "ESC 2s: Exit",
        font=font(10),
        fill=MUTED,
        anchor="rm"
    )

    render(image)


def main_menu():
    selected = 0
    device = find_keyboard()
    grabbed = False

    try:
        device.grab()
        grabbed = True

        nav = Navigation(device, track_held_escape=True)
        last_frame = None

        while True:
            # Redraw at most twenty times per hold, with immediate feedback.
            step = 0
            if nav.esc_start is not None:
                step = min(20, 1 + int(nav.exit_progress() * 20))
            if (selected, step) != last_frame:
                draw_menu(selected, step)
                last_frame = (selected, step)

            action = nav.poll()
            if action == "EXIT":
                return len(OPTIONS) - 1
            if nav.esc_start is not None:
                continue
            if action == "UP":
                selected = (selected - 1) % len(OPTIONS)

            elif action == "DOWN":
                selected = (selected + 1) % len(OPTIONS)

            elif action == "ENTER":
                return selected

    finally:
        try:
            if grabbed:
                device.ungrab()
        finally:
            device.close()


if __name__ == "__main__":
    selected = main_menu()
    print("Selected option:", OPTIONS[selected])
