from pathlib import Path
import time

BACKLIGHT = Path("/sys/class/backlight/backlight")

DEFAULT_BRIGHTNESS = 50
DIM_BRIGHTNESS = 15
DIM_TIMEOUT = 30
SLEEP_TIMEOUT = 60

last_activity = time.monotonic()
screen_state = "awake"


def get_brightness():
    return int((BACKLIGHT / "brightness").read_text())


def set_brightness(value):
    maximum = int(
        (BACKLIGHT / "max_brightness").read_text()
    )
    value = max(0, min(maximum, int(value)))
    (BACKLIGHT / "brightness").write_text(str(value))


def wake_screen():
    global last_activity, screen_state

    last_activity = time.monotonic()

    if screen_state != "awake" or get_brightness() == 0:
        set_brightness(DEFAULT_BRIGHTNESS)

    screen_state = "awake"


def sleep_screen():
    global screen_state

    set_brightness(0)
    screen_state = "asleep"


def idle_seconds():
    return time.monotonic() - last_activity


def update_power():
    global screen_state

    elapsed = idle_seconds()

    if elapsed >= SLEEP_TIMEOUT:
        if screen_state != "asleep":
            sleep_screen()

    elif elapsed >= DIM_TIMEOUT:
        if screen_state == "awake":
            set_brightness(DIM_BRIGHTNESS)
            screen_state = "dimmed"

    return screen_state


def keyboard_activity():
    was_inactive = screen_state != "awake"

    wake_screen()

    # Consume the first key press on wake.
    return was_inactive


VAULT_TIMEOUT = 300

vault_activity = None


def start_vault_timer():
    global vault_activity
    vault_activity = time.monotonic()


def stop_vault_timer():
    global vault_activity
    vault_activity = None


def touch_vault():
    global vault_activity

    if vault_activity is not None:
        vault_activity = time.monotonic()


def check_vault_timeout():
    from app_events import VaultLocked

    if vault_activity is not None:
        elapsed = time.monotonic() - vault_activity

        if elapsed >= VAULT_TIMEOUT:
            raise VaultLocked()
