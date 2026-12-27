from power import check_vault_timeout, touch_vault
from power import update_power, keyboard_activity
import time
import select

from evdev import ecodes

EXIT_HOLD = 2.0

KEYMAP = {
    ecodes.KEY_UP: "UP",
    ecodes.KEY_F: "UP",

    ecodes.KEY_DOWN: "DOWN",
    ecodes.KEY_X: "DOWN",

    ecodes.KEY_LEFT: "LEFT",
    ecodes.KEY_Z: "LEFT",

    ecodes.KEY_RIGHT: "RIGHT",
    ecodes.KEY_C: "RIGHT",

    ecodes.KEY_ENTER: "ENTER"
}


class Navigation:

    def __init__(self, device, *, track_held_escape=False):
        self.device = device
        self.esc_start = None
        if track_held_escape and ecodes.KEY_ESC in device.active_keys():
            self.esc_start = time.monotonic()

    def poll(self, timeout=0.05):

        update_power()
        check_vault_timeout()

        if self.esc_start is not None:
            elapsed = time.monotonic() - self.esc_start

            if elapsed >= EXIT_HOLD:
                self.esc_start = None
                return "EXIT"

        ready, _, _ = select.select(
            [self.device], [], [], timeout
        )

        if not ready:
            return None

        event = self.device.read_one()

        if event is None:
            return None

        if event.type != ecodes.EV_KEY:
            return None

        if event.value == 1:
            touch_vault()

            if keyboard_activity() and event.code != ecodes.KEY_ESC:
                return None

        if event.code == ecodes.KEY_ESC:

            if event.value == 1 and self.esc_start is None:
                self.esc_start = time.monotonic()

            elif event.value == 0:
                if self.esc_start is not None:
                    elapsed = (
                        time.monotonic() - self.esc_start
                    )

                    self.esc_start = None

                    if elapsed >= EXIT_HOLD:
                        return "EXIT"

                    return "BACK"

            return None

        if event.value == 1:
            return KEYMAP.get(event.code)

        return None

    def exit_progress(self):
        if self.esc_start is None:
            return 0.0

        return min(
            1.0,
            (time.monotonic() - self.esc_start) / EXIT_HOLD
        )
