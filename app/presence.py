from navigation import EXIT_HOLD
from power import touch_vault, check_vault_timeout
from app_events import VaultLocked
from app_events import ExitApplication
from display import show_request, show_result
import time
import select

from evdev import InputDevice, list_devices, ecodes


class PresenceInterrupted(Exception):
    """The host cancelled the request or resynchronized the channel."""

    def __init__(self, nonce=None):
        super().__init__()
        self.nonce = nonce


def find_keyboard():
    for path in list_devices():
        device = InputDevice(path)

        if device.name == "tca8418c":
            return device

        device.close()

    raise RuntimeError("Physical keyboard not found")


def confirm_presence(
    keepalive=lambda: None,
    timeout=20,
    operation="Authentication",
    rp_id="",
    user=""
):
    device = None
    grabbed = False

    try:
        device = find_keyboard()

        # Grab the keyboard exclusively during confirmation.
        device.grab()
        grabbed = True

        # Discard queued events.
        while True:
            try:
                list(device.read())
            except BlockingIOError:
                break

        # Ignore keys already held down.
        held = set(device.active_keys())

        print("ENTER: Approve | ESC: Reject", flush=True)

        if not show_request(
            operation, rp_id, user, timeout, timeout
        ):
            print("Request cannot be displayed safely", flush=True)
            return False

        deadline = time.monotonic() + timeout
        last_second = timeout
        esc_start = None

        while time.monotonic() < deadline:
            check_vault_timeout()
            if esc_start is not None:
                if time.monotonic() - esc_start >= EXIT_HOLD:
                    raise ExitApplication()

            keepalive()

            remaining = max(0, deadline - time.monotonic())
            second = int(remaining + 0.999)

            if second != last_second:
                show_request(
                    operation,
                    rp_id,
                    user,
                    second,
                    timeout
                )
                last_second = second

            ready, _, _ = select.select([device], [], [], 0.1)

            if not ready:
                continue

            for event in device.read():

                if event.type != ecodes.EV_KEY:
                    continue

                if event.code == ecodes.KEY_ESC:

                    if event.value == 1 and event.code not in held:
                        esc_start = time.monotonic()

                    elif event.value == 0:
                        held.discard(event.code)

                        if esc_start is not None:
                            elapsed = time.monotonic() - esc_start

                            if elapsed >= EXIT_HOLD:
                                raise ExitApplication()

                            print("Physically rejected", flush=True)
                            show_result(False, rp_id)
                            return False

                    continue

                if event.value == 0:
                    held.discard(event.code)
                    continue

                if esc_start is not None:
                    continue

                if event.value != 1 or event.code in held:
                    continue

                if event.code == ecodes.KEY_ENTER:
                    # Check for a host cancellation queued during the keyboard wait.
                    if keepalive() is False or time.monotonic() >= deadline:
                        continue
                    touch_vault()
                    print("Physically approved", flush=True)
                    show_result(True, rp_id)
                    return True



        show_result(False, rp_id)
        print("Authorization timed out", flush=True)
        return False

    except (ExitApplication, VaultLocked, PresenceInterrupted):
        raise

    except Exception as e:
        print("Physical presence error:", type(e).__name__, flush=True)
        return False

    finally:
        if device is not None:
            try:
                if grabbed:
                    device.ungrab()
            finally:
                device.close()
