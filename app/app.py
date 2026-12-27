from app_events import VaultLocked
from power import start_vault_timer, stop_vault_timer
from power import check_vault_timeout, wake_screen
from credentials import clear_pin_state, get_pin_state
from usb_manager import USBManager
from cardputerfido import run_fido
from credential_manager import manage_credentials
#!/usr/bin/env python3

from menu import main_menu
from password_ui import read_password, ExitApplication
from credentials import (
    load_credentials,
    credentials,
    credential_vault
)
from presence import find_keyboard
from navigation import Navigation
from display import base_screen, render, font
from display import GREEN, WHITE, MUTED, RED, PANEL
from cryptography.exceptions import InvalidTag


from version import VERSION


def show_message(title, lines, color=GREEN):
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
        (160, 43),
        title,
        font=font(15, True),
        fill=color,
        anchor="mm"
    )

    for i, line in enumerate(lines):
        draw.text(
            (160, 70 + i * 19),
            line,
            font=font(12),
            fill=WHITE,
            anchor="mm"
        )

    draw.rectangle((0, 150, 319, 169), fill=PANEL)

    draw.text(
        (160, 160),
        "ENTER / ESC: Back",
        font=font(10),
        fill=MUTED,
        anchor="mm"
    )

    render(image)

    device = find_keyboard()

    try:
        device.grab()
        nav = Navigation(device)

        while True:
            action = nav.poll()

            if action == "EXIT":
                raise ExitApplication()

            if action in ("ENTER", "BACK"):
                return

    finally:
        device.close()



def lock_vault():
    stop_vault_timer()
    credentials.clear()
    clear_pin_state()
    credential_vault.key = None
    credential_vault.salt = None

    print("VAULT LOCKED", flush=True)


def unlock():
    if credential_vault.key is not None:
        return True

    try:
        load_credentials(password_reader=read_password)
        start_vault_timer()
        return True

    except InvalidTag:
        credential_vault.key = None

        show_message(
            "Unlock Failed",
            ["Incorrect password",
             "or damaged vault"],
            RED
        )

        return False

    except InterruptedError:
        credential_vault.key = None
        return False

    except ExitApplication:
        credential_vault.key = None
        raise

    except Exception:
        credential_vault.key = None

        show_message(
            "Error",
            ["Unable to unlock vault"],
            RED
        )

        return False


def main(usb_preflight=None):
    try:
        while True:
            try:
                selected = main_menu()

                if selected == 0:
                    if usb_preflight is not None and not usb_preflight():
                        lock_vault()
                        show_message("USB unavailable",
                                     ["FIDO interface required", "Check device setup"], RED)
                        continue
                    if unlock():
                        try:
                            try:
                                with USBManager() as device:
                                    run_fido(device)
                            finally:
                                lock_vault()

                        except (ExitApplication, VaultLocked):
                            raise

                        except Exception as e:
                            print("FIDO USB Error:", type(e).__name__, flush=True)

                            show_message(
                                "FIDO USB Error",
                                [
                                    "Check the USB switch",
                                    "and computer connection"
                                ],
                                RED
                            )

                elif selected == 1:
                    if unlock():
                        manage_credentials()

                elif selected == 2:
                    lock_vault()

                    try:
                        credential_vault.change_password(
                            password_reader=read_password
                        )

                        credentials.clear()
                        clear_pin_state()
                        credential_vault.key = None
                        credential_vault.salt = None
                        stop_vault_timer()

                        show_message(
                            "Password Updated",
                            [
                                "Vault encrypted successfully",
                                "Credentials preserved"
                            ]
                        )

                    except InvalidTag:
                        show_message(
                            "Error",
                            ["Incorrect current password",
                             "or damaged vault"],
                            RED
                        )

                    except InterruptedError:
                        pass

                    except ExitApplication:
                        raise

                    except ValueError as e:
                        show_message(
                            "Error",
                            [str(e)],
                            RED
                        )

                    except Exception:
                        credentials.clear()
                        clear_pin_state()
                        credential_vault.key = None
                        credential_vault.salt = None
                        stop_vault_timer()

                        show_message(
                            "Storage Error",
                            ["Check vault status"],
                            RED
                        )

                elif selected == 3:
                    if unlock():
                        pin = get_pin_state()

                        if pin.storage_failed:
                            pin_label = "Storage error"
                        elif not pin.is_set:
                            pin_label = "Not configured"
                        elif pin.status() == 0x32:
                            pin_label = "Blocked"
                        elif pin.status() == 0x34:
                            pin_label = "Temporarily blocked"
                        else:
                            pin_label = "Configured"

                        show_message(
                            "Device Information",
                            [
                                "FIDO2 / U2F / ES256",
                                f"Credentials: {len(credentials)}",
                                f"PIN: {pin_label}",
                                f"Retries remaining: {pin.retries}/8"
                            ],
                            RED if pin.storage_failed else GREEN
                        )

                elif selected == 4:
                    lock_vault()

                    show_message(
                        "Vault Locked",
                        ["Vault locked manually"]
                    )

                elif selected == 5:
                    break

            except VaultLocked:
                lock_vault()
                wake_screen()

                show_message(
                    "Vault Locked",
                    ["Locked due to inactivity",
                     "Enter password to continue"]
                )

    except ExitApplication:
        pass

    finally:
        lock_vault()

        print("CardputerFIDO closed", flush=True)



import os
import fcntl
import signal
import stat

INSTANCE_LOCK = "/run/cardputerfido-instance.lock"
MAINTENANCE_STATE = "/var/lib/cardputerfido-maintenance"


def handle_shutdown(signum, frame):
    raise ExitApplication()


def run_single_instance():

    fd = os.open(
        INSTANCE_LOCK,
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
        0o600
    )

    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022):
            print("ERROR: Unsafe application lock", flush=True)
            return 1

        try:
            fcntl.flock(
                fd,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:
            print(
                "ERROR: CardputerFIDO is already running",
                flush=True
            )
            return 1

        if any(os.path.lexists(os.path.join(MAINTENANCE_STATE, name))
               for name in ("pending.json", "blocked")):
            print("Maintenance recovery required", flush=True)
            return 1

        signal.signal(signal.SIGTERM, handle_shutdown)
        signal.signal(signal.SIGINT, handle_shutdown)

        main()

        return 0

    finally:
        os.close(fd)


if __name__ == "__main__":
    raise SystemExit(run_single_instance())
