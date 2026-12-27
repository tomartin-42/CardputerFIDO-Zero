from version import VERSION
import cbor2
from u2f import process_apdu
from client_pin_handler import ClientPinHandler
from credentials import (
    get_pin_state,
    get_next_assertion,
    clear_assertions
)
import select
from presence import PresenceInterrupted, find_keyboard
from navigation import Navigation
from app_events import ExitApplication
import time
from display import show_ready
#!/usr/bin/env python3

import os
import struct
import secrets
from credentials import make_credential, get_assertion, load_credentials, credentials

DEVICE = "/dev/hidg2"
BROADCAST = 0xFFFFFFFF

channels = set()
pending = {}

HID_WRITE_TIMEOUT = 2.0
MAX_CHANNELS = 1024
PRESENCE_BATCH_SIZE = 16

def write_report(fd, report, deadline):
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HID response timed out")
        _, writable, _ = select.select([], [fd], [], remaining)
        if not writable:
            raise TimeoutError("HID response timed out")
        try:
            written = os.write(fd, report)
        except BlockingIOError:
            continue
        if written != len(report):
            raise OSError("Incomplete HID report")
        return

def send(fd, cid, cmd, payload):
    deadline = time.monotonic() + HID_WRITE_TIMEOUT
    header = struct.pack(">IBH", cid, cmd, len(payload))
    write_report(fd, (header + payload[:57]).ljust(64, bytes(1)), deadline)

    remaining = payload[57:]
    seq = 0

    while remaining:
        header = struct.pack(">IB", cid, seq)
        write_report(fd, (header + remaining[:59]).ljust(64, bytes(1)), deadline)
        remaining = remaining[59:]
        seq += 1

def presence_callback(fd, cid, *, cbor):
    """Poll HID during confirmation. Return False if reports may still be queued."""
    next_keepalive = 0

    def poll():
        nonlocal next_keepalive
        drained = False
        # Bound each drain so continuous traffic cannot starve the keyboard.
        for _ in range(PRESENCE_BATCH_SIZE):
            try:
                packet = os.read(fd, 64)
            except BlockingIOError:
                drained = True
                break
            if len(packet) != 64:
                raise OSError("Incomplete HID report")
            source, command, length = struct.unpack_from(">IBH", packet)
            if command == 0x91:
                if cbor and source == cid and length == 0:
                    raise PresenceInterrupted()
                continue
            if not command & 0x80:
                continue
            if source == cid and command == 0x86:
                if length == 8:
                    raise PresenceInterrupted(packet[7:15])
                error = 3
            elif source not in channels and not (source == BROADCAST and command == 0x86):
                error = 11
            else:
                error = 6
            send(fd, source, 0xBF, bytes([error]))

        if cbor and time.monotonic() >= next_keepalive:
            send(fd, cid, 0xBB, bytes([2]))
            next_keepalive = time.monotonic() + 0.1
        return drained

    return poll


def process(fd, cid, cmd, payload, pin_handler):
    try:
        dispatch(fd, cid, cmd, payload, pin_handler)
    except PresenceInterrupted as interruption:
        # The keyboard has been released. Only the original CBOR request
        # or the resynchronizing INIT receives a response.
        clear_assertions()
        if interruption.nonce is None:
            send(fd, cid, 0x90, bytes([0x2D]))
        else:
            dispatch(fd, cid, 0x86, interruption.nonce, pin_handler)
        show_ready(len(credentials))


def dispatch(fd, cid, cmd, payload, pin_handler):

    if not (cmd == 0x90 and payload == bytes([8])):
        clear_assertions()

    print(f"CMD={cmd:02X} LEN={len(payload)}", flush=True)

    if cmd == 0x86:
        if len(payload) != 8:
            send(fd, cid, 0xBF, bytes([3]))
            return

        if cid == BROADCAST:
            if len(channels) >= MAX_CHANNELS:
                send(fd, cid, 0xBF, bytes([6]))
                return
            new_cid = secrets.randbelow(0xFFFFFFFE) + 1
            while new_cid in channels:
                new_cid = secrets.randbelow(0xFFFFFFFE) + 1
            channels.add(new_cid)
        elif cid in channels:
            new_cid = cid
        else:
            send(fd, cid, 0xBF, bytes([11]))
            return

        response = payload + struct.pack(">I", new_cid)
        response += bytes([2, 0, 2, 0, 0x04])

        send(fd, cid, 0x86, response)
        print(f"INIT OK: {new_cid:08X}", flush=True)

    elif cmd == 0x81:
        send(fd, cid, cmd, payload)

    elif cmd == 0x83:
        result = process_apdu(
            payload,
            presence_callback(fd, cid, cbor=False),
            pin_handler
        )

        send(fd, cid, 0x83, result)

        print(
            "U2F STATUS:",
            result[-2:].hex().upper(),
            flush=True
        )

        show_ready(len(credentials))

    elif cmd == 0x90:
        if payload == bytes([4]):
            print("GET_INFO received", flush=True)

            info = bytes([0]) + cbor2.dumps({
                1: ["FIDO_2_0", "U2F_V2"],
                3: bytes(16),
                4: {
                    "rk": True,
                    "up": True,
                    "plat": False,
                    "clientPin": pin_handler.pin_state.is_set
                },
                5: 1024,
                6: [1]
            }, canonical=True)

            send(fd, cid, 0x90, info)
            print("GET_INFO OK", flush=True)

        elif payload[:1] == bytes([1]):
            result = make_credential(
                payload[1:],
                presence_callback(fd, cid, cbor=True),
                pin_handler
            )
            send(fd, cid, 0x90, result)

            if result[0] == 0:
                time.sleep(1)

            show_ready(len(credentials))

        elif payload[:1] == bytes([2]):
            result = get_assertion(
                payload[1:],
                presence_callback(fd, cid, cbor=True),
                pin_handler,
                channel=cid
            )
            send(fd, cid, 0x90, result)

            if result[0] == 0:
                time.sleep(1)

            show_ready(len(credentials))

        elif payload == bytes([8]):
            result = get_next_assertion(
                pin_handler,
                channel=cid
            )

            send(fd, cid, 0x90, result)

            print(
                "GET_NEXT_ASSERTION:",
                f"{result[0]:02X}",
                flush=True
            )

        elif payload[:1] == bytes([6]):
            result = pin_handler.handle(payload[1:])
            send(fd, cid, 0x90, result)

            print(
                "CLIENT_PIN status:",
                f"{result[0]:02X}",
                flush=True
            )

        else:
            print("CTAP pending:", payload[:1].hex(), flush=True)
            send(fd, cid, 0x90, bytes([1]))

    else:
        send(fd, cid, 0xBF, bytes([1]))


HID_TIMEOUT = 3.0


def expire_pending(fd):
    now = time.monotonic()

    for cid, state in list(pending.items()):
        if now >= state[4]:
            pending.pop(cid, None)
            clear_assertions()
            send(fd, cid, 0xBF, bytes([5]))


def receive_packet(fd, packet, pin_handler):

    if len(packet) != 64:
        return

    expire_pending(fd)

    cid = struct.unpack(">I", packet[:4])[0]
    cmd = packet[4]

    # CANCEL has no response and only applies during active CBOR processing.
    if cmd == 0x91:
        return

    if cid not in channels and not (
        cid == BROADCAST and cmd == 0x86
    ):
        send(fd, cid, 0xBF, bytes([11]))
        return

    if pending and cid not in pending:
        if cmd & 0x80:
            send(fd, cid, 0xBF, bytes([6]))
        return

    if cmd & 0x80:
        length = struct.unpack(">H", packet[5:7])[0]

        if length > 1024:
            pending.pop(cid, None)
            clear_assertions()
            send(fd, cid, 0xBF, bytes([3]))
            return

        if cid in pending:
            if cmd == 0x86 and length == 8:
                pending.pop(cid, None)
                clear_assertions()

            else:
                send(fd, cid, 0xBF, bytes([6]))
                return

        payload = packet[7:7 + min(length, 57)]

        if length <= 57:
            process(fd, cid, cmd, payload, pin_handler)

        else:
            clear_assertions()

            pending[cid] = [
                cmd, length, payload, 0,
                time.monotonic() + HID_TIMEOUT
            ]

        return

    if cid not in pending:
        return

    original, length, data, seq, deadline = pending[cid]

    if cmd != seq:
        pending.pop(cid, None)
        clear_assertions()
        send(fd, cid, 0xBF, bytes([4]))
        return

    data += packet[5:5 + min(59, length - len(data))]

    if len(data) >= length:
        pending.pop(cid, None)

        process(
            fd, cid, original,
            data[:length], pin_handler
        )

    else:
        pending[cid] = [
            original, length, data,
            seq + 1, deadline
        ]


def run_fido(device):
    pin_handler = ClientPinHandler(get_pin_state())

    clear_assertions()
    channels.clear()
    pending.clear()

    keyboard = None
    fd = None
    try:
        keyboard = find_keyboard()
        fd = os.open(device, os.O_RDWR | os.O_NONBLOCK)
        nav = Navigation(keyboard)

        print(f"CardputerFIDO v{VERSION}", flush=True)
        print("Waiting for FIDO requests...", flush=True)
        show_ready(len(credentials))
        while True:
            action = nav.poll(timeout=0)

            if action == "EXIT":
                raise ExitApplication()

            if action == "BACK":
                print("Leaving USB mode", flush=True)
                return

            ready, _, _ = select.select(
                [fd], [], [], 0.05
            )

            expire_pending(fd)

            if not ready:
                continue

            try:
                packet = os.read(fd, 64)
            except BlockingIOError:
                continue

            if len(packet) != 64:
                continue

            receive_packet(fd, packet, pin_handler)

    except KeyboardInterrupt:
        print("CardputerFIDO stopped")

    finally:
        clear_assertions()
        pin_handler.invalidate_token()

        channels.clear()
        pending.clear()

        try:
            if fd is not None:
                os.close(fd)
        finally:
            if keyboard is not None:
                keyboard.close()


if __name__ == "__main__":
    try:
        load_credentials()
        run_fido(DEVICE)

    except Exception as e:
        print("Error:", type(e).__name__, flush=True)
        raise SystemExit(1)
