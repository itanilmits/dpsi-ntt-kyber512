"""Loads a program onto the NUCLEO-L4R5ZI (copy to the ST-LINK USB drive, Windows) and records its serial output.
Used by DPSINTT/cortex_m4/board/run_dpsintt_board.py and board_review/run_review_board.py. Needs pyserial."""
import shutil
import sys
import time
from pathlib import Path

import serial
from serial.tools import list_ports

DRIVE_LABEL = "NODE_L4R5ZI"


def find_drive():
    import ctypes
    for letter in "DEFGHIJKLMNOPQRSTUVWXYZ":
        root = f"{letter}:\\"
        name = ctypes.create_unicode_buffer(64)
        if ctypes.windll.kernel32.GetVolumeInformationW(root, name, 64, None, None, None, None, 0):
            if name.value.upper() == DRIVE_LABEL:
                return Path(root)
    return None


def find_port():
    for p in list_ports.comports():
        if p.vid == 0x0483:                       # STMicroelectronics ST-LINK VCP
            return p.device
    sys.exit("ST-LINK virtual COM port not found - is the board plugged in?")


def flash(binfile):
    drive = find_drive()
    if drive is None:
        sys.exit(f"USB drive {DRIVE_LABEL} not found")
    print(f"flashing {binfile.name} -> {drive} (ST-LINK mass-storage programming)")
    shutil.copyfile(binfile, drive / binfile.name)
    t0 = time.time()                              # the drive disappears while programming, then returns
    time.sleep(3)
    while time.time() - t0 < 60:
        d = find_drive()
        if d is not None:
            fail = d / "FAIL.TXT"
            if fail.exists():
                sys.exit("ST-LINK reported a programming error:\n" + fail.read_text(errors="replace"))
            return
        time.sleep(1)
    sys.exit("drive did not come back after programming")


def capture(port, timeout=900):
    lines = []
    with serial.Serial(port, 115200, timeout=1) as s:
        s.reset_input_buffer()
        t0 = time.time()
        while time.time() - t0 < 30:              # wait for READY (sent every 0.5 s)
            if s.readline().strip() == b"READY":
                break
        else:
            sys.exit("no READY from the board - press the black RESET button and retry")
        time.sleep(0.6)
        s.reset_input_buffer()
        s.write(b"s")
        t0 = time.time()
        while time.time() - t0 < timeout:
            raw = s.readline()
            if not raw:
                continue
            line = raw.decode("ascii", "replace").rstrip("\r\n")
            if line == "READY":                   # start byte lost: send again
                s.write(b"s")
                continue
            lines.append(line)
            if line.startswith(("BENCH,", "#", "RESULT", "FAULT")):
                print("  ", line)
            if line.startswith("#EXIT"):
                return lines
    sys.exit("timeout waiting for #EXIT")
