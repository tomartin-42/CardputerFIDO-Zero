"""Render the actual UI to files with a fictitious relying party and user."""
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
import display
import menu


def save(name):
    def write(image):
        assert image.size == (320, 170)
        image.save(ROOT / "screenshots" / name)
    return write


if __name__ == "__main__":
    (ROOT / "screenshots").mkdir(exist_ok=True)
    with patch.object(menu, "render", save("menu.png")):
        menu.draw_menu(0)
    with patch.object(display, "render", save("confirmation.png")):
        display.show_request("Authentication", "example.test", "Demo account")
