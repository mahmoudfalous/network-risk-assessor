"""Application entry point for the Mini Vulnerability Assessment Tool."""

from __future__ import annotations

import sys


def main() -> int:
    """Start the Tkinter desktop application with friendly error handling."""
    try:
        from gui import launch_gui
    except ModuleNotFoundError as exc:
        if "tkinter" in str(exc).lower() or "_tkinter" in str(exc).lower():
            print(
                "Error: Tkinter is not installed for this Python environment.\n"
                "On Ubuntu/Debian, install it with:\n"
                "    sudo apt update && sudo apt install python3-tk",
                file=sys.stderr,
            )
            return 1
        raise

    try:
        launch_gui()
    except Exception as exc:
        print(f"Application error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

