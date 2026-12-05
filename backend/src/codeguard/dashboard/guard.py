"""Streamlit-free decision logic for the dashboard's network-exposure guard (unit-testable)."""
from __future__ import annotations

from typing import Optional

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def binding_problem(address: Optional[object], launched_by_cli: bool) -> Optional[str]:
    """Return an error message if the dashboard must refuse to serve, else None.

    * an explicit non-loopback ``server.address`` is always refused;
    * an UNSET address means Streamlit listens on all interfaces, so it is refused unless the validated
      ``codeguard dashboard`` launcher (which always passes an explicit loopback address) started it.
    """
    addr = str(address or "").strip().strip("[]").lower()
    if addr and addr not in LOOPBACK:
        return (f"Refusing to run: Streamlit is listening on '{addr}'. The CodeGuard dashboard has no authentication and must "
                "only listen on 127.0.0.1, localhost or ::1. Start it with `codeguard dashboard`.")
    if not addr and not launched_by_cli:
        return ("Refusing to run: no listening address is configured, so Streamlit would listen on ALL interfaces. Start the "
                "dashboard with `codeguard dashboard`, or set server.address = \"127.0.0.1\".")
    return None
