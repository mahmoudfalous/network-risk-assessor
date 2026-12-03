"""IP address validation utilities for the Mini Vulnerability Assessment Tool."""

from __future__ import annotations

import ipaddress
from typing import Tuple


def validate_ip_address(ip_text: str) -> Tuple[bool, str]:
    """Validate a single IPv4 or IPv6 address string.

    Args:
        ip_text: The raw IP address string entered by the user.

    Returns:
        A tuple of (is_valid, message). If valid, message is the normalized IP.
        If invalid, message explains why validation failed.
    """
    if not isinstance(ip_text, str):
        return False, "Target IP address must be text."

    cleaned = ip_text.strip()
    if not cleaned:
        return False, "Please enter a target IP address."

    # Reject CIDR notation, whitespace, or multiple targets for safety and simplicity.
    if "/" in cleaned or any(ch.isspace() for ch in cleaned):
        return (
            False,
            "Please enter a single IP address (e.g., 127.0.0.1 or 192.168.1.10), not a network range.",
        )

    try:
        parsed_ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return (
            False,
            f"'{cleaned}' is not a valid IP address. Example: 127.0.0.1 or 192.168.1.10.",
        )

    if parsed_ip.is_unspecified:
        return False, "Unspecified IP addresses (such as 0.0.0.0 or ::) cannot be scanned."

    return True, str(parsed_ip)

