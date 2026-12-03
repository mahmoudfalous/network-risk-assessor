"""Unit tests for IP address validation."""

from __future__ import annotations

import pytest

from validator import validate_ip_address


@pytest.mark.parametrize(
    "ip_input, expected_normalized",
    [
        ("127.0.0.1", "127.0.0.1"),
        ("  192.168.1.10  ", "192.168.1.10"),
        ("10.0.0.1", "10.0.0.1"),
        ("::1", "::1"),
        ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
    ],
)
def test_valid_ip_addresses(ip_input: str, expected_normalized: str) -> None:
    is_valid, message = validate_ip_address(ip_input)
    assert is_valid is True
    assert message == expected_normalized


@pytest.mark.parametrize(
    "invalid_input",
    [
        "",
        "   ",
        "999.999.999.999",
        "192.168.1",
        "192.168.1.1/24",
        "127.0.0.1 192.168.1.1",
        "example.com",
        "127.0.0.1; ls",
        "0.0.0.0",
        "::",
    ],
)
def test_invalid_ip_addresses(invalid_input: str) -> None:
    is_valid, message = validate_ip_address(invalid_input)
    assert is_valid is False
    assert isinstance(message, str) and len(message) > 0

