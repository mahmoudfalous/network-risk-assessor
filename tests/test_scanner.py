"""Unit tests for Nmap command building, XML parsing, live streaming, and cancellation."""

from __future__ import annotations

import io
import threading
import time
from typing import List
from unittest.mock import patch

import pytest

from scanner import (
    ScanCancelled,
    ScanError,
    build_nmap_command,
    parse_discovered_port_line,
    parse_nmap_xml,
    run_nmap_scan,
)


SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -v -sV -T3 -oX out.xml 127.0.0.1" version="7.98">
  <host>
    <status state="up" reason="localhost-response"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Ubuntu Linux"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed" reason="reset"/>
        <service name="http"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="filtered" reason="no-response"/>
        <service name="mysql"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="open" reason="syn-ack"/>
        <service name="http-proxy"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class FakePopen:
    """Minimal fake subprocess.Popen for deterministic unit testing."""

    def __init__(
        self,
        command: List[str],
        stdout_text: str = "",
        stderr_text: str = "",
        returncode: int = 0,
        xml_content: str = "",
        hang_seconds: float = 0.0,
    ) -> None:
        self.command = command
        self.stdout = io.StringIO(stdout_text)
        self.stderr = io.StringIO(stderr_text)
        self.returncode = returncode
        self._terminated = False
        self._hang_seconds = hang_seconds

        # Write XML to the -oX path if present in the command.
        if xml_content and "-oX" in command:
            xml_path = command[command.index("-oX") + 1]
            with open(xml_path, "w", encoding="utf-8") as handle:
                handle.write(xml_content)

        if hang_seconds > 0:
            self.stdout = self._slow_stdout(hang_seconds)

    def _slow_stdout(self, duration: float):
        """Return a file-like iterator that blocks until terminated or duration elapses."""
        fake_self = self

        class SlowStream:
            def __iter__(self):
                end = time.monotonic() + duration
                while time.monotonic() < end and not fake_self._terminated:
                    time.sleep(0.05)
                return iter(())

            def close(self) -> None:
                pass

        return SlowStream()

    def poll(self):
        if self._terminated:
            return -15
        return self.returncode

    def terminate(self) -> None:
        self._terminated = True

    def kill(self) -> None:
        self._terminated = True

    def wait(self, timeout=None) -> int:
        return self.returncode


def test_build_nmap_command_uses_defensive_flags() -> None:
    cmd = build_nmap_command("127.0.0.1")
    assert cmd == ["nmap", "-sV", "-T3", "-oX", "-", "127.0.0.1"]

    verbose_cmd = build_nmap_command("127.0.0.1", xml_output_path="/tmp/out.xml", verbose=True)
    assert verbose_cmd == ["nmap", "-v", "-sV", "-T3", "-oX", "/tmp/out.xml", "127.0.0.1"]


def test_parse_discovered_port_line() -> None:
    parsed = parse_discovered_port_line("Discovered open port 3306/tcp on 127.0.0.1\n")
    assert parsed == {"port": 3306, "protocol": "tcp"}

    assert parse_discovered_port_line("Starting Nmap 7.98") is None


def test_parse_nmap_xml_extracts_only_open_ports_and_services() -> None:
    result = parse_nmap_xml(SAMPLE_NMAP_XML)
    assert result["target"] == "127.0.0.1"
    assert result["host_status"] == "up"
    assert result["nmap_version"] == "7.98"

    open_ports = result["open_ports"]
    assert len(open_ports) == 2

    assert open_ports[0]["port"] == 22
    assert open_ports[0]["protocol"] == "tcp"
    assert open_ports[0]["service"] == "ssh"
    assert open_ports[0]["version"] == "OpenSSH 9.6p1 (Ubuntu Linux)"

    assert open_ports[1]["port"] == 8080
    assert open_ports[1]["service"] == "http-proxy"
    assert open_ports[1]["version"] == "Unknown"


def test_parse_nmap_xml_rejects_invalid_xml() -> None:
    with pytest.raises(ScanError):
        parse_nmap_xml("<nmaprun><broken>")

    with pytest.raises(ScanError):
        parse_nmap_xml("")


def test_run_nmap_scan_mocked_success_and_live_discovery() -> None:
    verbose_stdout = (
        "Starting Nmap 7.98\n"
        "Discovered open port 22/tcp on 127.0.0.1\n"
        "Discovered open port 8080/tcp on 127.0.0.1\n"
    )
    discovered_live = []

    def fake_popen(cmd, **_kwargs):
        return FakePopen(cmd, stdout_text=verbose_stdout, xml_content=SAMPLE_NMAP_XML)

    with patch("scanner.is_nmap_installed", return_value=True), patch(
        "scanner.subprocess.Popen", side_effect=fake_popen
    ):
        result = run_nmap_scan("127.0.0.1", on_port_discovered=discovered_live.append)

    assert result["target"] == "127.0.0.1"
    assert len(result["open_ports"]) == 2
    assert discovered_live == [
        {"port": 22, "protocol": "tcp"},
        {"port": 8080, "protocol": "tcp"},
    ]


def test_run_nmap_scan_handles_cancellation() -> None:
    cancel_event = threading.Event()
    cancel_event.set()

    def fake_popen(cmd, **_kwargs):
        return FakePopen(cmd, hang_seconds=5.0)

    with patch("scanner.is_nmap_installed", return_value=True), patch(
        "scanner.subprocess.Popen", side_effect=fake_popen
    ):
        with pytest.raises(ScanCancelled, match="stopped by user"):
            run_nmap_scan("127.0.0.1", cancel_event=cancel_event)


def test_run_nmap_scan_handles_missing_nmap() -> None:
    with patch("scanner.is_nmap_installed", return_value=False):
        with pytest.raises(ScanError, match="Nmap is not installed"):
            run_nmap_scan("127.0.0.1")


def test_run_nmap_scan_handles_timeout() -> None:
    def fake_popen(cmd, **_kwargs):
        return FakePopen(cmd, hang_seconds=5.0)

    with patch("scanner.is_nmap_installed", return_value=True), patch(
        "scanner.subprocess.Popen", side_effect=fake_popen
    ):
        with pytest.raises(ScanError, match="timed out"):
            run_nmap_scan("127.0.0.1", timeout_seconds=0)


def test_run_nmap_scan_handles_unreachable_host() -> None:
    down_xml = """<?xml version="1.0"?>
    <nmaprun scanner="nmap" version="7.98">
      <host><status state="down" reason="no-response"/></host>
    </nmaprun>"""

    def fake_popen(cmd, **_kwargs):
        return FakePopen(cmd, xml_content=down_xml)

    with patch("scanner.is_nmap_installed", return_value=True), patch(
        "scanner.subprocess.Popen", side_effect=fake_popen
    ):
        with pytest.raises(ScanError, match="unreachable or down"):
            run_nmap_scan("192.0.2.1")
