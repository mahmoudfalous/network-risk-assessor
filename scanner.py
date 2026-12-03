"""Nmap scanning and XML parsing module for the Mini Vulnerability Assessment Tool."""

from __future__ import annotations

import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional


class ScanError(Exception):
    """Raised when an Nmap scan fails or produces invalid output."""


class ScanCancelled(ScanError):
    """Raised when the user cancels an active scan."""


DISCOVERED_PORT_PATTERN = re.compile(
    r"Discovered open port\s+(\d+)/(tcp|udp)\s+on\s+",
    re.IGNORECASE,
)


def is_nmap_installed() -> bool:
    """Return True if the nmap executable is available in PATH."""
    return shutil.which("nmap") is not None


def build_nmap_command(
    target_ip: str,
    xml_output_path: str = "-",
    verbose: bool = False,
) -> List[str]:
    """Build a safe, defensive Nmap command list without shell interpolation.

    Options used:
    - -v: (optional) Emit real-time port discovery lines on stdout.
    - -sV: Service and version detection.
    - -T3: Normal scan timing.
    - -oX <path>: Export scan results as XML.
    """
    command = ["nmap"]
    if verbose:
        command.append("-v")
    command.extend(["-sV", "-T3", "-oX", xml_output_path, target_ip])
    return command


def parse_discovered_port_line(line: str) -> Optional[Dict[str, Any]]:
    """Extract port and protocol from an Nmap verbose discovery line."""
    match = DISCOVERED_PORT_PATTERN.search(line)
    if not match:
        return None
    return {
        "port": int(match.group(1)),
        "protocol": match.group(2).lower(),
    }


def parse_nmap_xml(xml_content: str, fallback_target: str = "") -> Dict[str, Any]:
    """Parse Nmap XML output into a structured dictionary.

    Only ports whose state is explicitly 'open' are included.

    Args:
        xml_content: Raw XML text produced by Nmap (-oX).
        fallback_target: Target IP to record if absent in the XML.

    Returns:
        Dictionary with scan metadata, host state, and discovered open ports.

    Raises:
        ScanError: If the XML is empty or malformed.
    """
    if not xml_content or not xml_content.strip():
        raise ScanError("Nmap returned empty XML output.")

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as exc:
        raise ScanError(f"Failed to parse Nmap XML output: {exc}") from exc

    if root.tag != "nmaprun":
        raise ScanError("Unexpected XML format: root element is not 'nmaprun'.")

    host_element = root.find("host")
    host_status = "down"
    target_address = fallback_target
    open_ports: List[Dict[str, Any]] = []

    if host_element is not None:
        status_el = host_element.find("status")
        if status_el is not None:
            host_status = status_el.attrib.get("state", "unknown")

        address_el = host_element.find("address")
        if address_el is not None and address_el.attrib.get("addr"):
            target_address = address_el.attrib["addr"]

        ports_el = host_element.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.attrib.get("state") != "open":
                    continue

                port_str = port_el.attrib.get("portid", "")
                try:
                    port_number = int(port_str)
                except ValueError:
                    continue

                protocol = port_el.attrib.get("protocol", "tcp").lower()
                service_el = port_el.find("service")

                service_name = "unknown"
                product = ""
                version = ""
                extra_info = ""

                if service_el is not None:
                    service_name = service_el.attrib.get("name", "unknown") or "unknown"
                    product = service_el.attrib.get("product", "").strip()
                    version = service_el.attrib.get("version", "").strip()
                    extra_info = service_el.attrib.get("extrainfo", "").strip()

                version_parts = [part for part in (product, version) if part]
                if extra_info:
                    version_parts.append(f"({extra_info})")
                service_version = " ".join(version_parts) if version_parts else "Unknown"

                open_ports.append(
                    {
                        "port": port_number,
                        "protocol": protocol,
                        "service": service_name,
                        "product": product,
                        "version": service_version,
                        "raw_version": version,
                        "extra_info": extra_info,
                    }
                )

    open_ports.sort(key=lambda item: (item["port"], item["protocol"]))

    return {
        "target": target_address or fallback_target,
        "host_status": host_status,
        "scan_time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "nmap_args": root.attrib.get("args", ""),
        "nmap_version": root.attrib.get("version", ""),
        "open_ports": open_ports,
    }


def _terminate_process(process: subprocess.Popen[str]) -> None:
    """Terminate a running subprocess cleanly, falling back to kill if needed."""
    if process.poll() is not None:
        return
    try:
        process.terminate()
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)
    except OSError:
        pass


def run_nmap_scan(
    target_ip: str,
    timeout_seconds: int = 180,
    on_port_discovered: Optional[Callable[[Dict[str, Any]], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """Execute an Nmap scan against target_ip, streaming live port discoveries.

    Args:
        target_ip: Validated IPv4 or IPv6 address.
        timeout_seconds: Maximum time to wait for Nmap before timing out.
        on_port_discovered: Optional callback invoked as each open port is found.
        cancel_event: Optional threading.Event that stops the scan when set.

    Returns:
        Structured scan result dictionary from parse_nmap_xml().

    Raises:
        ScanCancelled: If cancel_event is triggered while scanning.
        ScanError: If Nmap is missing, times out, lacks permissions, fails, or target is unreachable.
    """
    if not is_nmap_installed():
        raise ScanError(
            "Nmap is not installed or not found in PATH. "
            "Install it on Ubuntu/Debian with 'sudo apt install nmap' "
            "or on Windows from https://nmap.org/download.html"
        )

    temp_fd, xml_path = tempfile.mkstemp(prefix="nmap_scan_", suffix=".xml")
    os.close(temp_fd)

    command = build_nmap_command(target_ip, xml_output_path=xml_path, verbose=True)
    process: Optional[subprocess.Popen[str]] = None

    try:
        popen_kwargs: Dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "bufsize": 1,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        try:
            process = subprocess.Popen(command, **popen_kwargs)
        except FileNotFoundError as exc:
            raise ScanError("Nmap executable could not be found.") from exc
        except PermissionError as exc:
            raise ScanError("Insufficient permissions to execute Nmap.") from exc
        except OSError as exc:
            raise ScanError(f"System error while running Nmap: {exc}") from exc

        line_queue: queue.Queue[Optional[str]] = queue.Queue()

        def _read_stdout() -> None:
            assert process is not None and process.stdout is not None
            try:
                for line in process.stdout:
                    line_queue.put(line)
            finally:
                line_queue.put(None)

        reader_thread = threading.Thread(target=_read_stdout, daemon=True)
        reader_thread.start()

        deadline = time.monotonic() + timeout_seconds
        seen_ports = set()
        stdout_done = False

        while not stdout_done:
            if cancel_event is not None and cancel_event.is_set():
                _terminate_process(process)
                raise ScanCancelled("Scan stopped by user.")

            if time.monotonic() > deadline:
                _terminate_process(process)
                raise ScanError(
                    f"The Nmap scan timed out after {timeout_seconds} seconds. "
                    "The target may be unreachable or filtering traffic."
                )

            try:
                line = line_queue.get(timeout=0.1)
            except queue.Empty:
                continue

            if line is None:
                stdout_done = True
                continue

            discovered = parse_discovered_port_line(line)
            if discovered is not None:
                key = (discovered["port"], discovered["protocol"])
                if key not in seen_ports:
                    seen_ports.add(key)
                    if on_port_discovered is not None:
                        on_port_discovered(discovered)

        # Wait briefly for process exit while still respecting cancellation/timeout.
        while process.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                _terminate_process(process)
                raise ScanCancelled("Scan stopped by user.")
            if time.monotonic() > deadline:
                _terminate_process(process)
                raise ScanError(
                    f"The Nmap scan timed out after {timeout_seconds} seconds. "
                    "The target may be unreachable or filtering traffic."
                )
            time.sleep(0.05)

        stderr_output = process.stderr.read() if process.stderr is not None else ""
        stderr_lower = stderr_output.lower()

        if process.returncode != 0:
            if "requires root privileges" in stderr_lower or "permission denied" in stderr_lower:
                raise ScanError(
                    "Insufficient permissions to run this Nmap scan. "
                    "Try running with appropriate privileges."
                )
            error_detail = stderr_output.strip() or f"Nmap exited with code {process.returncode}."
            raise ScanError(f"Nmap execution failed: {error_detail}")

        try:
            with open(xml_path, "r", encoding="utf-8") as xml_file:
                xml_content = xml_file.read()
        except OSError as exc:
            raise ScanError(f"Could not read Nmap XML output: {exc}") from exc

        parsed = parse_nmap_xml(xml_content, fallback_target=target_ip)

        if parsed["host_status"] != "up":
            raise ScanError(
                f"Target {target_ip} appears unreachable or down. "
                "Verify the IP address, network connectivity, and firewall rules."
            )

        return parsed
    finally:
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()
        try:
            if os.path.exists(xml_path):
                os.remove(xml_path)
        except OSError:
            pass
