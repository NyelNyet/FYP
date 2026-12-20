#!/usr/bin/env python3
"""
Netmiko driver for PLANET switches whose SSH layer accepts 'none' auth and
whose CLI then asks for Username/Password.

Gives you the normal Netmiko API: send_command, send_config_set,
find_prompt, enable, config mode, session_log, context manager, etc.

Special interactive command:
    discover   -> Pulls switch MAC table + ARP table, ping-sweeps the subnet,
                  cross-references MACs with IPs, and saves SWITCH_IP_MAP.json.

Usage:
    python planet_netmiko.py 192.168.0.100 admin

Requires: pip install netmiko ciscoconfparse
"""
import concurrent.futures
import getpass
import inspect
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
MAC_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b|\b[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\b"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

import netmiko
import paramiko
from netmiko.channel import SSHChannel
from netmiko.cisco_base_connection import CiscoBaseConnection
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)

from planet_parser import parse_output, parse_running_config, redact


class _TransportHolder:
    """Tiny stand-in for paramiko.SSHClient so Netmiko's cleanup code works."""

    def __init__(self, transport):
        self._transport = transport

    def get_transport(self):
        return self._transport

    def close(self):
        self._transport.close()


class PlanetSwitch(CiscoBaseConnection):
    """Planet GS-series switch (Cisco-like CLI, login handled in the CLI)."""

    def establish_connection(self, width=511, height=1000):
        """Open SSH with 'none' auth instead of password auth."""
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as e:
            raise NetmikoTimeoutException(f"Cannot reach {self.host}:{self.port} - {e}")

        transport = paramiko.Transport(sock)
        transport.start_client(timeout=self.timeout)

        try:
            transport.auth_none(self.username)
        except paramiko.BadAuthenticationType as e:
            transport.close()
            raise NetmikoAuthenticationException(
                f"Server does not accept 'none' auth. Allowed: {e.allowed_types}"
            )

        chan = transport.open_session()
        chan.get_pty(term="vt100", width=width, height=height)
        chan.invoke_shell()
        chan.settimeout(self.blocking_timeout)
        if self.keepalive:
            transport.set_keepalive(self.keepalive)

        self.remote_conn_pre = _TransportHolder(transport)
        self.remote_conn = chan

        # Netmiko >= 4.5 reads/writes through a Channel wrapper, not remote_conn
        kwargs = {"conn": chan, "encoding": self.encoding}
        if "session_log" in inspect.signature(SSHChannel.__init__).parameters:
            kwargs["session_log"] = self.session_log
        self.channel = SSHChannel(**kwargs)
        return ""

    def session_preparation(self, read_timeout=25.0):
        """Dismiss the banner, log in at the CLI prompt, then set up paging."""
        buf = ""
        sent_user = False
        sent_pw = False
        start = time.monotonic()
        last_data = start

        while time.monotonic() - start < read_timeout:
            chunk = self.read_channel()
            if chunk:
                buf += chunk
                last_data = time.monotonic()
                continue

            clean = ANSI_RE.sub("", buf)
            idle = time.monotonic() - last_data

            if sent_pw and idle >= 0.2 and re.search(r"fail|incorrect|invalid|denied", clean, re.I):
                raise NetmikoAuthenticationException(f"CLI login rejected:\n{clean}")

            if idle >= 0.2 and re.search(
                r"press\s+(?:any\s+key|<?(?:enter|return)>?)", clean, re.I
            ):
                self.write_channel(self.RETURN)
                buf = ""
                last_data = time.monotonic()
                continue

            if idle >= 0.2 and re.search(r"(?:user\s*name|user|login)\s*:\s*$", clean, re.I):
                if sent_user and sent_pw:
                    raise NetmikoAuthenticationException(
                        f"CLI login rejected (re-prompted for username):\n{clean}"
                    )
                if not sent_user:
                    self.write_channel(self.username + self.RETURN)
                    sent_user = True
                    buf = ""
                    last_data = time.monotonic()
                    continue

            if idle >= 0.2 and re.search(r"password\s*:\s*$", clean, re.I):
                if sent_pw:
                    raise NetmikoAuthenticationException(
                        f"CLI login rejected (re-prompted for password):\n{clean}"
                    )
                self.write_channel(self.password + self.RETURN)
                sent_pw = True
                buf = ""
                last_data = time.monotonic()
                continue

            lines = clean.rstrip().splitlines()
            if lines and idle >= 0.3 and re.search(r"(?<![#>])[#>]$", lines[-1].rstrip()):
                break

            time.sleep(0.15)
        else:
            raise NetmikoTimeoutException(
                f"Login/CLI prompt not detected within {read_timeout}s. "
                f"Received: {buf!r}"
            )

        self.set_base_prompt()

        if self.find_prompt().rstrip().endswith(">"):
            self.enable()
            self.set_base_prompt()

        self.disable_paging()
        self.clear_buffer()

    def disable_paging(self, command="terminal length 0", **kwargs):
        """Try to turn off paging; ignore it if this firmware has no such command."""
        try:
            self.send_command_timing(command)
        except Exception:
            pass
        return ""

    def get_structured_config(self, command="show running-config", read_timeout=60):
        """Run a config-dump command and return (raw_text, parsed_dict)."""
        raw = self.send_command(command, read_timeout=read_timeout)
        return raw, parse_running_config(raw)


TXT_DIR = "txt_dumps"    # raw device output
JSON_DIR = "json_dumps"  # parsed / structured output

FILE_NAMES = {
    "show arp": "ARP",
    "show info": "INFO",
    "show ip": "IP_ADDRESS",
    "show vlan": "VLANS",
    "show version": "VERSION",
    "show mac address-table": "MAC_ADDRESS_TABLE",
    "show running-config": "RUNNING_CONFIG",
}


def output_basename(cmd: str) -> str:
    """'show arp' -> 'SWITCH_ARP'; unknown commands -> 'SWITCH_<COMMAND>'."""
    norm = " ".join(cmd.lower().split())
    if re.match(r"show run", norm):
        name = "RUNNING_CONFIG"
    else:
        name = FILE_NAMES.get(norm) or re.sub(r"\W+", "_", norm).strip("_").upper() or "OUTPUT"
    return f"SWITCH_{name}"


def save_command_output(cmd: str, output: str) -> tuple[dict, bool]:
    """Save raw text and parsed JSON for a switch command."""
    base = output_basename(cmd)
    os.makedirs(TXT_DIR, exist_ok=True)
    os.makedirs(JSON_DIR, exist_ok=True)

    txt_file = os.path.join(TXT_DIR, f"{base}.txt")
    with open(txt_file, "w") as f:
        f.write(output)
    print(f"Saved raw output -> {txt_file}")

    try:
        data, structured = parse_output(cmd, output)
    except Exception as e:
        print(f"Parser failed ({e!r}); saving unstructured JSON instead")
        data, structured = {"output": output}, False

    kind = "structured" if structured else "unstructured"
    json_file = os.path.join(JSON_DIR, f"{base}.json")
    with open(json_file, "w") as f:
        json.dump(data, f, indent=4)
    print(f"Saved {kind} JSON -> {json_file}")
    return data, structured


def normalize_mac(mac: str) -> str:
    """Normalize any MAC format (aa-bb-cc-..., aabb.ccdd.eeff, etc.) to aa:bb:cc:dd:ee:ff."""
    hex_only = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    if len(hex_only) != 12:
        return mac.lower()
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def _ping_ip(ip: str) -> None:
    is_win = platform.system().lower().startswith("win")
    cmd = ["ping", "-n", "1", "-w", "200", ip] if is_win else ["ping", "-c", "1", "-W", "1", ip]
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def get_local_arp_map(cidr: str) -> dict[str, str]:
    """Ping-sweep cidr, then read the local OS ARP table -> {mac: ip}."""
    print(f"\nPing-sweeping {cidr} to populate local ARP cache...")
    hosts = [str(ip) for ip in ipaddress.ip_network(cidr, strict=False).hosts()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(_ping_ip, hosts))

    arp_out = subprocess.check_output(["arp", "-a"], text=True, errors="ignore")
    mac_to_ip: dict[str, str] = {}
    for line in arp_out.splitlines():
        ip_m = IP_RE.search(line)
        mac_m = MAC_RE.search(line)
        if ip_m and mac_m:
            mac = normalize_mac(mac_m.group(0))
            if mac != "ff:ff:ff:ff:ff:ff":
                mac_to_ip[mac] = ip_m.group(0)
    return mac_to_ip


def parse_mac_to_ip_from_text(text: str) -> dict[str, str]:
    """Extract {mac: ip} pairs from raw 'show arp' output."""
    mac_to_ip: dict[str, str] = {}
    for line in text.splitlines():
        ip_m = IP_RE.search(line)
        mac_m = MAC_RE.search(line)
        if ip_m and mac_m:
            mac_to_ip[normalize_mac(mac_m.group(0))] = ip_m.group(0)
    return mac_to_ip


def parse_mac_table_rows(raw_mac_table: str) -> list[dict]:
    """Extract MAC / VLAN / port rows directly from raw 'show mac address-table' output."""
    rows = []
    for line in raw_mac_table.splitlines():
        mac_m = MAC_RE.search(line)
        if not mac_m:
            continue
        mac = normalize_mac(mac_m.group(0))
        tokens = line.split()
        # Typical Planet/Cisco format: <vlan> <mac> <type> <port>  OR  <mac> <vlan> <port>
        vlan = tokens[0] if tokens and tokens[0].isdigit() else ""
        port = tokens[-1] if tokens else ""
        rows.append({"mac": mac, "vlan": vlan, "port": port, "raw": line.strip()})
    return rows


def discover_all_ips(conn: PlanetSwitch, switch_host: str, cidr: str | None = None) -> list[dict]:
    """Combine switch MAC table, switch ARP table, and local ping-sweep ARP table."""
    if not cidr:
        # Default to /24 containing the switch management IP
        cidr = str(ipaddress.ip_network(f"{switch_host}/24", strict=False))

    mac_raw = conn.send_command("show mac address-table", read_timeout=60)
    arp_raw = conn.send_command("show arp", read_timeout=60)

    if mac_raw:
        save_command_output("show mac address-table", mac_raw)
    if arp_raw:
        save_command_output("show arp", arp_raw)

    mac_to_ip = get_local_arp_map(cidr)
    # Merge switch ARP entries (switch wins if present)
    mac_to_ip.update(parse_mac_to_ip_from_text(arp_raw))

    switch_rows = parse_mac_table_rows(mac_raw)
    results = []
    seen_macs = set()

    for row in switch_rows:
        mac = row["mac"]
        seen_macs.add(mac)
        results.append(
            {
                "ip": mac_to_ip.get(mac, "Unknown"),
                "mac": mac,
                "vlan": row["vlan"],
                "port": row["port"],
            }
        )

    # Include any IPs found via ARP whose MAC wasn't listed in the switch table
    for mac, ip in sorted(mac_to_ip.items(), key=lambda x: x[1]):
        if mac not in seen_macs:
            results.append({"ip": ip, "mac": mac, "vlan": "", "port": "local-arp-only"})

    os.makedirs(JSON_DIR, exist_ok=True)
    out_file = os.path.join(JSON_DIR, "SWITCH_IP_MAP.json")
    with open(out_file, "w") as f:
        json.dump(results, f, indent=4)

    print(f"\n{'IP':<16} {'MAC':<19} {'VLAN':<6} {'PORT'}")
    print("-" * 55)
    for r in results:
        print(f"{r['ip']:<16} {r['mac']:<19} {r['vlan']:<6} {r['port']}")
    print(f"\nSaved IP map ({len(results)} entries) -> {out_file}")
    return results


if __name__ == "__main__":
    print("Netmiko version:", netmiko.__version__)

    host = "192.168.0.100"  # sys.argv[1] if len(sys.argv) > 1 else input("Switch IP: ").strip()
    user = "admin"          # sys.argv[2] if len(sys.argv) > 2 else input("Username: ").strip()
    pw = "1love@Harits"     # getpass.getpass("Password: ")

    with PlanetSwitch(
        host=host,
        username=user,
        password=pw,
        device_type="generic",
        session_log="planet_session.log",
        timeout=30,
        conn_timeout=30,
    ) as conn:
        print("Connected. Type 'discover' to map every IP on the subnet, or 'exit' to quit.")

        while True:
            cmd = input(f"{conn.find_prompt()} ").strip()
            if not cmd:
                continue

            if cmd.lower() == "exit":
                conn.disconnect()
                break

            if cmd.lower() == "discover":
                discover_all_ips(conn, host)
                continue

            output = conn.send_command(cmd, read_timeout=60)
            if output:
                print(output)
                save_command_output(cmd, output)