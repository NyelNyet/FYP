#!/usr/bin/env python3
"""
Netmiko driver for PLANET switches whose SSH layer accepts 'none' auth and
whose CLI then asks for Username/Password.

Gives you the normal Netmiko API: send_command, send_config_set,
find_prompt, enable, config mode, session_log, context manager, etc.

Usage:
    python planet_netmiko.py 192.168.0.100 admin

Requires: pip install netmiko ciscoconfparse
"""
import getpass, inspect, os, re, socket, sys, json, time
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
import netmiko, paramiko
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


if __name__ == "__main__":
    print("Netmiko version:", netmiko.__version__)

    # 1. user enters the switch
    host = "192.168.0.100" #sys.argv[1] if len(sys.argv) > 1 else input("Switch IP: ").strip()
    user = "admin" #sys.argv[2] if len(sys.argv) > 2 else input("Username: ").strip()
    pw = "1love@Harits" #getpass.getpass("Password: ")

    with PlanetSwitch(
        host=host,
        username=user,
        password=pw,
        device_type="generic",
        session_log="planet_session.log",
        timeout=30,
        conn_timeout=30,
    ) as conn:
        
        while True:
            # 2. user enters the command
            cmd = input(f"{conn.find_prompt()} ").strip()

            if cmd.lower() == "exit":
                conn.disconnect()
                break

            # 3. print the output, then save it as JSON
            output = conn.send_command(cmd, read_timeout=60)

            if output:
                print(output)

                base = output_basename(cmd)
                os.makedirs(TXT_DIR, exist_ok=True)
                os.makedirs(JSON_DIR, exist_ok=True)

                # a) raw text first, so you always have the exact device output
                txt_file = os.path.join(TXT_DIR, f"{base}.txt")
                with open(txt_file, "w") as f:
                    f.write(output)
                print(f"\nSaved raw output -> {txt_file}")

                # b) then JSON: structured if a parser recognises it, else {"output": raw}
                try:
                    data, structured = parse_output(cmd, output)
                except Exception as e:  # a parser bug shouldn't lose the capture
                    print(f"Parser failed ({e!r}); saving unstructured JSON instead")
                    data, structured = {"output": output}, False
                kind = "structured" if structured else "unstructured"
                json_file = os.path.join(JSON_DIR, f"{base}.json")
                with open(json_file, "w") as f:
                    json.dump(data, f, indent=4)
                print(f"Saved {kind} JSON -> {json_file}")