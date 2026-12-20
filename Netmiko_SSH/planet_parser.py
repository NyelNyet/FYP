"""Parse PLANET switch 'show running-config' text into a structured dict."""
import re
import shlex

from ciscoconfparse import CiscoConfParse

try:  # ciscoconfparse logs via loguru; keep stdout clean
    from loguru import logger

    logger.disable("ciscoconfparse")
except ImportError:
    pass


def _add_setting(target: dict, line: str) -> None:
    """'no port-security' -> {'port-security': False}; 'duplex full' -> {'duplex': 'full'}"""
    line = line.strip()
    if line.startswith("no "):
        target[line[3:]] = False
        return
    key, _, value = line.partition(" ")
    target[key] = value.strip().strip('"') or True


def parse_running_config(text: str) -> dict:
    cfg = {
        "metadata": {},
        "global": {},
        "vlans": {},
        "interfaces": {},
        "voice_vlan_oui": {},
        "mirror_sessions": {},
        "unparsed": [],
    }

    # "! System Version: v3.0..." comment lines carry device metadata
    for line in text.splitlines():
        m = re.match(r"!\s*(System [\w ]+?):\s*(.+)", line)
        if m:
            cfg["metadata"][m.group(1)] = m.group(2).strip()

    lines = text.splitlines()
    parse = CiscoConfParse(lines, syntax="ios")

    def is_orphan(obj) -> bool:
        """Indented line whose parent is separated from it by a '!' line.

        On these switches '!' ends a block, but ciscoconfparse skips comment
        lines when picking a parent, so such lines get attached to the wrong one.
        """
        if obj.parent is obj:
            return True
        between = lines[obj.parent.linenum + 1 : obj.linenum]
        return any(b.startswith("!") for b in between)

    # Parent lines only (indent 0), skipping "!" separators and the BEGIN banner
    for obj in parse.find_objects(r"."):
        line = obj.text
        if line.startswith("!") or line.startswith("SYSTEM CONFIG FILE"):
            continue
        # indented lines belong to a parent; only orphans (no real parent) are global
        if line[0].isspace() and not is_orphan(obj):
            continue
        line = line.strip()

        tokens = shlex.split(line)  # keeps "quoted strings" together

        if tokens[0] == "interface":
            settings = cfg["interfaces"].setdefault(tokens[1], {})
            for child in obj.children:
                _add_setting(settings, child.text)

        elif tokens[0] == "vlan":
            settings = cfg["vlans"].setdefault(tokens[1], {})
            for child in obj.children:
                _add_setting(settings, child.text)

        elif tokens[:2] == ["voice-vlan", "oui-table"]:
            cfg["voice_vlan_oui"][tokens[2]] = tokens[3]

        elif tokens[0] == "mirror" and len(tokens) >= 6:
            # mirror session 1 source interfaces gi3 rx
            sess = cfg["mirror_sessions"].setdefault(
                tokens[2], {"source": {}, "destination": None}
            )
            if tokens[3] == "source" and len(tokens) >= 7:
                sess["source"].setdefault(tokens[5], []).append(tokens[6])
            elif tokens[3] == "destination":
                sess["destination"] = tokens[5]

        elif tokens[0] == "username":
            # username "admin" secret encrypted <hash>
            user = cfg["global"].setdefault("users", {})
            user[tokens[1]] = " ".join(tokens[2:])

        elif tokens[0] == "snmp":
            cfg["global"].setdefault("snmp", []).append(" ".join(tokens[1:]))

        elif tokens[0] == "no":
            cfg["global"].setdefault("disabled", []).append(" ".join(tokens[1:]))

        else:
            cfg["global"][tokens[0]] = " ".join(tokens[1:]) or True

    return cfg


def redact(cfg: dict) -> dict:
    """Return a copy with password hashes and SNMP communities masked."""
    import copy

    safe = copy.deepcopy(cfg)
    users = safe["global"].get("users", {})
    for name in users:
        users[name] = "<redacted>"
    if "snmp" in safe["global"]:
        safe["global"]["snmp"] = [
            re.sub(r'community\s+"?\S+"?', 'community "<redacted>"', s)
            for s in safe["global"]["snmp"]
        ]
    return safe


# --------------------------------------------------------------------------
# Other show commands
# --------------------------------------------------------------------------
def parse_arp(text: str) -> dict:
    """Parse 'show arp' (net-tools style, fixed-width columns).

    Columns are cut at the header's positions, so empty Flags/Mask columns
    don't shift the other fields.
    """
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        return {"entries": []}

    header = lines[0]
    names = ["Address", "HWtype", "HWaddress", "Flags", "Mask", "Iface"]
    starts = [header.find(n) for n in names]
    keys = ["address", "hwtype", "hwaddress", "flags", "mask", "iface"]

    entries = []
    for line in lines[1:]:
        row = {}
        for i, key in enumerate(keys):
            end = starts[i + 1] if i + 1 < len(keys) else None
            row[key] = line[starts[i]:end].strip()
        entries.append(row)
    return {"entries": entries}


def parse_key_value(text: str) -> dict:
    """Parse 'show ip' style 'Key: value' lines into snake_case keys."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^\s*([^:]+?)\s*:\s*(.+?)\s*$", line)
        if m:
            key = re.sub(r"\W+", "_", m.group(1).strip().lower()).strip("_")
            out[key] = m.group(2)
    return out


def parse_mac_table(text: str) -> dict:
    """Parse 'show mac address-table' (pipe-separated table)."""
    row_re = re.compile(
        r"^\s*(\d+)\s*\|\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s*\|\s*(\S+)\s*\|\s*(.+?)\s*$"
    )
    entries = []
    for line in text.splitlines():
        m = row_re.match(line)
        if m:
            entries.append(
                {
                    "vid": int(m.group(1)),
                    "mac": m.group(2).upper(),
                    "type": m.group(3),
                    "port": m.group(4),
                }
            )
    result = {"entries": entries}
    m = re.search(r"Total number of entries:\s*(\d+)", text)
    if m:
        result["total_entries"] = int(m.group(1))
    return result


def _split_ports(cell: str) -> list:
    """'gi1-26,lag1-8' -> ['gi1-26', 'lag1-8'];  '---' (none) -> []"""
    cell = cell.strip()
    if not cell or set(cell) <= {"-"}:
        return []
    return [p.strip() for p in cell.split(",") if p.strip()]


def parse_vlan_table(text: str) -> dict:
    """Parse 'show vlan' (pipe-separated table). Port lists keep their ranges."""
    vlans = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.split("|")]
        if len(cells) < 5 or not cells[0].isdigit():
            continue  # skips header, separator and blank lines
        vlans.append(
            {
                "vid": int(cells[0]),
                "name": cells[1],
                "untagged_ports": _split_ports(cells[2]),
                "tagged_ports": _split_ports(cells[3]),
                "type": cells[4],
            }
        )
    return {"vlans": vlans}


# --------------------------------------------------------------------------
# Dispatcher: pick a parser from the output itself (works with 'sh arp' etc.)
# --------------------------------------------------------------------------
def parse_output(cmd: str, text: str):
    """Return (data, structured). structured is False if no parser matched."""
    stripped = text.strip()
    first = stripped.splitlines()[0] if stripped else ""

    if "SYSTEM CONFIG FILE" in text or re.match(r"show\s+run", cmd.strip(), re.I):
        return parse_running_config(text), True

    if re.match(r"\s*Address\s+HWtype\s+HWaddress", first):
        return parse_arp(text), True

    if "MAC Address" in first and "VID" in first:
        return parse_mac_table(text), True

    if "VID" in first and "VLAN Name" in first:
        return parse_vlan_table(text), True

    # 'show ip' starts with "IP Address:", 'show info' with "System Name :",
    # 'show version' with "Loader Version :"
    if re.match(r"\s*(IP Address|System Name|Loader Version)\s*:", first):
        return parse_key_value(text), True

    return {"output": text}, False


if __name__ == "__main__":
    import json
    import sys

    # python planet_parser.py FILE.json|FILE.txt  [command]
    path = sys.argv[1] if len(sys.argv) > 1 else "SWITCH_DATA.json"
    cmd = sys.argv[2] if len(sys.argv) > 2 else ""
    if path.endswith(".json"):
        text = json.load(open(path))["output"]
    else:
        text = open(path).read()
    data, structured = parse_output(cmd, text)
    print(f"structured={structured}", file=sys.stderr)
    print(json.dumps(data, indent=2))