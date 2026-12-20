import json
import os
import re
from pathlib import Path
import matplotlib.pyplot as plt
import matplotlib.patheffects as path_effects
from matplotlib.offsetbox import OffsetImage, AnnotationBbox
import networkx as nx
from PIL import Image


def normalize_mac(mac):
    """Normalize any MAC format to uppercase colon-separated AA:BB:CC:DD:EE:FF."""
    hex_only = re.sub(r"[^0-9a-fA-F]", "", str(mac)).upper()
    if len(hex_only) != 12:
        return str(mac).upper()
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def find_file(filepath):
    if not filepath:
        return None
    raw_str = str(filepath)
    p = Path(raw_str)

    if p.exists():
        return p.resolve()

    clean_p = Path(raw_str.lstrip("/\\"))
    cwd_path = (Path.cwd() / clean_p).resolve()
    if cwd_path.exists():
        return cwd_path

    try:
        script_dir = Path(__file__).parent.resolve()
        script_path = (script_dir / clean_p).resolve()
        if script_path.exists():
            return script_path
    except NameError:
        pass

    return None


def load_json(filepath, optional=False):
    found_path = find_file(filepath)
    if not found_path:
        if optional:
            print(f"[OPTIONAL] File '{filepath}' not found, skipping.")
            return {}
        print(f"[ERROR] Could not find JSON file '{filepath}'")
        print(f"        Current Working Dir: {Path.cwd()}")
        raise FileNotFoundError(f"File not found: {filepath}")

    print(f"[OK] Found JSON at: {found_path}")
    with open(found_path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_local_icon(filepath):
    found_path = find_file(filepath)
    if not found_path:
        print(f"[WARNING] Could not find icon '{filepath}' (using fallback shape)")
        return None

    try:
        img = Image.open(found_path)
        print(f"[OK] Found Icon at: {found_path}")
        return img
    except Exception as e:
        print(f"[ERROR] Found icon '{found_path}' but couldn't open it: {e}")
        return None


def generate_network_topology(
    config_file,
    mac_table_file,
    arp_file=None,
    ip_map_file=None,
    info_file=None,
    ip_file=None,
    vlans_file=None,
    version_file=None,
    span_ports=None,
    output_image="network_topology_white.png",
    switch_icon_path="./icons/switch.png",
    device_icon_path="./icons/pc.png",
    port_icon_path="./icons/port.png",
):
    print("--- Loading Network Datasets ---")
    config_data = load_json(config_file)
    mac_data = load_json(mac_table_file)
    arp_data = load_json(arp_file, optional=True) if arp_file else {}
    ip_map_data = load_json(ip_map_file, optional=True) if ip_map_file else []
    info_data = load_json(info_file, optional=True) if info_file else {}
    ip_data = load_json(ip_file, optional=True) if ip_file else {}
    vlans_data = load_json(vlans_file, optional=True) if vlans_file else {}
    version_data = load_json(version_file, optional=True) if version_file else {}

    span_port_set = {p.strip().lower() for p in (span_ports or [])}

    # 1. BUILD IP LOOKUP TABLE (MAC -> IP)
    # Start with SWITCH_ARP.json as fallback, then overlay SWITCH_IP_MAP.json
    arp_map = {}
    for entry in arp_data.get("entries", []):
        mac_addr = normalize_mac(entry.get("hwaddress", ""))
        ip_addr = entry.get("address")
        if mac_addr and ip_addr:
            arp_map[mac_addr] = ip_addr

    if isinstance(ip_map_data, list):
        for entry in ip_map_data:
            mac_addr = normalize_mac(entry.get("mac", ""))
            ip_addr = entry.get("ip")
            port = entry.get("port", "")
            if port == "local-arp-only":
                continue
            if mac_addr and ip_addr and ip_addr != "Unknown":
                arp_map[mac_addr] = ip_addr

    # 2. RESOLVE SWITCH DETAILS
    switch_name = (
        info_data.get("system_name")
        or config_data.get("metadata", {}).get("System Name")
        or "GS-4210-24T2S"
    )
    switch_ip = (
        ip_data.get("ip_address")
        or info_data.get("ip_address")
        or "192.168.0.100"
    )
    switch_fw = (
        version_data.get("firmware_version")
        or info_data.get("firmware_version")
        or "Unknown FW"
    )

    switch_node_id = switch_name
    switch_label = f"Switch: {switch_name}\nIP: {switch_ip}"

    # 3. CONSTRUCT VLAN LOOKUP MAP
    vlan_map = {}
    for vlan in vlans_data.get("vlans", []):
        vlan_map[str(vlan.get("vid"))] = vlan.get("name")
    for vid, v_info in config_data.get("vlans", {}).items():
        if vid not in vlan_map:
            vlan_map[str(vid)] = v_info.get("name", f"VLAN {vid}")

    # 4. INITIALIZE NETWORK GRAPH
    G = nx.Graph()
    G.add_node(switch_node_id, label=switch_label, node_type="switch")

    # Prefer MAC table entries; fall back to SWITCH_IP_MAP.json if MAC table is empty
    mac_entries = mac_data.get("entries", [])
    if not mac_entries and isinstance(ip_map_data, list):
        mac_entries = [
            {
                "port": e.get("port"),
                "mac": e.get("mac", ""),
                "vid": e.get("vlan", ""),
                "type": "Management" if e.get("port") == "CPU" else "Dynamic",
            }
            for e in ip_map_data
            if e.get("port") != "local-arp-only"
        ]

    edge_labels = {}
    added_span_ports = set()

    for entry in mac_entries:
        port = entry.get("port") or ""
        mac = normalize_mac(entry.get("mac", ""))
        vid = str(entry.get("vid"))
        entry_type = entry.get("type")

        if port == "CPU" or entry_type == "Management":
            continue

        resolved_ip = arp_map.get(mac)

        # Treat as SPAN if explicitly listed in span_ports OR has a MAC with no IP
        if port.lower() in span_port_set or not resolved_ip:
            if port.lower() in added_span_ports:
                continue
            added_span_ports.add(port.lower())
            span_id = f"SPAN_{port}_{mac}"
            span_label = f"SPAN\nMAC: {mac}"
            G.add_node(span_id, label=span_label, node_type="span")
            G.add_edge(switch_node_id, span_id)
            edge_labels[(switch_node_id, span_id)] = f"{port}\n(Mirror / SPAN)"
            continue

        vlan_name = vlan_map.get(vid, f"VLAN {vid}")
        endpoint_id = f"Device_{mac}"
        endpoint_label = f"Device\nIP: {resolved_ip}\nMAC: {mac}"

        G.add_node(endpoint_id, label=endpoint_label, node_type="device")
        G.add_edge(switch_node_id, endpoint_id)
        edge_labels[(switch_node_id, endpoint_id)] = f"{port}\n(VLAN {vid}: {vlan_name})"

    # Ensure explicitly configured SPAN ports are drawn even if no MAC was learned on them
    for port in (span_ports or []):
        if port.strip().lower() in added_span_ports:
            continue
        span_id = f"SPAN_{port}"
        G.add_node(span_id, label="SPAN", node_type="span")
        G.add_edge(switch_node_id, span_id)
        edge_labels[(switch_node_id, span_id)] = f"{port}\n(Mirror / SPAN)"

    # 5. DRAW GRAPH & PLOT
    plt.style.use("default")
    fig, ax = plt.subplots(figsize=(11, 8), dpi=300)

    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")

    pos = nx.spring_layout(G, k=1.8, seed=42)

    x_coords = [p[0] for p in pos.values()]
    y_coords = [p[1] for p in pos.values()]
    x_margin = max((max(x_coords) - min(x_coords)) * 0.35, 0.5)
    y_margin = max((max(y_coords) - min(y_coords)) * 0.40, 0.5)

    ax.set_xlim(min(x_coords) - x_margin, max(x_coords) + x_margin)
    ax.set_ylim(min(y_coords) - y_margin, max(y_coords) + y_margin)

    nx.draw_networkx_edges(G, pos, width=2, edge_color="#757575", alpha=0.7, ax=ax)

    switch_img = load_local_icon(switch_icon_path)
    device_img = load_local_icon(device_icon_path)
    port_img = load_local_icon(port_icon_path)

    label_pos = {}
    y_offset = 0.12

    for node, (x, y) in pos.items():
        node_type = G.nodes[node].get("node_type")
        if node_type == "switch":
            img, zoom_size, color = switch_img, 0.12, "#1976D2"
        elif node_type == "span":
            img, zoom_size, color = port_img, 0.08, "#F57C00"
        else:
            img, zoom_size, color = device_img, 0.08, "#388E3C"

        if img:
            imagebox = OffsetImage(img, zoom=zoom_size)
            ab = AnnotationBbox(imagebox, (x, y), frameon=False, zorder=3)
            ax.add_artist(ab)
        else:
            ax.scatter(x, y, s=600, c=color, zorder=3)

        label_pos[node] = (x, y - y_offset)

    # Node Labels below icons
    node_labels = {node: G.nodes[node]["label"] for node in G.nodes()}
    node_text_items = nx.draw_networkx_labels(
        G,
        label_pos,
        labels=node_labels,
        font_size=8,
        font_weight="bold",
        font_color="#212121",
        ax=ax,
        horizontalalignment="center",
        verticalalignment="top",
    )

    # Edge Labels
    edge_text_items = nx.draw_networkx_edge_labels(
        G,
        pos,
        edge_labels=edge_labels,
        font_size=8,
        font_color="#212121",
        bbox=dict(boxstyle="round,pad=0.3", fc="#FFFFFF", ec="#B0BEC5", lw=1),
        ax=ax,
    )

    # Outline effects for crisp readable text
    text_stroke = [path_effects.withStroke(linewidth=3, foreground="#FFFFFF")]

    for text_obj in node_text_items.values():
        text_obj.set_path_effects(text_stroke)

    for text_obj in edge_text_items.values():
        text_obj.set_path_effects(text_stroke)

    plt.title(
        f"Network Topology: {switch_name} (FW: {switch_fw})",
        fontsize=13,
        fontweight="bold",
        pad=20,
        color="#000000",
    )
    plt.axis("off")
    plt.tight_layout()

    plt.savefig(
        output_image,
        format="png",
        bbox_inches="tight",
        pad_inches=0.4,
        facecolor=fig.get_facecolor(),
        edgecolor="none",
    )
    plt.close()
    print(f"\n[SUCCESS] Integrated topology graphic saved to: {output_image}")


if __name__ == "__main__":
    generate_network_topology(
        config_file="./json_dumps/SWITCH_RUNNING_CONFIG.json",
        mac_table_file="./json_dumps/SWITCH_MAC_ADDRESS_TABLE.json",
        arp_file="./json_dumps/SWITCH_ARP.json",
        ip_map_file="./json_dumps/SWITCH_IP_MAP.json",
        info_file="./json_dumps/SWITCH_INFO.json",
        ip_file="./json_dumps/SWITCH_IP_ADDRESS.json",
        vlans_file="./json_dumps/SWITCH_VLANS.json",
        version_file="./json_dumps/SWITCH_VERSION.json",
        span_ports=[],  # leave empty for auto-detect (MAC without IP), or add e.g. ["gi24"]
        switch_icon_path="./icons/switch.png",
        device_icon_path="./icons/pc.png",
        port_icon_path="./icons/port.png",
    )