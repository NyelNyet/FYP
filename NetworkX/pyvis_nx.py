import json
import os
from pathlib import Path
import matplotlib.pyplot as plt
import matplotlib.patheffects as path_effects
from matplotlib.offsetbox import OffsetImage, AnnotationBbox
import networkx as nx
from PIL import Image

def find_file(filepath):
    if not filepath:
        return None
    raw_str = str(filepath)
    p = Path(raw_str)
    
    if p.exists():
        return p.resolve()
        
    clean_p = Path(raw_str.lstrip('/\\'))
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
    with open(found_path, 'r', encoding='utf-8') as f:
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
    info_file=None,
    ip_file=None,
    vlans_file=None,
    version_file=None,
    output_image="network_topology_white.png",
    switch_icon_path="./icons/switch.png",
    device_icon_path="./icons/pc.png"
):
    print("--- Loading Network Datasets ---")
    config_data = load_json(config_file)
    mac_data = load_json(mac_table_file)
    arp_data = load_json(arp_file, optional=True) if arp_file else {}
    info_data = load_json(info_file, optional=True) if info_file else {}
    ip_data = load_json(ip_file, optional=True) if ip_file else {}
    vlans_data = load_json(vlans_file, optional=True) if vlans_file else {}
    version_data = load_json(version_file, optional=True) if version_file else {}
    
    # 1. BUILD ARP LOOKUP TABLE (MAC -> IP)
    arp_map = {}
    for entry in arp_data.get("entries", []):
        mac_addr = entry.get("hwaddress", "").upper()
        ip_addr = entry.get("address")
        if mac_addr and ip_addr:
            arp_map[mac_addr] = ip_addr

    # 2. RESOLVE SWITCH DETAILS
    switch_name = (
        info_data.get("system_name") or 
        config_data.get("metadata", {}).get("System Name") or 
        "GS-4210-24T2S"
    )
    switch_ip = (
        ip_data.get("ip_address") or 
        info_data.get("ip_address") or 
        "192.168.0.100"
    )
    switch_fw = (
        version_data.get("firmware_version") or 
        info_data.get("firmware_version") or 
        "Unknown FW"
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
    
    mac_entries = mac_data.get("entries", [])
    edge_labels = {}
    
    for entry in mac_entries:
        port = entry.get("port")
        mac = entry.get("mac", "").upper()
        vid = str(entry.get("vid"))
        entry_type = entry.get("type")
        
        if port == "CPU" or entry_type == "Management":
            continue
            
        vlan_name = vlan_map.get(vid, f"VLAN {vid}")
        endpoint_id = f"Device_{mac}"
        
        resolved_ip = arp_map.get(mac, "IP Unknown")
        endpoint_label = f"Device\nIP: {resolved_ip}\nMAC: {mac}"
        
        G.add_node(endpoint_id, label=endpoint_label, node_type="device")
        G.add_edge(switch_node_id, endpoint_id)
        edge_labels[(switch_node_id, endpoint_id)] = f"{port}\n(VLAN {vid}: {vlan_name})"

    # 5. DRAW GRAPH & PLOT
    plt.style.use("default")
    fig, ax = plt.subplots(figsize=(11, 8), dpi=300)
    
    fig.patch.set_facecolor('#FFFFFF')
    ax.set_facecolor('#FFFFFF')
    
    pos = nx.spring_layout(G, k=1.8, seed=42)
    
    x_coords = [p[0] for p in pos.values()]
    y_coords = [p[1] for p in pos.values()]
    x_margin = (max(x_coords) - min(x_coords)) * 0.35
    y_margin = (max(y_coords) - min(y_coords)) * 0.40
    
    ax.set_xlim(min(x_coords) - x_margin, max(x_coords) + x_margin)
    ax.set_ylim(min(y_coords) - y_margin, max(y_coords) + y_margin)

    nx.draw_networkx_edges(G, pos, width=2, edge_color="#757575", alpha=0.7, ax=ax)
    
    switch_img = load_local_icon(switch_icon_path)
    device_img = load_local_icon(device_icon_path)
    
    label_pos = {}
    y_offset = 0.12
    
    for node, (x, y) in pos.items():
        node_type = G.nodes[node].get("node_type")
        img = switch_img if node_type == "switch" else device_img
        zoom_size = 0.12 if node_type == "switch" else 0.08
        
        if img:
            imagebox = OffsetImage(img, zoom=zoom_size)
            ab = AnnotationBbox(imagebox, (x, y), frameon=False, zorder=3)
            ax.add_artist(ab)
        else:
            color = "#1976D2" if node_type == "switch" else "#388E3C"
            ax.scatter(x, y, s=600, c=color, zorder=3)
        
        label_pos[node] = (x, y - y_offset)

    # Node Labels below icons
    node_labels = {node: G.nodes[node]["label"] for node in G.nodes()}
    node_text_items = nx.draw_networkx_labels(
        G, label_pos, labels=node_labels, font_size=8, font_weight="bold", font_color="#212121", ax=ax,
        horizontalalignment="center", verticalalignment="top"
    )
    
    # Edge Labels
    edge_text_items = nx.draw_networkx_edge_labels(
        G, pos, edge_labels=edge_labels, font_size=8, font_color="#212121", 
        bbox=dict(boxstyle="round,pad=0.3", fc="#FFFFFF", ec="#B0BEC5", lw=1), ax=ax
    )

    # Outline effects for crisp readable text
    text_stroke = [path_effects.withStroke(linewidth=3, foreground="#FFFFFF")]
    
    for text_obj in node_text_items.values():
        text_obj.set_path_effects(text_stroke)
        
    for text_obj in edge_text_items.values():
        text_obj.set_path_effects(text_stroke)

    plt.title(f"Network Topology: {switch_name} (FW: {switch_fw})", fontsize=13, fontweight="bold", pad=20, color="#000000")
    plt.axis("off")
    plt.tight_layout()
    
    # Added pad_inches=0.4 for extra safety margin on file output
    plt.savefig(output_image, format="png", bbox_inches="tight", pad_inches=0.4, facecolor=fig.get_facecolor(), edgecolor='none')
    plt.close()
    print(f"\n[SUCCESS] Integrated topology graphic saved to: {output_image}")

if __name__ == "__main__":
    generate_network_topology(
        config_file="./json_dumps/SWITCH_RUNNING_CONFIG.json", 
        mac_table_file="./json_dumps/SWITCH_MAC_ADDRESS_TABLE.json",
        arp_file="./json_dumps/SWITCH_ARP.json",
        info_file="./json_dumps/SWITCH_INFO.json",
        ip_file="./json_dumps/SWITCH_IP_ADDRESS.json",
        vlans_file="./json_dumps/SWITCH_VLANS.json",
        version_file="./json_dumps/SWITCH_VERSION.json",
        switch_icon_path="./icons/switch.png",
        device_icon_path="./icons/pc.png"
    )