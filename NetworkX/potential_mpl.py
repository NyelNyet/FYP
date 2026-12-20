import json
import matplotlib.pyplot as plt
from matplotlib.offsetbox import OffsetImage, AnnotationBbox
import networkx as nx

def load_json(filepath):
    with open(filepath, 'r') as f:
        return json.load(f)

def generate_interactive_matplotlib_icons(config_file, mac_table_file):
    config_data = load_json(config_file)
    mac_data = load_json(mac_table_file)
    
    metadata = config_data.get("metadata", {})
    switch_name = metadata.get("System Name", "GS-4210-24T2S")
    vlans = config_data.get("vlans", {})
    
    G = nx.Graph()
    G.add_node(switch_name, label=switch_name, node_type="switch", info=metadata.get("System Description"))
    
    for entry in mac_data.get("entries", []):
        port = entry.get("port")
        mac = entry.get("mac")
        vid = str(entry.get("vid"))
        
        if port == "CPU" or entry.get("type") == "Management":
            continue
            
        vlan_name = vlans.get(vid, {}).get("name", f"VLAN {vid}")
        endpoint_id = f"Device_{mac}"
        
        G.add_node(
            endpoint_id, 
            label=f"MAC: {mac}", 
            node_type="device",
            info=f"Port: {port} | VLAN: {vid} ({vlan_name})"
        )
        G.add_edge(switch_name, endpoint_id, label=f"{port} (VLAN {vid})")

    pos = nx.spring_layout(G, k=1.5, seed=42)
    
    fig, ax = plt.subplots(figsize=(10, 7))
    ax.set_facecolor("#FFFFFF")
    
    # Draw edges
    nx.draw_networkx_edges(G, pos, width=2, edge_color="#757575", ax=ax)
    
    # Load or generate icon image arrays (Using Matplotlib built-in shape markers as placeholder images)
    # Replace these with plt.imread("switch.png") or PIL images as needed
    node_artists = {}
    
    for node, (x, y) in pos.items():
        # Determine image/color based on node type
        is_switch = G.nodes[node]["node_type"] == "switch"
        color = "#1976D2" if is_switch else "#388E3C"
        
        # Draw node marker/icon at (x, y)
        marker = ax.plot(x, y, marker="o" if is_switch else "s", markersize=30, color=color, zorder=3)[0]
        node_artists[node] = (x, y, G.nodes[node]["info"])
        
        # Draw text BELOW icon by applying vertical offset to Y position
        text_y_offset = y - 0.08
        ax.text(
            x, text_y_offset, 
            G.nodes[node]["label"], 
            fontsize=9, 
            fontweight="bold", 
            ha="center", 
            va="top",
            bbox=dict(boxstyle="round,pad=0.2", fc="#FFFFFF", ec="#CCCCCC", alpha=0.9)
        )

    # Add Edge Labels
    edge_labels = nx.get_edge_attributes(G, 'label')
    nx.draw_networkx_edge_labels(G, pos, edge_labels=edge_labels, font_size=8, ax=ax)
    
    # -------------------------------------------------------------
    # CLICK INTERACTIVITY HANDLER
    # -------------------------------------------------------------
    annotation = ax.annotate(
        "", xy=(0,0), xytext=(20,20), textcoords="offset points",
        bbox=dict(boxstyle="round", fc="yellow", ec="black", lw=1),
        arrowprops=dict(arrowstyle="->")
    )
    annotation.set_visible(False)
    
    def on_click(event):
        if event.inaxes == ax:
            for node, (nx_x, nx_y, info) in node_artists.items():
                # Check distance from click point to node location
                if (event.xdata - nx_x)**2 + (event.ydata - nx_y)**2 < 0.005:
                    annotation.xy = (nx_x, nx_y)
                    annotation.set_text(f"Node: {node}\n{info}")
                    annotation.set_visible(True)
                    fig.canvas.draw_idle()
                    return
            annotation.set_visible(False)
            fig.canvas.draw_idle()

    fig.canvas.mpl_connect('button_press_event', on_click)
    
    plt.title(f"Network Topology (Click Nodes to Inspect): {switch_name}", fontsize=12, fontweight="bold")
    plt.axis("off")
    plt.tight_layout()
    plt.show()  # Opens desktop GUI window with click interactivity

if __name__ == "__main__":
    generate_interactive_matplotlib_icons("./json_dumps/SWITCH_RUNNING_CONFIG.json", "./json_dumps/SWITCH_MAC_ADDRESS_TABLE.json")