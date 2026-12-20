import json, re, os

MAC_ADDRESS_PATH = "json_dumps/SWITCH_MAC_ADDRESS_TABLE.json"
VLAN_PATH = "json_dumps/SWITCH_VLANS.json"

with open(MAC_ADDRESS_PATH) as f:
    mac_address_data = json.load(f)

with open(VLAN_PATH) as f:
    vlan_data = json.load(f)

for entry in mac_address_data["entries"]:
    if entry.get("type") != "Management":

        vlan_lookup = {vlan["vid"]: vlan for vlan in vlan_data["vlans"]}
        vlan_info = vlan_lookup.get(entry.get("vid"), {})
        
        print(f"Mac address '{entry.get("mac")}' connected to port '{entry.get("port")}' is in VLAN {vlan_info.get("name", "Unknown")} (VID {entry.get("vid")})")
        
        # print("\n".join(f"{k}: {v}" for k, v in entry.items()))
 
""" OR 

non_management_entries = (
    entry for entry in data["entries"] 
    if entry.get("type") != "Management"
)

for entry in non_management_entries:
    for key, val in entry.items():
        print(f"{key}: {val}")
        
"""