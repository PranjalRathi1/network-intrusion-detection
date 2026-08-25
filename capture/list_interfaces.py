"""
List available network interfaces, so you know exactly what to pass to
`--interface` in live_score.py / cicflowmeter.

Usage:
    python list_interfaces.py
"""

from scapy.all import get_if_list

try:
    # Windows: gives friendly names + descriptions, much easier to read
    # than the raw \Device\NPF_{GUID} strings.
    from scapy.arch.windows import get_windows_if_list

    print("Windows interfaces:\n")
    for iface in get_windows_if_list():
        print(f"  name: {iface.get('name')}")
        print(f"  description: {iface.get('description')}")
        print(f"  guid: {iface.get('guid')}")
        print()
    print("Pass the 'name' value (or description, if cicflowmeter doesn't accept name) to --interface.")
except ImportError:
    # Linux/Mac fallback
    print("Interfaces:\n")
    for name in get_if_list():
        print(f"  {name}")
