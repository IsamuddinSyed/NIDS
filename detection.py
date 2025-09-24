from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6

# Keep track of how many SYN packets we've seen from each IP
syn_count = {}

# Keep track of which IPs we've already alerted on
alerted_ips = set()

# Set your detection threshold here
SYN_THRESHOLD = 5  # Raise an alert after more than 10 SYNs

def detect_syn_flood(packet):
    # Only process packets that have TCP and either IPv4 or IPv6
    if packet.haslayer(TCP) and (packet.haslayer(IP) or packet.haslayer(IPv6)):
        # Get the correct layer (IP or IPv6)
        ip_layer = packet[IP] if packet.haslayer(IP) else packet[IPv6]

        # Extract source IP and TCP flags
        src_ip = ip_layer.src
        flags = packet[TCP].flags

        # We're only interested in SYN packets (flag 'S' only)
        if flags == "S":
            syn_count[src_ip] = syn_count.get(src_ip, 0) + 1

            # Trigger alert only if threshold is passed AND we haven't alerted on this IP yet
            if syn_count[src_ip] > SYN_THRESHOLD and src_ip not in alerted_ips:
                alerted_ips.add(src_ip)
                return f"Potential SYN flood from {src_ip}"

    return None
