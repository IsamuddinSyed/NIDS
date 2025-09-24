from scapy.all import sniff

def start_sniffing(packet_handler):
    sniff(prn=packet_handler, store=0)
