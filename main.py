from sniffer import start_sniffing
from detection import detect_syn_flood
from alert import raise_alert
from datetime import datetime

def handle_packet(packet):

    print(f"[{datetime.now().strftime('%H:%M:%S')}] Packet received: {packet.summary()}")

    # Run detection logic
    alert = detect_syn_flood(packet)

    #  If alert is returned, raise it
    if alert:
        raise_alert(alert)

# Start sniffing with the custom handler
start_sniffing(handle_packet)
