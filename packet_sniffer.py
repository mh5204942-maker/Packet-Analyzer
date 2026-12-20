from scapy.all import sniff
def handle_packet (pkt):
    print(pkt.summary())

print("sniffing 10 packet open sit into your browser.")
sniff(prn=handle_packet, count=10, store=False)