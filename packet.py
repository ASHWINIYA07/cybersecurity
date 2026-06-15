from scapy.all import sniff, IP, TCP, UDP, Raw

def process_packet(packet):
    print("\n" + "=" * 60)

    # Check if packet contains IP layer
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")
        print(f"Protocol       : {protocol}")

        # Identify protocol type
        if packet.haslayer(TCP):
            print("Protocol Name  : TCP")
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")

        elif packet.haslayer(UDP):
            print("Protocol Name  : UDP")
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        # Display payload if available
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            print(f"Payload        : {payload[:100]}")

# Capture packets
print("Starting packet capture... Press Ctrl+C to stop.")
sniff(prn=process_packet, store=False)
