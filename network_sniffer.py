from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime

packet_number = 0


def show_packet(packet):
    global packet_number

    if IP in packet:
        packet_number += 1

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        protocol = packet[IP].proto

        if protocol == 6:
            protocol_name = "TCP"
        elif protocol == 17:
            protocol_name = "UDP"
        elif protocol == 1:
            protocol_name = "ICMP"
        else:
            protocol_name = "Other"

        print("========================================")
        print("Packet Number   :", packet_number)
        print("Timestamp       :", timestamp)
        print("Source IP       :", source_ip)
        print("Destination IP  :", destination_ip)
        print("Protocol        :", protocol_name)

        if TCP in packet:
            print("Source Port     :", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)

        elif UDP in packet:
            print("Source Port     :", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)

        else:
            print("Ports           : Not applicable")

        print("========================================")


print("Basic Network Sniffer Started...")
print("Capturing 10 packets...")
print()

sniff(prn=show_packet, count=10)

print()
print("Packet capture completed.")
