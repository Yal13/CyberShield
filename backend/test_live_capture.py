
from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

WIFI_INTERFACE = (
    r"\Device\NPF_{D6B3E0C9-DCD9-4402-9000-A5E5FBA94457}"
)

def analyze_packet(packet):

    if IP not in packet:
        return

    ip = packet[IP]

    protocol = "OTHER"
    source_port = "-"
    destination_port = "-"

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif ICMP in packet:
        protocol = "ICMP"

    print({
        "time": datetime.now().strftime("%H:%M:%S"),
        "source_ip": ip.src,
        "destination_ip": ip.dst,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "packet_size": len(packet)
    })


if __name__ == "__main__":

    print("=" * 55)
    print("CYBERSHIELD - LIVE NETWORK MONITOR")
    print("=" * 55)

    print("Interface: Wi-Fi")
    print("Monitoring for 20 seconds...")
    print("Press Ctrl+C to stop early.")

    try:
        sniff(
            iface=WIFI_INTERFACE,
            filter="ip",
            prn=analyze_packet,
            timeout=20,
            store=False
        )

        print("\nLive capture test completed.")

    except PermissionError:
        print("\nPermission denied. Run PowerShell as Administrator.")

    except Exception as error:
        print("\nCapture error:", error)
