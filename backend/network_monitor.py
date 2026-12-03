
from collections import deque, Counter
from datetime import datetime
from threading import Lock
from database import save_network_packets
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP


WIFI_INTERFACE = (
    r"\Device\NPF_{D6B3E0C9-DCD9-4402-9000-A5E5FBA94457}"
)


class LiveNetworkMonitor:

    def __init__(self):
        self.sniffer = None
        self.running = False

        self.pending_packets = []
        self.events = deque(maxlen=500)
        self.protocol_counts = Counter()
        self.source_counts = Counter()
        self.port_counts = Counter()

        self.total_packets = 0
        self.total_bytes = 0

        self.lock = Lock()

    def process_packet(self, packet):

        if IP not in packet:
            return

        ip = packet[IP]

        protocol = "OTHER"
        source_port = None
        destination_port = None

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

        event = {
            "timestamp": datetime.now().isoformat(
                timespec="seconds"
            ),
            "source_ip": ip.src,
            "destination_ip": ip.dst,
            "protocol": protocol,
            "source_port": source_port,
            "destination_port": destination_port,
            "packet_size": len(packet)
        }

        with self.lock:

            self.events.appendleft(event)

            self.total_packets += 1
            self.total_bytes += len(packet)

            self.protocol_counts[protocol] += 1
            self.source_counts[ip.src] += 1

            if destination_port is not None:
                self.port_counts[destination_port] += 1

    def start(self):

        with self.lock:

            if self.running:
                return False, "Monitoring is already running."

            self.events.clear()
            self.protocol_counts.clear()
            self.source_counts.clear()
            self.port_counts.clear()

            self.total_packets = 0
            self.total_bytes = 0

        try:

            self.sniffer = AsyncSniffer(
                iface=WIFI_INTERFACE,
                filter="ip and (tcp or udp or icmp)",
                prn=self.process_packet,
                store=False
            )

            self.sniffer.start()

            with self.lock:
                self.running = True

            return True, "Live monitoring started."

        except Exception as error:

            self.sniffer = None

            return False, str(error)

    def stop(self):

        if not self.running:
            return False, "Monitoring is not running."

        try:

            if self.sniffer:
                self.sniffer.stop()

            with self.lock:
                self.running = False

            return True, "Live monitoring stopped."

        except Exception as error:

            with self.lock:
                self.running = False

            return False, str(error)

    def get_status(self):

        with self.lock:

            return {
                "running": self.running,
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "protocols": dict(self.protocol_counts),
                "top_sources": dict(
                    self.source_counts.most_common(10)
                ),
                "top_ports": dict(
                    self.port_counts.most_common(10)
                )
            }

    def get_events(self, limit=100):

        with self.lock:
            return list(self.events)[:limit]


network_monitor = LiveNetworkMonitor()
