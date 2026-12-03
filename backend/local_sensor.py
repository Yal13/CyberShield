
import os
import time
import threading
import requests

from datetime import datetime
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP

SERVER = "http://127.0.0.1:5001"
TOKEN = os.environ.get("CYBERSHIELD_AGENT_TOKEN", "")
INTERFACE = os.environ.get("CYBERSHIELD_INTERFACE") or None

if not TOKEN:
    raise SystemExit("CYBERSHIELD_AGENT_TOKEN environment variable is missing.")

HEADERS = {"Authorization": f"Bearer {TOKEN}"}

sniffer = None
running = False
packets = []
lock = threading.Lock()


def capture_packet(packet):
    if IP not in packet:
        return

    ip = packet[IP]
    protocol = "OTHER"
    source_port = None
    destination_port = None

    if TCP in packet:
        protocol = "TCP"
        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)
    elif UDP in packet:
        protocol = "UDP"
        source_port = int(packet[UDP].sport)
        destination_port = int(packet[UDP].dport)
    elif ICMP in packet:
        protocol = "ICMP"

    record = {
        "timestamp": datetime.now().isoformat(),
        "source_ip": ip.src,
        "destination_ip": ip.dst,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "packet_size": len(packet)
    }

    with lock:
        packets.append(record)


def start_capture():
    global sniffer, running

    if running:
        return

    sniffer = AsyncSniffer(
        iface=INTERFACE,
        prn=capture_packet,
        store=False
    )
    sniffer.start()
    running = True
    print("Packet monitoring STARTED")


def stop_capture():
    global sniffer, running

    if sniffer and running:
        sniffer.stop()

    sniffer = None
    running = False
    print("Packet monitoring STOPPED")


def send_heartbeat():
    try:
        requests.post(
            f"{SERVER}/api/agent/heartbeat",
            json={"running": running},
            headers=HEADERS,
            timeout=15
        )
    except requests.RequestException as error:
        print("Heartbeat error:", error)


def check_command():
    try:
        response = requests.get(
            f"{SERVER}/api/agent/command",
            headers=HEADERS,
            timeout=15
        )
        response.raise_for_status()
        return response.json().get("command", "stop")
    except requests.RequestException as error:
        print("Command error:", error)
        return None


def upload_packets():
    with lock:
        if not packets:
            return
        batch = packets[:200]
        del packets[:200]

    try:
        response = requests.post(
            f"{SERVER}/api/agent/packets",
            json={"packets": batch},
            headers=HEADERS,
            timeout=20
        )
        response.raise_for_status()
        print("Uploaded packets:", len(batch))
    except requests.RequestException as error:
        print("Upload error:", error)
        with lock:
            packets[:0] = batch


def main():
    print("CyberShield Remote Sensor")
    print("Server:", SERVER)
    print("Interface:", INTERFACE or "Default interface")

    try:
        while True:
            command = check_command()

            if command == "start":
                start_capture()
            elif command == "stop":
                stop_capture()

            send_heartbeat()
            upload_packets()

            time.sleep(3)

    except KeyboardInterrupt:
        print("\nStopping sensor...")
        stop_capture()
        send_heartbeat()


if __name__ == "__main__":
    main()
