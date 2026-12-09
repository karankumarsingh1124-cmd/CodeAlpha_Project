from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime


def process_packet(packet):
  timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

  if IP in packet:
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    protocol = "OTHER"

    if TCP in packet:
      protocol = f"TCP ({packet[TCP].sport} -> {packet[TCP].dport})"
    elif UDP in packet:
      protocol = f"UDP ({packet[UDP].sport} -> {packet[UDP].dport})"
    elif ICMP in packet:
      protocol = "ICMP"

    print(f"\n[{timestamp}] {src_ip} -> {dst_ip} | {protocol}")

    if Raw in packet:
      payload = bytes(packet[Raw].load)
      preview = payload[:120].decode("utf-8", errors="replace")
      print(f"Payload ({len(payload)} bytes): {preview}")


if __name__ == "__main__":
  print("Starting Basic Network Sniffer... Press Ctrl+C to stop.")
  # Run with sudo / Administrator privileges
  sniff(prn=process_packet, store=False)