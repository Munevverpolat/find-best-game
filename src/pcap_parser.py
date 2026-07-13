from pathlib import Path
from typing import List

from scapy.all import IP, TCP, Raw, rdpcap
from scapy.packet import Packet

def load_packets(pcap_path: Path) -> List[Packet]:
    """
    PCAP dosyasındaki bütün paketleri okur.

    Args:
        pcap_path: Okunacak pcap dosyasının yolu.

    Returns:
        Scapy paketlerinden oluşan liste.
    """
    if not pcap_path.is_file():
        raise FileNotFoundError(
            f"PCAP dosyası bulunamadı: {pcap_path}"
        )

    packets = rdpcap(str(pcap_path))
    return list(packets)


def filter_tcp_connection(
    packets: List[Packet],
    client_port: int,
    server_port: int = 443,
) -> List[Packet]:
    """
    Belirli istemci ve sunucu portlarına ait TCP bağlantısını filtreler.

    Bağlantının iki yönünü de alır:
    client -> server
    server -> client
    """
    filtered_packets = []
    expected_ports = {client_port, server_port}

    for packet in packets:
        if IP not in packet or TCP not in packet:
            continue

        packet_ports = {
            int(packet[TCP].sport),
            int(packet[TCP].dport),
        }

        if packet_ports == expected_ports:
            filtered_packets.append(packet)

    return filtered_packets


def get_raw_payload(packet: Packet) -> bytes:
    """
    Bir TCP paketinin Raw payload alanını byte olarak döndürür.

    Raw katmanı yoksa boş byte dizisi döndürür.
    """
    if Raw not in packet:
        return b""

    return bytes(packet[Raw].load)