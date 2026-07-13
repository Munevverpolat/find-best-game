"""TLS parser testleri."""

from pathlib import Path

from src.pcap_parser import (
    filter_tcp_connection,
    load_packets,
)
from src.tls_parser import (
    extract_handshake_data,
)


PCAP_FILE = Path("data/best_game.pcap")


def test_extract_handshake_data() -> None:
    packets = load_packets(PCAP_FILE)

    connection_packets = filter_tcp_connection(
        packets=packets,
        client_port=43690,
        server_port=443,
    )

    handshake = extract_handshake_data(
        connection_packets
    )

    assert len(handshake.client_random) == 32
    assert len(handshake.server_random) == 32
    assert len(handshake.encrypted_premaster) == 256
    assert handshake.cipher_suite == 0x002F
    assert handshake.extended_master_secret is True
    assert len(handshake.handshake_transcript) > 0