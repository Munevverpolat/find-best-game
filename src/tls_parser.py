"""TLS kayıtlarını ve handshake mesajlarını ayrıştırır."""

from dataclasses import dataclass
from typing import Iterator, List, Optional, Tuple

from scapy.packet import Packet

from src.pcap_parser import get_raw_payload


TLS_RECORD_TYPES = {
    20: "Change Cipher Spec",
    21: "Alert",
    22: "Handshake",
    23: "Application Data",
}

TLS_HANDSHAKE_TYPES = {
    1: "ClientHello",
    2: "ServerHello",
    4: "NewSessionTicket",
    11: "Certificate",
    12: "ServerKeyExchange",
    14: "ServerHelloDone",
    16: "ClientKeyExchange",
    20: "Finished",
}

TLS_CIPHER_SUITES = {
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
}

TLS_RECORD_HANDSHAKE = 22

HANDSHAKE_CLIENT_HELLO = 1
HANDSHAKE_SERVER_HELLO = 2
HANDSHAKE_CLIENT_KEY_EXCHANGE = 16

EXTENDED_MASTER_SECRET_EXTENSION = 0x0017


@dataclass
class TLSHandshakeData:
    """TLS bağlantısından çıkarılan handshake bilgileri."""

    client_random: bytes
    server_random: bytes
    encrypted_premaster: bytes
    cipher_suite: int
    extended_master_secret: bool
    handshake_transcript: bytes


def iter_tls_records(data: bytes) -> Iterator[Tuple[int, bytes]]:
    """
    Bir TCP payload içindeki ardışık TLS kayıtlarını ayırır.

    Her sonuç:
        (record_type, record_payload)
    """

    position = 0

    while position + 5 <= len(data):
        record_type = data[position]

        record_length = int.from_bytes(
            data[position + 3:position + 5],
            byteorder="big",
        )

        record_end = position + 5 + record_length

        if record_end > len(data):
            break

        record_payload = data[position + 5:record_end]

        yield record_type, record_payload

        position = record_end


def extract_cipher_suite(server_hello_record: bytes) -> int:
    """
    TLS kayıt başlığıyla birlikte verilen ServerHello içinden
    seçilen cipher suite değerini çıkarır.
    """

    if len(server_hello_record) < 44:
        raise ValueError("ServerHello verisi beklenenden kısa.")

    # 5 byte TLS record header
    # 4 byte handshake header
    # 2 byte TLS version
    # 32 byte Server Random
    session_id_length_index = 5 + 4 + 2 + 32
    session_id_length = server_hello_record[
        session_id_length_index
    ]

    cipher_suite_index = (
        session_id_length_index
        + 1
        + session_id_length
    )

    cipher_suite_bytes = server_hello_record[
        cipher_suite_index:cipher_suite_index + 2
    ]

    if len(cipher_suite_bytes) != 2:
        raise ValueError("Cipher suite alanı okunamadı.")

    return int.from_bytes(
        cipher_suite_bytes,
        byteorder="big",
    )


def server_hello_has_extended_master_secret(
    server_hello_record: bytes,
) -> bool:
    """
    ServerHello içindeki Extended Master Secret extension'ını
    (0x0017) kontrol eder.
    """

    if len(server_hello_record) < 44:
        return False

    session_id_length_index = 5 + 4 + 2 + 32
    session_id_length = server_hello_record[
        session_id_length_index
    ]

    cipher_suite_index = (
        session_id_length_index
        + 1
        + session_id_length
    )

    # Cipher suite: 2 byte
    # Compression method: 1 byte
    extensions_length_index = cipher_suite_index + 2 + 1

    if len(server_hello_record) < extensions_length_index + 2:
        return False

    extensions_length = int.from_bytes(
        server_hello_record[
            extensions_length_index:extensions_length_index + 2
        ],
        byteorder="big",
    )

    position = extensions_length_index + 2
    extensions_end = position + extensions_length

    if extensions_end > len(server_hello_record):
        raise ValueError("ServerHello extension alanı eksik.")

    while position + 4 <= extensions_end:
        extension_type = int.from_bytes(
            server_hello_record[position:position + 2],
            byteorder="big",
        )

        extension_length = int.from_bytes(
            server_hello_record[position + 2:position + 4],
            byteorder="big",
        )

        position += 4

        extension_end = position + extension_length

        if extension_end > extensions_end:
            raise ValueError("Geçersiz ServerHello extension uzunluğu.")

        print(
            f"  ServerHello extension: "
            f"0x{extension_type:04x}, "
            f"uzunluk: {extension_length}"
        )

        if extension_type == EXTENDED_MASTER_SECRET_EXTENSION:
            return True

        position = extension_end

    return False


def extract_handshake_transcript(
    packets: List[Packet],
) -> bytes:
    """
    ClientHello mesajından ClientKeyExchange mesajının sonuna kadar
    tüm plaintext handshake mesajlarını toplar.

    TLS record başlıkları transcript'e dahil edilmez.
    Her handshake mesajının 4 byte başlığı dahil edilir.
    """

    transcript = b""
    handshake_buffer = b""
    client_key_exchange_found = False

    for packet in packets:
        raw_data = get_raw_payload(packet)

        if not raw_data:
            continue

        for record_type, record_payload in iter_tls_records(raw_data):
            if record_type != TLS_RECORD_HANDSHAKE:
                continue

            handshake_buffer += record_payload

            while len(handshake_buffer) >= 4:
                handshake_length = int.from_bytes(
                    handshake_buffer[1:4],
                    byteorder="big",
                )

                total_message_length = 4 + handshake_length

                if len(handshake_buffer) < total_message_length:
                    break

                handshake_message = handshake_buffer[
                    :total_message_length
                ]

                handshake_buffer = handshake_buffer[
                    total_message_length:
                ]

                handshake_type = handshake_message[0]

                transcript += handshake_message

                if handshake_type == HANDSHAKE_CLIENT_KEY_EXCHANGE:
                    client_key_exchange_found = True
                    break

            if client_key_exchange_found:
                break

        if client_key_exchange_found:
            break

    if not client_key_exchange_found:
        raise RuntimeError(
            "Handshake transcript içinde "
            "ClientKeyExchange bulunamadı."
        )

    return transcript


def inspect_tls_records(packets: List[Packet]) -> None:
    """TLS kayıt ve handshake türlerini ekrana yazdırır."""

    for index, packet in enumerate(packets):
        data = get_raw_payload(packet)

        if len(data) < 5:
            continue

        record_type = data[0]
        record_name = TLS_RECORD_TYPES.get(
            record_type,
            "Bilinmeyen",
        )

        print(
            f"Paket {index}: {record_name} "
            f"(0x{record_type:02x})"
        )

        if record_type != TLS_RECORD_HANDSHAKE or len(data) < 6:
            continue

        handshake_type = data[5]
        handshake_name = TLS_HANDSHAKE_TYPES.get(
            handshake_type,
            "Bilinmeyen veya şifreli handshake",
        )

        print(
            f"  Handshake türü: {handshake_name} "
            f"(0x{handshake_type:02x})"
        )

        if handshake_type == HANDSHAKE_SERVER_HELLO:
            cipher_suite = extract_cipher_suite(data)
            cipher_name = TLS_CIPHER_SUITES.get(
                cipher_suite,
                "Bilinmeyen cipher suite",
            )

            print(
                f"  Cipher suite: {cipher_name} "
                f"(0x{cipher_suite:04x})"
            )


def extract_handshake_data(
    packets: List[Packet],
) -> TLSHandshakeData:
    """Tek bir TLS bağlantısından gerekli handshake verilerini çıkarır."""

    client_random: Optional[bytes] = None
    server_random: Optional[bytes] = None
    encrypted_premaster: Optional[bytes] = None
    cipher_suite: Optional[int] = None
    extended_master_secret = False

    for index, packet in enumerate(packets):
        data = get_raw_payload(packet)

        if len(data) < 6:
            continue

        record_type = data[0]

        if record_type != TLS_RECORD_HANDSHAKE:
            continue

        handshake_type = data[5]

        if handshake_type == HANDSHAKE_CLIENT_HELLO:
            if len(data) < 43:
                raise ValueError("ClientHello verisi kısa.")

            client_random = data[11:43]

            print(f"Client Random bulundu: paket {index}")

        elif handshake_type == HANDSHAKE_SERVER_HELLO:
            if len(data) < 43:
                raise ValueError("ServerHello verisi kısa.")

            server_random = data[11:43]
            cipher_suite = extract_cipher_suite(data)

            print(f"Server Random bulundu: paket {index}")

            extended_master_secret = (
                server_hello_has_extended_master_secret(data)
            )

            print(
                "Extended Master Secret:",
                "Evet" if extended_master_secret else "Hayır",
            )

        elif handshake_type == HANDSHAKE_CLIENT_KEY_EXCHANGE:
            if len(data) < 11:
                raise ValueError(
                    "ClientKeyExchange verisi kısa."
                )

            encrypted_length = int.from_bytes(
                data[9:11],
                byteorder="big",
            )

            encrypted_premaster = data[
                11:11 + encrypted_length
            ]

            if len(encrypted_premaster) != encrypted_length:
                raise ValueError(
                    "Şifreli pre-master secret eksik."
                )

            print(
                f"ClientKeyExchange bulundu: paket {index}"
            )

            print(
                "Şifreli blok uzunluğu:",
                len(encrypted_premaster),
                "byte",
            )

    if client_random is None:
        raise RuntimeError("Client Random bulunamadı.")

    if server_random is None:
        raise RuntimeError("Server Random bulunamadı.")

    if encrypted_premaster is None:
        raise RuntimeError(
            "Şifreli pre-master secret bulunamadı."
        )

    if cipher_suite is None:
        raise RuntimeError("Cipher suite bulunamadı.")

    handshake_transcript = extract_handshake_transcript(
        packets
    )

    print(
        "Handshake transcript uzunluğu:",
        len(handshake_transcript),
        "byte",
    )

    return TLSHandshakeData(
        client_random=client_random,
        server_random=server_random,
        encrypted_premaster=encrypted_premaster,
        cipher_suite=cipher_suite,
        extended_master_secret=extended_master_secret,
        handshake_transcript=handshake_transcript,
    )