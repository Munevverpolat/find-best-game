"""Find Best Game projesinin ana çalışma dosyası."""

from pathlib import Path

from scapy.all import IP

from src.key_derivation import (
    derive_tls_keys,
    load_rsa_private_key,
)
from src.pcap_parser import (
    filter_tcp_connection,
    get_raw_payload,
    load_packets,
)
from src.tls_decryptor import decrypt_tls_cbc_record
from src.tls_parser import (
    TLS_CIPHER_SUITES,
    extract_handshake_data,
)


PCAP_FILE = Path("data/best_game.pcap")
KEY_FILE = Path("data/server.key")

SERVER_IP = "10.200.201.33"
CLIENT_PORT = 43690
SERVER_PORT = 443


def main() -> None:
    # 1. PCAP dosyasını oku.
    packets = load_packets(PCAP_FILE)

    print("Toplam paket sayısı:", len(packets))

    # 2. İlk TLS bağlantısına ait paketleri seç.
    connection_packets = filter_tcp_connection(
        packets=packets,
        client_port=CLIENT_PORT,
        server_port=SERVER_PORT,
    )

    print(
        "Seçilen TCP bağlantısındaki paket sayısı:",
        len(connection_packets),
    )

    # 3. TLS handshake bilgilerini çıkar.
    handshake = extract_handshake_data(
        connection_packets
    )

    cipher_suite_name = TLS_CIPHER_SUITES.get(
        handshake.cipher_suite,
        "Bilinmeyen cipher suite",
    )

    print(
        "\nCipher suite:",
        cipher_suite_name,
        f"(0x{handshake.cipher_suite:04x})",
    )

    if handshake.cipher_suite != 0x002F:
        raise RuntimeError(
            "Desteklenmeyen cipher suite: "
            f"0x{handshake.cipher_suite:04x}"
        )

    # 4. RSA private key dosyasını yükle.
    private_key = load_rsa_private_key(KEY_FILE)

    print(
        "RSA private key uzunluğu:",
        private_key.key_size,
        "bit",
    )

    # 5. Pre-master, master secret ve trafik anahtarlarını üret.
    tls_keys = derive_tls_keys(
        private_key=private_key,
        encrypted_premaster=handshake.encrypted_premaster,
        client_random=handshake.client_random,
        server_random=handshake.server_random,
        extended_master_secret=(
            handshake.extended_master_secret
        ),
        handshake_transcript=(
            handshake.handshake_transcript
        ),
    )

    print("\nTLS anahtar üretimi başarılı:")

    print(
        "Pre-master secret uzunluğu:",
        len(tls_keys.premaster_secret),
        "byte",
    )

    print(
        "Master secret uzunluğu:",
        len(tls_keys.master_secret),
        "byte",
    )

    print(
        "Client MAC key uzunluğu:",
        len(tls_keys.client_write_mac_key),
        "byte",
    )

    print(
        "Server MAC key uzunluğu:",
        len(tls_keys.server_write_mac_key),
        "byte",
    )

    print(
        "Client AES key uzunluğu:",
        len(tls_keys.client_write_key),
        "byte",
    )

    print(
        "Server AES key uzunluğu:",
        len(tls_keys.server_write_key),
        "byte",
    )
    print("\nApplication Data kayıtları çözülüyor:")

    # Her yöndeki ilk şifreli kayıt Finished mesajıdır ve
    # sequence number değeri 0'dır.
    # Bu nedenle ilk Application Data kaydı sequence number 1 kullanır.
    client_sequence_number = 1
    server_sequence_number = 1

    for index, packet in enumerate(connection_packets):
        record = get_raw_payload(packet)

        if len(record) < 5:
            continue

        # 23 = TLS Application Data
        if record[0] != 23:
            continue

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if destination_ip == SERVER_IP:
            direction = "Client -> Server"
            aes_key = tls_keys.client_write_key
            mac_key = tls_keys.client_write_mac_key
            sequence_number = client_sequence_number
            client_sequence_number += 1

        elif source_ip == SERVER_IP:
            direction = "Server -> Client"
            aes_key = tls_keys.server_write_key
            mac_key = tls_keys.server_write_mac_key
            sequence_number = server_sequence_number
            server_sequence_number += 1

        else:
            print(
                f"Paket {index}: yön belirlenemedi, atlandı."
            )
            continue

        print(f"\nPaket {index}: {direction}")
        print("  TLS sequence number:", sequence_number)

        try:
            decrypted_record = decrypt_tls_cbc_record(
                record=record,
                aes_key=aes_key,
                mac_key=mac_key,
                sequence_number=sequence_number,
            )

        except ValueError as error:
            print("  Çözme başarısız:", error)
            continue

        plaintext = decrypted_record.plaintext

        print(
            "  Padding uzunluğu:",
            decrypted_record.padding_size,
            "byte",
        )

        print(
            "  MAC doğrulaması:",
            "Başarılı" if decrypted_record.mac_valid else "Başarısız",
        )

        if not decrypted_record.mac_valid:
            print(
                "  Uyarı: Kayıt çözüldü ancak bütünlük "
                "doğrulaması başarısız."
            )

        print(
            "  Plaintext uzunluğu:",
            len(plaintext),
            "byte",
        )

        decoded_text = plaintext.decode(
            "utf-8",
            errors="replace",
        )

        print("  Metin:")
        print(decoded_text)


if __name__ == "__main__":
    main()