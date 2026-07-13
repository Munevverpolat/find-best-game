from scapy.all import Raw, rdpcap


packets = rdpcap("best_game.pcap")

record_types = {
    20: "Change Cipher Spec",
    21: "Alert",
    22: "Handshake",
    23: "Application Data",
}

handshake_types = {
    1: "ClientHello",
    2: "ServerHello",
    4: "NewSessionTicket",
    11: "Certificate",
    12: "ServerKeyExchange",
    14: "ServerHelloDone",
    16: "ClientKeyExchange",
    20: "Finished",
}
cipher_suites = {
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
}

print("Toplam paket:", len(packets))

for index, packet in enumerate(packets):
    if Raw not in packet:
        continue

    data = bytes(packet[Raw].load)

    if len(data) < 5:
        continue

    record_type = data[0]
    record_name = record_types.get(record_type, "Bilinmeyen")

    print(
        f"Paket {index}: "
        f"{record_name} "
        f"(değer: {record_type}, hex: {record_type:#04x})"
    )
    if record_type == 22 and len(data) > 5:
        handshake_type = data[5]
        handshake_name = handshake_types.get(
            handshake_type,
            "Bilinmeyen veya şifreli handshake"
        )

        print(
            f"  Handshake türü: {handshake_name} "
            f"(değer: {handshake_type}, hex: {handshake_type:#04x})"
        )
    if record_type == 22 and len(data) > 43 and data[5] == 2:
        # TLS kayıt başlığı: 5 byte
        # Handshake başlığı: 4 byte
        # ServerHello sürümü: 2 byte
        # Server Random: 32 byte
        session_id_length_index = 5 + 4 + 2 + 32

        session_id_length = data[session_id_length_index]

        cipher_suite_index = (
            session_id_length_index
            + 1
            + session_id_length
        )

        cipher_suite = int.from_bytes(
            data[cipher_suite_index:cipher_suite_index + 2],
            byteorder="big"
        )

        cipher_suite_name = cipher_suites.get(
            cipher_suite,
            "Bilinmeyen cipher suite"
        )

        print(
            f"  Seçilen cipher suite: "
            f"{cipher_suite_name} "
            f"(0x{cipher_suite:04x})"
        )