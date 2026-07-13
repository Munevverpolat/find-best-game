from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from scapy.all import IP, TCP, Raw, rdpcap
import hashlib
import hmac

PCAP_FILE = "best_game.pcap"
KEY_FILE = "server.key"


# Pcap içindeki bütün paketleri oku.
packets = rdpcap(PCAP_FILE)

encrypted_premaster = None

client_random = None
server_random = None

def p_hash(secret, seed, output_length):
    result = b""
    a = seed

    while len(result) < output_length:
        a = hmac.new(
            secret,
            a,
            hashlib.sha256
        ).digest()

        result += hmac.new(
            secret,
            a + seed,
            hashlib.sha256
        ).digest()

    return result[:output_length]


def tls_prf(secret, label, seed, output_length):
    return p_hash(
        secret,
        label + seed,
        output_length
    )

for index, packet in enumerate(packets):
    if Raw not in packet or IP not in packet or TCP not in packet:
        continue

    # Yalnızca ilk TLS bağlantısını işle:
    # istemci portu 43690, sunucu portu 443.
    ports = {packet[TCP].sport, packet[TCP].dport}

    if ports != {43690, 443}:
        continue

    data = bytes(packet[Raw].load)

    # En az TLS record başlığı ve handshake türü bulunmalı.
    if len(data) < 11:
        continue

    record_type = data[0]
    handshake_type = data[5]
        # ClientHello
    if record_type == 22 and handshake_type == 1:
        client_random = data[11:43]

        print(f"Client Random bulundu: paket {index}")
        print(f"Client Random uzunluğu: {len(client_random)} byte")

    # ServerHello
    if record_type == 22 and handshake_type == 2:
        server_random = data[11:43]

        print(f"Server Random bulundu: paket {index}")
        print(f"Server Random uzunluğu: {len(server_random)} byte")

    # 22 = Handshake
    # 16 = ClientKeyExchange
    if record_type == 22 and handshake_type == 16:
        encrypted_length = int.from_bytes(
            data[9:11],
            byteorder="big"
        )

        encrypted_premaster = data[
            11:11 + encrypted_length
        ]

        print(f"ClientKeyExchange paketi: {index}")
        print(f"Şifreli blok uzunluğu: {encrypted_length} byte")
    
if client_random is None:
    raise RuntimeError("Client Random bulunamadı.")

if server_random is None:
    raise RuntimeError("Server Random bulunamadı.")

if encrypted_premaster is None:
    raise RuntimeError(
        "ClientKeyExchange içindeki şifreli veri bulunamadı."
    )

if encrypted_premaster is None:
    raise RuntimeError(
        "ClientKeyExchange içindeki şifreli veri bulunamadı."
    )


# RSA private key dosyasını yükle.
with open(KEY_FILE, "rb") as key_file:
    private_key = serialization.load_pem_private_key(
        key_file.read(),
        password=None,
    )


# RSA PKCS#1 v1.5 padding kullanarak şifreyi çöz.
premaster_secret = private_key.decrypt(
    encrypted_premaster,
    padding.PKCS1v15(),
)
master_secret = tls_prf(
    premaster_secret,
    b"master secret",
    client_random + server_random,
    48
)

print(f"Master secret uzunluğu: {len(master_secret)} byte")
print(f"Master secret: {master_secret.hex()}")

print(f"Pre-master secret uzunluğu: {len(premaster_secret)} byte")
print(f"Pre-master secret: {premaster_secret.hex()}")
print(
    "İlk iki byte, istemcinin TLS sürümü:",
    premaster_secret[:2].hex(" ")
)
key_block = tls_prf(
    master_secret,
    b"key expansion",
    server_random + client_random,
    72
)

offset = 0

client_write_mac_key = key_block[offset:offset + 20]
offset += 20

server_write_mac_key = key_block[offset:offset + 20]
offset += 20

client_write_key = key_block[offset:offset + 16]
offset += 16

server_write_key = key_block[offset:offset + 16]
offset += 16

print("\nÜretilen anahtarlar:")
print("Client MAC key uzunluğu:", len(client_write_mac_key))
print("Server MAC key uzunluğu:", len(server_write_mac_key))
print("Client AES key uzunluğu:", len(client_write_key))
print("Server AES key uzunluğu:", len(server_write_key))
print(f"Client Random: {client_random.hex()}")
print(f"Server Random: {server_random.hex()}")