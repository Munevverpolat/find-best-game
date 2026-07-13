"""TLS 1.2 AES-CBC kayıtlarını çözme ve MAC doğrulama işlemleri."""

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)


@dataclass
class DecryptedTLSRecord:
    """Çözülmüş bir TLS kaydının sonuçları."""

    plaintext: bytes
    received_mac: bytes
    expected_mac: bytes
    padding_size: int
    mac_valid: bool


def calculate_tls_mac(
    mac_key: bytes,
    sequence_number: int,
    record_type: int,
    record_version: bytes,
    plaintext: bytes,
) -> bytes:
    """
    TLS_RSA_WITH_AES_128_CBC_SHA için HMAC-SHA1 hesaplar.

    MAC girdisi:
        sequence_number
        + record_type
        + record_version
        + plaintext_length
        + plaintext
    """

    if len(record_version) != 2:
        raise ValueError("TLS record version alanı 2 byte olmalıdır.")

    mac_input = (
        sequence_number.to_bytes(8, byteorder="big")
        + bytes([record_type])
        + record_version
        + len(plaintext).to_bytes(2, byteorder="big")
        + plaintext
    )

    return hmac.new(
        mac_key,
        mac_input,
        hashlib.sha1,
    ).digest()


def decrypt_tls_cbc_record(
    record: bytes,
    aes_key: bytes,
    mac_key: bytes,
    sequence_number: int,
) -> DecryptedTLSRecord:
    """
    TLS 1.2 AES-128-CBC kaydını çözer ve HMAC-SHA1 doğrular.
    """

    if len(record) < 5:
        raise ValueError("TLS kaydı 5 byte başlıktan kısa.")

    record_type = record[0]
    record_version = record[1:3]

    if record_type != 23:
        raise ValueError(
            f"Beklenen Application Data değil: {record_type}"
        )

    record_length = int.from_bytes(
        record[3:5],
        byteorder="big",
    )

    encrypted_payload = record[5:5 + record_length]

    if len(encrypted_payload) != record_length:
        raise ValueError("TLS kaydının şifreli payload alanı eksik.")

    block_size = 16

    # En az explicit IV ve bir adet şifreli blok bulunmalıdır.
    if len(encrypted_payload) < block_size * 2:
        raise ValueError("Şifreli TLS kaydı çok kısa.")

    explicit_iv = encrypted_payload[:block_size]
    ciphertext = encrypted_payload[block_size:]

    if len(ciphertext) % block_size != 0:
        raise ValueError(
            "AES-CBC ciphertext uzunluğu 16'nın katı değil."
        )

    cipher = Cipher(
        algorithms.AES(aes_key),
        modes.CBC(explicit_iv),
    )

    decryptor = cipher.decryptor()

    decrypted = (
        decryptor.update(ciphertext)
        + decryptor.finalize()
    )

    if not decrypted:
        raise ValueError("AES çözme işlemi boş sonuç üretti.")

    # TLS CBC padding alanında her byte aynı değere sahip olmalıdır.
    padding_length = decrypted[-1]
    padding_size = padding_length + 1

    if padding_size > len(decrypted):
        raise ValueError("Geçersiz TLS padding uzunluğu.")

    padding_bytes = decrypted[-padding_size:]

    if any(value != padding_length for value in padding_bytes):
        raise ValueError(
            "TLS padding doğrulaması başarısız."
        )

    without_padding = decrypted[:-padding_size]

    mac_size = 20  # HMAC-SHA1 çıktısı 20 byte

    if len(without_padding) < mac_size:
        raise ValueError("Çözülmüş kayıtta MAC alanı bulunmuyor.")

    plaintext = without_padding[:-mac_size]
    received_mac = without_padding[-mac_size:]

    expected_mac = calculate_tls_mac(
        mac_key=mac_key,
        sequence_number=sequence_number,
        record_type=record_type,
        record_version=record_version,
        plaintext=plaintext,
    )

    mac_valid = hmac.compare_digest(
        received_mac,
        expected_mac,
    )

    return DecryptedTLSRecord(
        plaintext=plaintext,
        received_mac=received_mac,
        expected_mac=expected_mac,
        padding_size=padding_size,
        mac_valid=mac_valid,
    )