"""TLS RSA anahtar çözme ve trafik anahtarlarını üretme işlemleri."""

import hashlib
import hmac
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


@dataclass
class TLSKeys:
    """TLS bağlantısından üretilen anahtarlar."""

    premaster_secret: bytes
    master_secret: bytes
    client_write_mac_key: bytes
    server_write_mac_key: bytes
    client_write_key: bytes
    server_write_key: bytes


def load_rsa_private_key(
    key_path: Path,
) -> rsa.RSAPrivateKey:
    """PEM biçimindeki RSA private key dosyasını yükler."""

    if not key_path.is_file():
        raise FileNotFoundError(
            f"Private key dosyası bulunamadı: {key_path}"
        )

    with key_path.open("rb") as key_file:
        private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=None,
        )

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError(
            "Verilen anahtar RSA private key değil."
        )

    return private_key


def decrypt_premaster_secret(
    private_key: rsa.RSAPrivateKey,
    encrypted_premaster: bytes,
) -> bytes:
    """RSA PKCS#1 v1.5 ile pre-master secret'ı çözer."""

    premaster_secret = private_key.decrypt(
        encrypted_premaster,
        padding.PKCS1v15(),
    )

    if len(premaster_secret) != 48:
        raise ValueError(
            "Pre-master secret 48 byte değil: "
            f"{len(premaster_secret)}"
        )

    return premaster_secret


def p_hash(
    secret: bytes,
    seed: bytes,
    output_length: int,
) -> bytes:
    """TLS 1.2 P_hash fonksiyonunu HMAC-SHA256 ile uygular."""

    result = b""
    a_value = seed

    while len(result) < output_length:
        a_value = hmac.new(
            secret,
            a_value,
            hashlib.sha256,
        ).digest()

        result += hmac.new(
            secret,
            a_value + seed,
            hashlib.sha256,
        ).digest()

    return result[:output_length]


def tls_prf(
    secret: bytes,
    label: bytes,
    seed: bytes,
    output_length: int,
) -> bytes:
    """TLS 1.2 PRF fonksiyonunu çalıştırır."""

    return p_hash(
        secret=secret,
        seed=label + seed,
        output_length=output_length,
    )


def derive_master_secret(
    premaster_secret: bytes,
    client_random: bytes,
    server_random: bytes,
    extended_master_secret: bool = False,
    handshake_transcript: bytes = b"",
) -> bytes:
    """
    Normal TLS veya Extended Master Secret formülüyle
    48 byte master secret üretir.
    """

    if extended_master_secret:
        if not handshake_transcript:
            raise ValueError(
                "EMS kullanılıyor ancak handshake transcript boş."
            )

        session_hash = hashlib.sha256(
            handshake_transcript
        ).digest()

        print(
            "EMS session hash uzunluğu:",
            len(session_hash),
            "byte",
        )

        return tls_prf(
            secret=premaster_secret,
            label=b"extended master secret",
            seed=session_hash,
            output_length=48,
        )

    return tls_prf(
        secret=premaster_secret,
        label=b"master secret",
        seed=client_random + server_random,
        output_length=48,
    )


def derive_tls_keys(
    private_key: rsa.RSAPrivateKey,
    encrypted_premaster: bytes,
    client_random: bytes,
    server_random: bytes,
    extended_master_secret: bool = False,
    handshake_transcript: bytes = b"",
) -> TLSKeys:
    """
    TLS_RSA_WITH_AES_128_CBC_SHA için gerekli
    MAC ve AES anahtarlarını üretir.
    """

    premaster_secret = decrypt_premaster_secret(
        private_key=private_key,
        encrypted_premaster=encrypted_premaster,
    )

    master_secret = derive_master_secret(
        premaster_secret=premaster_secret,
        client_random=client_random,
        server_random=server_random,
        extended_master_secret=extended_master_secret,
        handshake_transcript=handshake_transcript,
    )

    # TLS_RSA_WITH_AES_128_CBC_SHA:
    # 20 byte client MAC key
    # 20 byte server MAC key
    # 16 byte client AES key
    # 16 byte server AES key
    key_block = tls_prf(
        secret=master_secret,
        label=b"key expansion",
        seed=server_random + client_random,
        output_length=72,
    )

    offset = 0

    client_write_mac_key = key_block[offset:offset + 20]
    offset += 20

    server_write_mac_key = key_block[offset:offset + 20]
    offset += 20

    client_write_key = key_block[offset:offset + 16]
    offset += 16

    server_write_key = key_block[offset:offset + 16]

    return TLSKeys(
        premaster_secret=premaster_secret,
        master_secret=master_secret,
        client_write_mac_key=client_write_mac_key,
        server_write_mac_key=server_write_mac_key,
        client_write_key=client_write_key,
        server_write_key=server_write_key,
    )