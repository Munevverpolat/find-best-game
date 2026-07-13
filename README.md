# Find Best Game

## Project Overview

This project analyzes encrypted TLS traffic stored in a PCAP file using Python.

The objective is to decrypt the TLS communication, inspect the application data, and determine the hidden game name.

The implementation is written in pure Python and follows a modular architecture. Instead of relying on Wireshark for decryption, the project performs the TLS key derivation and record decryption programmatically.

---

## Objectives

* Read packets from a PCAP file.
* Parse TLS handshake messages.
* Extract Client Random and Server Random.
* Detect the negotiated cipher suite.
* Detect the Extended Master Secret (EMS) extension.
* Decrypt the RSA encrypted Pre-Master Secret.
* Derive the Master Secret.
* Generate TLS MAC and AES session keys.
* Decrypt TLS Application Data records.
* Recover the hidden game information.

---

## Project Structure

```text
find-best-game/
│
├── data/
│   ├── best_game.pcap
│   ├── best_game_tls1_3.pcap
│   └── server.key
│
├── experiments/
│   ├── inspect_key.py
│   ├── inspect_pcap.py
│   └── decrypt_premaster.py
│
├── src/
│   ├── __init__.py
│   ├── pcap_parser.py
│   ├── tls_parser.py
│   ├── key_derivation.py
│   ├── tls_decryptor.py
│   └── main.py
│
├── tests/
│   ├── test_key_derivation.py
│   └── test_tls_parser.py
│
├── requirements.txt
├── pytest.ini
├── .gitignore
└── README.md
```

---

## Requirements

* Python 3.8+
* Scapy
* Cryptography
* Pytest

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## How It Works

The project follows the TLS 1.2 handshake step by step.

### 1. Read the PCAP

The capture file is loaded using Scapy.

```text
PCAP
        ↓
TCP packets
```

---

### 2. Parse TLS Handshake

The parser extracts

* ClientHello
* ServerHello
* ClientKeyExchange

From these packets it obtains

* Client Random
* Server Random
* Cipher Suite
* Encrypted Pre-Master Secret

---

### 3. Detect Extended Master Secret

The ServerHello extensions are inspected.

The project detects that the TLS connection uses the **Extended Master Secret (RFC 7627)** extension.

---

### 4. Decrypt the Pre-Master Secret

The provided RSA private key (`server.key`) is used to decrypt the encrypted Pre-Master Secret contained in the ClientKeyExchange message.

---

### 5. Derive TLS Keys

Using the TLS PRF implementation, the project generates

* Master Secret
* Client MAC Key
* Server MAC Key
* Client AES Key
* Server AES Key

---

### 6. Decrypt Application Data

TLS Application Data records are decrypted using

* AES-128-CBC
* Explicit IV
* TLS padding removal

The plaintext HTTP messages are recovered successfully.

---

## Execution

Run the project:

```bash
python3 -m src.main
```

Run tests:

```bash
pytest -q
```

---

## Example Output

```text
Cipher suite:
TLS_RSA_WITH_AES_128_CBC_SHA

Extended Master Secret:
Yes

TLS key generation successful.

Application Data decrypted.

HTTP/1.0 200 OK

https://supermariobros.io/
```

---

## Result

The hidden game found inside the encrypted TLS traffic is:

**Super Mario Bros**

---

## Technologies Used

* Python
* Scapy
* Cryptography
* TLS 1.2
* AES-128-CBC
* RSA
* HMAC-SHA1
* Pytest

---

## References

* https://github.com/tintinweb/scapy-ssl_tls
* https://github.com/tintinweb/scapy-ssl_tls/blob/master/examples/sessionctx_sniffer.py
* RFC 5246 – The Transport Layer Security (TLS) Protocol Version 1.2
* RFC 7627 – Transport Layer Security (TLS) Session Hash and Extended Master Secret Extension
