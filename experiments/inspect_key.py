from cryptography.hazmat.primitives import serialization


with open("server.key", "rb") as key_file:
    key_data = key_file.read()

private_key = serialization.load_pem_private_key(
    key_data,
    password=None,
)

print("Anahtar türü:", type(private_key).__name__)
print("Anahtar uzunluğu:", private_key.key_size, "bit")
