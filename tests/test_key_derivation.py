"""TLS anahtar üretimi testleri."""

from src.key_derivation import p_hash, tls_prf


def test_p_hash_output_length() -> None:
    result = p_hash(
        secret=b"test-secret",
        seed=b"test-seed",
        output_length=72,
    )

    assert len(result) == 72


def test_tls_prf_output_is_deterministic() -> None:
    first_result = tls_prf(
        secret=b"secret",
        label=b"label",
        seed=b"seed",
        output_length=48,
    )

    second_result = tls_prf(
        secret=b"secret",
        label=b"label",
        seed=b"seed",
        output_length=48,
    )

    assert len(first_result) == 48
    assert first_result == second_result