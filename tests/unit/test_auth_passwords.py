from core.auth.service import bcrypt_input, get_password_hash, verify_password


def test_roundtrip():
    h = get_password_hash("Test-Madmin1!")
    assert verify_password("Test-Madmin1!", h)
    assert not verify_password("wrong", h)


def test_long_password_truncated_like_bcrypt4():
    long = "A" * 100
    h = get_password_hash(long)
    assert verify_password(long, h)
    assert verify_password("A" * 72, h)          # bcrypt < 5 semantics kept
    assert len(bcrypt_input("é" * 50)) == 72


def test_not_a_hash():
    assert not verify_password("x", "not-a-bcrypt-hash")


def test_strength_needs_12_characters():
    from core.auth.service import validate_password_strength

    assert validate_password_strength("Abcdefgh-12!")[0]          # 12
    ok, msg = validate_password_strength("Abcdefg-12!")           # 11
    assert not ok and "12" in msg
    assert not validate_password_strength("abcdefgh-12!x")[0]     # no uppercase
    assert not validate_password_strength("Abcdefgh-xyz!")[0]     # no digit
    assert not validate_password_strength("Abcdefgh12xyz")[0]     # no special character
