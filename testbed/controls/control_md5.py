"""Control file 2: a classical misuse that Semgrep's public rules SHOULD flag."""
import hashlib


def store_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()  # CONTROL: MD5 for password hashing
