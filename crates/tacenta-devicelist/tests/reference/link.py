"""An independent reference for the link construction (decision 0162,
increment 9), from the description in src/link.rs alone, using only
hashlib and hmac. Prints the commitment, the HMAC and the digits for the
fixture the Rust tests use; the Rust known-answer test pins these values.

Run: python3 crates/tacenta-devicelist/tests/reference/link.py
"""
import hashlib
import hmac


def hkdf_sha256(ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def ident(n: int) -> bytes:
    return b"\x05" + bytes([n]) * 32


user = b"acme/sammy"
r_c, secret, r_p = bytes([9]) * 32, bytes([6]) * 32, bytes([11]) * 32
commit = hashlib.sha256(b"link-commit" + r_c).digest()
account_key = bytes.fromhex("039d346aabe1466db5006749ae5251f75912a2336b5022540f29f1dbdc98ea3236")
t = (
    b"tacenta:link:v1"
    + bytes([1, 1])            # version, kind = computer
    + bytes([1]) * 32          # deployment
    + bytes([len(user)]) + user
    + (4).to_bytes(4, "big")   # device number
    + bytes([3]) * 16          # link id
    + commit
    + bytes([2]) * 16          # account id
    + account_key
    + ident(5)                 # phone
    + ident(7)                 # computer
)
mac = hmac.new(hkdf_sha256(secret, b"tacenta:link-mac:v1", 32), t + r_p, hashlib.sha256).digest()
d = hashlib.sha256(b"link-sas" + t + r_c + r_p).digest()
print("commitment", commit.hex())
print("mac", mac.hex())
print("digits", f"{int.from_bytes(d[:8], 'big') % 1_000_000:06}")
