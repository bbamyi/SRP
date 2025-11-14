#!/usr/bin/env python3

import os
import sys
import hashlib
from typing import Optional


# encoding helpers

def int_to_be_bytes(n: int, length: Optional[int] = None) -> bytes:
    
    if n < 0:
        raise ValueError("int_to_be_bytes: negative int not supported")

    if n == 0:
        raw = b"\x00"
    else:
        raw_list = []
        x = n
        while x > 0:
            raw_list.append(x & 0xFF)
            x >>= 8
        raw = bytes(reversed(raw_list))

    if length is not None and len(raw) < length:
        raw = b"\x00" * (length - len(raw)) + raw

    return raw


def be_bytes_to_int(b: bytes) -> int:
    # converting big endian to int
    n = 0
    for byte in b:
        n = (n << 8) | byte
    return n


def parse_int_maybe_hex(s: str) -> int:
   
    s = s.strip()
    if not s:
        return 0
    if s.startswith("0x") or s.startswith("0X"):
        return int(s, 16)
    if any(c in "abcdefABCDEF" for c in s):
        return int(s, 16)
    return int(s, 10)


def hex_to_bytes(h: str) -> bytes:
    # parsing hex into raw bytes yay
    h = h.strip()
    if h.startswith("0x") or h.startswith("0X"):
        h = h[2:]
    if len(h) % 2 == 1:
        h = "0" + h
    if h == "":
        return b""
    return bytes.fromhex(h)


def bytes_to_hex(b: bytes) -> str:
    return b.hex()


def int_to_hex(n: int) -> str:
    return format(n, "x")


# hash helpers
def H_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def H_int_from_bytes(data: bytes) -> int:
    return be_bytes_to_int(H_bytes(data))


def H_str_to_bytes(s: str) -> bytes:
    return H_bytes(s.encode("ascii"))


# SRP core
class SRPClient:
    def __init__(self, p: int, g: int):
        self.p = p
        self.g = g
        # fixed byte length based on p
        self.L = (p.bit_length() + 7) // 8
        self.a: Optional[int] = None
        self.A: Optional[int] = None

    def init_private_key(self, bits: int = 256, fname: str = "srp_a.txt") -> None:
     # initializing priv and public keys - regenerate if not a
        try:
            with open(fname, "r") as f:
                a_hex = f.read().strip()
                if a_hex:
                    self.a = int(a_hex, 16)
        except FileNotFoundError:
            pass

        if self.a is None:
            a_bytes = os.urandom(bits // 8)
            self.a = be_bytes_to_int(a_bytes)
            with open(fname, "w") as f:
                f.write(format(self.a, "x"))

        self.A = pow(self.g, self.a, self.p)

    def compute_x(self, salt_bytes: bytes, password: str) -> int:
       
        pwd = password.encode("ascii")
        digest = H_bytes(salt_bytes + pwd)
        for _ in range(999):  # total 1000 hashes
            digest = H_bytes(digest)
        return be_bytes_to_int(digest)

    def compute_k(self) -> int:
 
        p_b = int_to_be_bytes(self.p)      # minimal encoding
        g_b = int_to_be_bytes(self.g)      # minimal encoding
        return H_int_from_bytes(p_b + g_b)



    def compute_gx(self, x: int) -> int:
        # g^x mod p
        return pow(self.g, x, self.p)

    def compute_gb_from_B(self, B: int, k: int, v: int) -> int:
        # g^b ≡ B − k·v (mod p).  (v = g^x)
        return (B - (k * v) % self.p) % self.p

    def compute_u(self, A: int, gb: int) -> int:
        # u = H(A || g^b) using minimal big-endian encoding
        A_b = int_to_be_bytes(A)        # minimal encoding
        gb_b = int_to_be_bytes(gb)      # minimal encoding
        return H_int_from_bytes(A_b + gb_b)


    def compute_shared_key(self, gb: int, u: int, x: int) -> int:
        # S = (g^b)^(a + u*x) mod p
        if self.a is None:
            raise ValueError("WARNING WARNING WARNING private key (a) not set!")
        exp = self.a + u * x
        return pow(gb, exp, self.p)

    def compute_M1(self, A: int, gb: int, S: int,
                   salt_bytes: bytes, netid: str) -> bytes:
       
        # all big ints encoded as big-endian with length L
        
        p_b = int_to_be_bytes(self.p, self.L)
        g_b = int_to_be_bytes(self.g, self.L)
        Hp = H_bytes(p_b)
        Hg = H_bytes(g_b)
        xor_pg = bytes(a ^ b for a, b in zip(Hp, Hg))

        Hnet = H_str_to_bytes(netid)
        A_b = int_to_be_bytes(A, self.L)
        gb_b = int_to_be_bytes(gb, self.L)
        S_b = int_to_be_bytes(S, self.L)

        data = xor_pg + Hnet + salt_bytes + A_b + gb_b + S_b
        return H_bytes(data)

    def compute_M2(self, A: int, M1: bytes, S: int) -> bytes:
        # M2 = H(A || M1 || S)
        A_b = int_to_be_bytes(A, self.L)
        S_b = int_to_be_bytes(S, self.L)
        return H_bytes(A_b + M1 + S_b)


# CLI

def main() -> None:
    print("SRP client implementation\n")
    print("decimal is fine")
    print("B is the server's B value in decimal,  salt is hex. Password + netid are ASCII!\n")

    p_str = input("p: ").strip()
    g_str = input("g: ").strip()

    p = parse_int_maybe_hex(p_str)
    g = parse_int_maybe_hex(g_str)

    srp = SRPClient(p, g)
    srp.init_private_key()
    A = srp.A

    print("\n[public key A = g^a mod p:")
    print("A (hex)     =", int_to_hex(A))
    print("A (decimal) =", A)
    print("private key a is saved in srp_a.txt \n")

    B_str = input("B: ").strip()
    if not B_str:
        print("\nno B provided, so stopping after computing A.")
        print("run with provided B")
        print("script again with the same p and g pls fill in all fields\n")
        return

    salt_hex = input("salt (hex): ").strip()
    password = input("password: ").strip()
    netid = input("netid: ").strip()

    B = parse_int_maybe_hex(B_str)      # pure decimal (parse helper ok)
    salt_bytes = hex_to_bytes(salt_hex)

    # calculating SRP
    x = srp.compute_x(salt_bytes, password)
    k = srp.compute_k()
    v = srp.compute_gx(x)
    gb = srp.compute_gb_from_B(B, k, v)
    u = srp.compute_u(A, gb)
    S = srp.compute_shared_key(gb, u, x)

    print("\npassoff values")

    print("\nx = H(salt || password)^1000:")
    print("  x (decimal) =", x)
    print("  x (hex)     =", int_to_hex(x))

    print("\nk = H(p || g):")
    print("  k (decimal) =", k)
    print("  k (hex)     =", int_to_hex(k))

    print("\nv = g^x mod p (verifier):")
    print("  v (decimal) =", v)
    print("  v (hex)     =", int_to_hex(v))

    print("\ng^b ≡ B - k·v (mod p):")
    print("  g^b (decimal) =", gb)
    print("  g^b (hex)     =", int_to_hex(gb))

    print("\nu = H(ga || g^b):")
    print("  u (decimal) =", u)
    print("  u (hex)     =", int_to_hex(u))

    print("\nshared key S = (g^b)^(a + u*x) mod p:")
    print("  S (decimal) =", S)
    print("  S (hex)     =", int_to_hex(S))

    print("\nuse the deci forms.\n")


if __name__ == "__main__":
    main()
