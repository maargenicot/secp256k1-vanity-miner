#!/usr/bin/env python3
"""
secp256k1 VANITY MINER — batched Montgomery-inversion keysearch.

Finds a private key whose Ethereum address starts with a chosen hex prefix.
All elliptic-curve math is implemented from first principles (affine
Weierstrass over a prime field). `ecdsa` is imported ONLY to independently
verify the final hit at the end.

    python miner.py cafe
"""
import os, sys, time
from Crypto.Hash import keccak
import ecdsa

P  = 2**256 - 2**32 - 977                                    # field prime
N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # group order
G  = (0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
      0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)

def padd(p, q):
    """Point addition: chord/tangent law over GF(P)."""
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0: return None
    if p == q: lam = (3*p[0]*p[0]) * pow(2*p[1], P-2, P) % P
    else:      lam = (q[1]-p[1]) * pow(q[0]-p[0], P-2, P) % P
    x = (lam*lam - p[0] - q[0]) % P
    return (x, (lam*(p[0]-x) - p[1]) % P)

def smul(k, g):
    """Scalar multiplication (double-and-add)."""
    r = None
    while k:
        if k & 1: r = padd(r, g)
        g = padd(g, g); k >>= 1
    return r

def addr_xy(x, y):
    """ETH address = last 20 bytes of keccak256(x||y)."""
    h = keccak.new(digest_bits=256)
    h.update(x.to_bytes(32, "big") + y.to_bytes(32, "big"))
    return "0x" + h.hexdigest()[-40:]

B = 256                                  # batch size
PRE = [None]*(B+1)
_pt = None
for i in range(1, B+1):                  # precompute G, 2G, ... BG
    _pt = padd(_pt, G); PRE[i] = _pt

def batch_inv(vs):
    """Montgomery's trick: one inversion for a whole batch."""
    pr = [1]*len(vs); acc = 1
    for i, v in enumerate(vs): pr[i] = acc; acc = acc*v % P
    aci = pow(acc, P-2, P); inv = [0]*len(vs)
    for i in range(len(vs)-1, -1, -1):
        inv[i] = aci*pr[i] % P; aci = aci*vs[i] % P
    return inv

def mine(prefix_hex, k0=None):
    assert 1 <= len(prefix_hex) <= 6, "keep it sane: 1-6 hex chars"
    if k0 is None: k0 = int.from_bytes(os.urandom(32), "big") % N
    anchor = smul(k0, G); priv0, tries, t0 = k0, 0, time.time()
    while True:
        dxs = [(PRE[i][0]-anchor[0]) % P for i in range(1, B+1)]
        dys = [(PRE[i][1]-anchor[1]) % P for i in range(1, B+1)]
        invs = batch_inv(dxs)
        for i in range(1, B+1):
            lam = dys[i-1]*invs[i-1] % P
            x = (lam*lam - anchor[0] - PRE[i][0]) % P
            y = (lam*(anchor[0]-x) - anchor[1]) % P
            a = addr_xy(x, y)
            if a[2:].startswith(prefix_hex):
                return (priv0+i) % N, a, tries+i, time.time()-t0
            tries += 1
        anchor = padd(anchor, PRE[B]); priv0 = (priv0+B) % N

if __name__ == "__main__":
    prefix = sys.argv[1] if len(sys.argv) > 1 else "cafe"
    print(f"mining for 0x-prefix '{prefix}' ...")
    priv, addr, tries, dt = mine(prefix)
    print(f"FOUND after {tries:,} keys in {dt:.1f}s")
    print(f"  private key : {priv:064x}")
    print(f"  address     : {addr}")
    sk = ecdsa.SigningKey.from_secret_exponent(priv, curve=ecdsa.SECP256k1)
    h = keccak.new(digest_bits=256); h.update(sk.get_verifying_key().to_string())
    assert "0x" + h.hexdigest()[-40:] == addr, "verification failed!"
    print("  verified    : independent library agrees.")
