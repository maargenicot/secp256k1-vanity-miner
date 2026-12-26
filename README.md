

# secp256k1-vanity-miner

Finds a private key whose Ethereum address carries a chosen hex prefix —
with elliptic-curve math written **from first principles**: no wallet libs.
`ecdsa` is imported only for independent verification of the final hit.

## How it works
- secp256k1 point addition / scalar multiplication implemented directly
  (chord/tangent laws over a prime field)
- **Montgomery batch inversion**: 256 candidate public keys share a single
  modular inversion — orders of magnitude fewer field inversions than naive
  key-by-key scanning
- Address derivation verified against the known k=1 test vector
  (`0x7e5f4552091a69125d5dfcb7b8c2659029395bdf`); every hit re-derived by an
  independent library before being printed

## Usage
    pip install ecdsa pycryptodome
    python miner.py cafe

4 hex chars ≈ 1 in 65,536 keys. Educational tooling only.

⚠️ Never use vanity keys for real funds — the prefix is public knowledge.
