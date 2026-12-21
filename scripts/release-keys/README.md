# Release signing keys

Public halves of the keys that sign MADMIN releases (`<name>.pem`): Ed25519
and ML-DSA (post-quantum). Only public keys belong here: the private ones
(`*.key.pem`) stay on the offline machine and in the vault.

| File | Algorithm | Key id | Use |
|---|---|---|---|
| `primary.pem` | Ed25519 | `2f86c0e537dd5a46` | signs every release |
| `pq-primary.pem` | ML-DSA-65 | `47669ad56b0970bf` | signs every release |
| `reserve.pem` | Ed25519 | `fdd3b97ac974fbb3` | only if `primary` is lost or stolen |
| `pq-reserve.pem` | ML-DSA-65 | `e35b8b563c2c4a63` | only if `pq-primary` is lost or stolen |

The key id is what `scripts/release-key.sh` prints:
`openssl pkey -pubin -in <name>.pem -outform DER | sha256sum | cut -c1-16`.

An instance accepts an update only if its manifest carries, for every
algorithm of the keys it trusts, a valid signature of one of them: the keys
installed with its current release (`/opt/madmin/updater/keys/`) and those
root placed in `/etc/madmin/release-keys.d/` (a test key, for example).
With Ed25519 and ML-DSA keys here, every release needs both signatures.

A key is added or removed by a release signed with keys the instances
already trust. See `docs/RELEASING.md` (Keys, Signatures).
