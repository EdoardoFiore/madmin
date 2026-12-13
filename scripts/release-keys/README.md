# Release signing keys

Public halves of the keys that sign MADMIN releases (`<name>.pem`): Ed25519
and ML-DSA (post-quantum). Only public keys belong here: the private ones
(`*.key.pem`) stay on the offline machine and in the vault.

An instance accepts an update only if its manifest carries, for every
algorithm of the keys it trusts, a valid signature of one of them: the keys
installed with its current release (`/opt/madmin/updater/keys/`) and those
root placed in `/etc/madmin/release-keys.d/` (a test key, for example).
With Ed25519 and ML-DSA keys here, every release needs both signatures.

A key is added or removed by a release signed with keys the instances
already trust. See `docs/RELEASING.md` (Keys, Signatures).
