# Releasing MADMIN

An installed instance is updated in place by `madmin-update` (installed in
`/opt/madmin/updater/`) from a **signed release**. The manager stores and
distributes releases but cannot create one: an instance installs only a
release whose manifest is signed by a key it trusts.

## Keys (once)

Recommended: **hybrid from the first release**, an Ed25519 pair and an
ML-DSA-65 pair (FIPS 204, post-quantum), each with a primary and a reserve,
in passphrase-protected files kept offline: the primaries in the company
vault, the reserves with the second, independent method. Never on the
manager, never in CI, never in the repository. ML-DSA needs OpenSSL 3.5 or
later on the offline machine (Ubuntu 26.04).

```bash
bash scripts/release-key.sh primary                       # Ed25519: primary.key.pem (secret), primary.pub.pem
bash scripts/release-key.sh reserve
bash scripts/release-key.sh --alg ml-dsa-65 pq-primary    # ML-DSA-65
bash scripts/release-key.sh --alg ml-dsa-65 pq-reserve
cp primary.pub.pem scripts/release-keys/primary.pem
cp reserve.pub.pem scripts/release-keys/reserve.pem
cp pq-primary.pub.pem scripts/release-keys/pq-primary.pem
cp pq-reserve.pub.pem scripts/release-keys/pq-reserve.pem
git add scripts/release-keys/*.pem && git commit -m "chore(release): release signing keys"
```

## Signatures

`manifest.json.sig` and `index.json.sig` are either the raw signature of one
Ed25519 key (64 bytes, the only form updaters before 2.52.0 read) or the
`MADMIN-SIG 1` container, one `<alg> <key id> <base64>` line per key
(`ed25519`, `ml-dsa-44|65|87`; protocol "Release signatures"). The signing
scripts take one or more private keys and write the raw form for a single
Ed25519 key, the container otherwise:

```bash
bash scripts/sign-release.sh --index index.draft.json madmin-<id>.unsigned.tar primary.key.pem pq-primary.key.pem
bash scripts/sign-index.sh index.draft.json primary.key.pem pq-primary.key.pem
```

**Rule** (updater, backend, manager alike): for every algorithm the verifier
has trusted keys of, one signature of that algorithm must verify with one
of them. An instance trusting Ed25519 and ML-DSA keys needs both signatures
(forging one means breaking both algorithms); the primary and the reserve
of the same algorithm stand in for each other. An instance that trusts
only Ed25519 keys takes a container too (it checks the Ed25519 line), so
adding ML-DSA later is a release signed by both that carries the ML-DSA
public keys. Instances must run 2.52.0 or later before the first release
signed with the container (installs from a checkout of 2.52.0 or later
are).

The keys in `scripts/release-keys/` are installed with every release
(`/opt/madmin/updater/keys/`); a release is verified with the keys of the
release **already installed**, never with the ones it brings. To replace a
key, publish a release signed with a key the instances trust that carries
the new set of public keys.

A test key can be trusted on a single instance by root:
`/etc/madmin/release-keys.d/<name>.pem`.

The public keys can also be pasted in the manager (Impostazioni > Release):
an upload not signed by one of them is refused there too.

## Version

- `MADMIN_VERSION` in `backend/config.py`: semver. A module change bumps the
  module's version **and** MADMIN's (minor, or patch for a fix).
- `MIN_UPGRADE_FROM`: the oldest installed version this release can update in
  place. Older instances are reinstalled.
- A change to an existing table or column needs a schema step:
  `backend/core/migrations/NNNN_<name>.py` or
  `backend/modules/<id>/upgrades/NNNN_<name>.py`, with
  `async def upgrade(conn)` (see `backend/core/migrations/__init__.py`).

## Build, sign, upload

Step by step, from the first release: [PUBBLICARE-RELEASE.md](PUBBLICARE-RELEASE.md)
(Italian). In short: tag, `build-release.sh` on Ubuntu 26.04, the index
draft from the manager, `sign-release.sh --index index.draft.json
<unsigned.tar> <key>` on the offline machine (one passphrase: the
`.release`, `index.json` and `index.json.sig`), the three files uploaded
together (Release > Carica release), a test on a `candidate` instance, the
promotion to stable through a signed index (`sign-index.sh`), then rollouts.

## Release index

The manager also distributes a **signed release index**: the list of the
releases it offers, each with the size and sha256 of its `.release` file,
channel (`stable` | `candidate`), security level (`none` | `high` |
`critical`), the vulnerabilities it fixes, publication date, end of support
(`supported_until`, 6 months by default) and `withdrawn`. Format:
`backend/core/manager/protocol.py` (`parse_index`).

Every instance checks it with its own release keys, never because of the
server it came from. `madmin-update` checks it again as root before it
installs a release from a repository:

- the release file's size and sha256 match an entry, **before the archive
  is opened**; withdrawn entries are refused;
- a `candidate` only where `/etc/madmin/channel` says `candidate`
  (`setup-madmin.sh --channel candidate`, test instances);
- the `serial` is never lower than the last accepted one
  (`/opt/madmin/state/index-serial`), and an expired index is not used;
- once an index was accepted, a release from a repository without one is
  refused. A file installed by root by hand needs no index.

When it is signed:

- with every new release: `sign-release.sh --index` adds it to the draft
  (candidate, size and sha256 of the `.release` it writes, its fixes and
  security level, supported for 6 months) and signs both with one
  passphrase;
- alone, with `sign-index.sh`, from a draft the manager exports already
  changed: a promotion to stable (Promuovi), a withdrawal (Ritira), or as it
  is to renew it before it expires (`expires`, 120 days; the manager mails
  the superusers 30, 14, 7, 3 and 1 day before). `supported_until` and
  `fixes` can be edited by hand in the draft before signing.

**Fixes.** The manager's scans find the vulnerabilities of the MADMIN venv
on the instances (status "Serve release MADMIN": a Python package with a
fixed version on PyPI). The draft carries them as `suggested_fixes`
(`{id, component python:<name>, severity, fixed_version, instances}`).
`build-release.sh` writes the venv's versions in the manifest (`python`,
informative), and `sign-release.sh --index` makes the suggested fixes the
release carries at `fixed_version` or newer the fixes of its entry
(`protocol.fixes_for`); `--security auto`, the default, sets `critical` or
`high` when one of them is (`protocol.security_for`), and a release whose
level is not `none` is installed automatically. `--security` with a level
overrides it, `--no-fixes` leaves the fixes empty. `suggested_fixes` is
**never signed**: both scripts drop it, and the manager refuses an index
that carries it (the instances and a public repository never get the
fleet's findings).

The manager refuses an index not signed by one of its release keys, expired
or with a serial not higher than the current one. Once there is an index,
the index says the channel of a release (the upload copies it to the
manager's release list, which no longer changes it by itself).

An instance shows the index in Settings → Manager → Aggiornamenti
(supported until, newer releases, vulnerabilities fixed);
`madmin-update verify-index index.json` shows what the updater thinks of one.

## What an update does

`madmin-update install <file.release>` (the agent starts it after downloading
the release from its manager; root can run it by hand):

1. verify: signature, payload hash, OS, layout, `min_from`, no downgrade, no
   database schema newer than the release
2. unpack into `/opt/madmin/releases/<id>/`, venv from the release's wheels
   only, apt packages of the modules if missing
3. preflight: the new code imports with the current settings
4. snapshot: MADMIN stopped, `pg_dump` and `etc/` + `data/` copied to
   `/opt/madmin/state/snapshots/` (kept 7 days)
5. switch `current` (and `previous`); the systemd units of the release
   (`scripts/systemd/`) that differ are written to `/etc/systemd/system`
   (the replaced ones kept in `/opt/madmin/state/units/`, a new unit with an
   `[Install]` section enabled); start MADMIN (schema steps run)
6. health gate (default 5 minutes): service active, `/api/health` 200, and,
   when enrolled, the manager's confirmation after the reconnection
7. commit, or roll back: previous release, units, database and files restored

A unit is changed by editing its file in `scripts/systemd/`, never in
`setup-madmin.sh` (which installs the same files).

Before the snapshot nothing has changed. An update cut by a reboot is
finished or undone at boot (`madmin-update-recover.service`).

```bash
/opt/madmin/updater/madmin-update status
/opt/madmin/updater/madmin-update rollback      # to the previous release, with its snapshot
```
