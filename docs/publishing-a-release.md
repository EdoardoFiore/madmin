# Publishing a MADMIN release

A step-by-step guide to create a release, sign it and distribute it to the instances through the
MADMIN Manager, from the first time on. Technical details (format, updater checks) are in
[RELEASING.md](RELEASING.md).

Labels of the manager's interface are given in English; error messages are quoted as the programs
print them.

## In short

Every release, once the keys are ready:

| # | Where | What |
|---|---|---|
| 1 | Repository | version, CHANGELOG, tag, green CI |
| 2 | Build machine | `build-release.sh` → `madmin-<id>.unsigned.tar` |
| 3 | Manager | Releases → Upload release → **Download the index draft** |
| 4 | Offline machine | `sign-release.sh --index index.draft.json …` (one key per algorithm) → `.release`, `index.json`, `index.json.sig` |
| 5 | Manager | Releases → **Upload release** with the three files |
| 6 | Manager | try it on a test instance (**Update MADMIN**) |
| 7 | Manager + offline | **Promote to stable** → draft → `sign-index.sh` → upload |
| 8 | Manager | distribution: **Rollout** or **Update MADMIN** on the instances |

Every new release carries the new index with it: you sign everything together with one command and
one passphrase. The index alone is signed in four cases: to promote to stable, to withdraw a release,
to change its end of support or its vulnerabilities, and to renew it before it expires (120 days; the
manager sends an email 30, 14, 7, 3 and 1 day before).

## The three machines

- **Build machine**: Ubuntu 26.04 (the Python wheels are tied to its Python version), with a checkout
  of the repository and internet access.
- **Offline machine**: holds the private keys. Never connected to the network; files move on a USB
  stick. It needs `openssl`, `python3`, `tar` and a checkout of the repository (the signing scripts
  and `backend/core/manager/protocol.py`, which the draft is checked with).
- **Manager**: its web interface, with a superuser (rw).

The manager never signs anything: it keeps and distributes. Instances verify release and index with
the public keys installed on them, so a compromised manager cannot have anything installed that did
not go through the offline machine.

## 0. Once only: the signing keys

1. On the offline machine, in the checkout (Ubuntu 26.04: ML-DSA needs OpenSSL 3.5 or later):

   ```bash
   bash scripts/release-key.sh primary                     # Ed25519
   bash scripts/release-key.sh reserve                     # different passphrase
   bash scripts/release-key.sh --alg ml-dsa-65 pq-primary  # post-quantum (ML-DSA-65)
   bash scripts/release-key.sh --alg ml-dsa-65 pq-reserve
   ```

   The passphrase is asked three times, always the same: choice, confirmation, opening of the key to
   derive the public one. A different one for each key.

   Each creates `<name>.key.pem` (private, encrypted) and `<name>.pub.pem` (public) and prints the key
   id (16 characters). The primary keys go in the company vault, the reserves with the second,
   independent method. Never on the network, never in the repository, never on the manager.

   With keys of both algorithms the signature is **hybrid**: every release and every index carry an
   Ed25519 and an ML-DSA signature, and instances require both (forging one means breaking both
   algorithms). You can start with the Ed25519 keys only and add the ML-DSA ones later, with a release
   signed by both that carries the new public keys.

2. The public keys in the repository, so that instances install them:

   ```bash
   cp primary.pub.pem scripts/release-keys/primary.pem
   cp reserve.pub.pem scripts/release-keys/reserve.pem
   cp pq-primary.pub.pem scripts/release-keys/pq-primary.pem
   cp pq-reserve.pub.pem scripts/release-keys/pq-reserve.pem
   git add scripts/release-keys/*.pem
   git commit -m "chore(release): release signing keys"
   ```

   An instance installed from a checkout that contains them (`setup-madmin.sh`) trusts them
   (`/opt/madmin/updater/keys/`). Instances already installed receive them with the first release
   signed by a key they already trust. An instance installed **before** the keys existed trusts none:
   see [below](#instance-installed-before-the-keys).

3. In the manager: **Settings → Updates → Release signing**, paste every public key (primary and
   reserve, of both algorithms) in *Public signing keys*. From then on the manager refuses releases
   and indexes not signed by one of them.

4. **Test instances**, which must receive *candidate* releases too, are installed with
   `setup-madmin.sh … --channel candidate`. On an instance already installed, as root:
   `echo candidate > /etc/madmin/channel`. All the others stay on the *stable* channel: no file, or
   `stable`.

5. Only for a test key on a test instance: the public key in `/etc/madmin/release-keys.d/<name>.pem`
   (as root).

### Instance installed before the keys

It answers `no trusted release key` to any release. If it can be rebuilt, reinstall it from a checkout
that contains the keys. Beware: from a checkout of the **same commit** as the release the id is
identical and the update answers `this release is already the current one`. To try the update,
install the previous version (which already contains the keys).

If it cannot be rebuilt, install the public keys once, as root, copying the `.pub.pem` files to the
instance:

```bash
install -d -m 755 /etc/madmin/release-keys.d
for k in primary reserve pq-primary pq-reserve; do
    install -m 644 $k.pub.pem /etc/madmin/release-keys.d/$k.pem
done
/opt/madmin/updater/madmin-update status        # "keys": the four keys
```

The first release installed brings the same keys into `/opt/madmin/updater/keys/`. From then on
remove them from `/etc/madmin/release-keys.d/`, or the instance would keep trusting them even after
the keys are replaced:

```bash
ls /opt/madmin/updater/keys/                    # all four must be there
rm /etc/madmin/release-keys.d/{primary,reserve,pq-primary,pq-reserve}.pem
```

## 1. Preparing the version

In the repository, on a branch:

- `MADMIN_VERSION` in `backend/config.py` (SemVer) and the entry in `CHANGELOG.md`;
- `MIN_UPGRADE_FROM` (same file) if the release cannot update older versions: those will have to be
  reinstalled;
- a change to the database schema has its step in `backend/core/migrations/` (see RELEASING.md).

Commit, push, green CI, then an annotated tag `vX.Y.Z` (on the release branch, `feat/madmin-2` for
MADMIN 2) and push of the tag.

## 2. Build

On the build machine:

```bash
cd madmin
git fetch --tags && git checkout vX.Y.Z
bash scripts/build-release.sh
```

It produces `dist/madmin-<version>+<commit>.unsigned.tar` and prints the manifest. The build refuses
uncommitted changes and dependencies with known vulnerabilities (justified exceptions in
`scripts/osv-waivers.txt`). Copy the `.unsigned.tar` to the USB stick.

## 3. The index draft

In the manager: **Releases → Upload release → Download the index draft** (or **Signed index → Export
draft**). The file is `index.draft.json`: the releases already in the index, serial number +1. Copy it
to the USB stick.

Download it right before signing: if someone uploads another index in the meantime, yours would have
the same serial number and would be refused (export and sign again).

## 4. Signing (offline machine)

```bash
cd madmin            # checkout of the same version or a later one
bash scripts/sign-release.sh --index /media/usb/index.draft.json \
    /media/usb/madmin-<id>.unsigned.tar primary.key.pem pq-primary.key.pem
```

It shows the manifest: check version, build and `payload_sha256` against the build output, then the
**fixed vulnerabilities**, then confirm and enter the passphrases (one per key; if two keys share one,
it is asked once). With hybrid keys always sign with one key per algorithm (the Ed25519 primary and
the ML-DSA primary; the reserves only if a primary is not available).

The fixed vulnerabilities are computed by the script: the manager's draft contains the
vulnerabilities of MADMIN's Python packages found on the instances (state *MADMIN release needed*,
field `suggested_fixes`), the manifest the package versions of the release; those the release fixes
(version equal to or later than the fixed one) become the release's `fixes`. The security level
follows (`--security auto`, the default): `critical` or `high` if one of them is, otherwise `none`. A
release with level `high` or `critical` installs by itself on the instances (see §8). To force it:
`--security none|high|critical`; to annotate nothing: `--no-fixes`. The list of the fleet's
vulnerabilities is **never signed**: it stays on the manager.

Next to the `.unsigned.tar` you find the three files to bring back to the manager:

- `madmin-<id>.release`
- `index.json`
- `index.json.sig`

The release enters the index as *candidate*, supported for 6 months. For a different end of support,
or fixed vulnerabilities the manager does not know about (in MADMIN's own code, component `madmin`),
edit `index.draft.json` by hand before signing: the script checks the draft with the same rules as the
instances and stops if something is wrong.

## 5. Upload

In the manager: **Releases → Upload release**, choose the three files (plus an optional note) and
confirm. The manager checks the signature of the release and of the index with the keys of its
settings, then the release appears as *candidate* and the index in the **Signed index** tab.

A release uploaded without an index stays **out of the index**: instances that already accepted an
index do not install it until a signed index lists it.

## 6. Trying it on a test instance

**Instances → (test instance) → Update MADMIN**, choose the release. The detail shows the steps
(download, verification, installation, health check). If MADMIN does not come back healthy within the
check time (5 minutes by default), the instance goes back to the previous version by itself. Instances
on the stable channel refuse *candidate* releases.

## 7. Promotion to stable

**Releases → Promote to stable** on the tried release:

1. **Download the draft**: it already contains the release in stable;
2. on the offline machine:

   ```bash
   bash scripts/sign-index.sh /media/usb/index.draft.json primary.key.pem pq-primary.key.pem
   ```

   it shows the summary, asks for confirmation and passphrases and writes `index.json` and
   `index.json.sig` next to the draft;
3. in the same window of the manager, upload the two files.

The channel is decided by the signed index: without this step the manager cannot make a release
stable.

## 8. Distribution

- **Rollout** (menu): by groups, in waves, in the groups' maintenance windows; *stable* releases go to
  all, *candidate* ones only to canary instances.
- **Update MADMIN** on a single instance.

**Security releases** (signed with `--security high|critical`, then promoted to stable): they install
by themselves, without a rollout, on every linked instance (managed, presence only, unlinked with the
repository). At night, at the hour of the instance's operating system updates (03:00 unless the
manager changed it), in rings: ring 0 (instances with the `canary` label, with any value except empty,
`0`, `false`, `no`, `off`: the same that go first in rollouts) the first night after `published_at`,
the others in the following nights (number of rings in the manager's **Settings**). If a problem
shows up after the release, **Releases → Suspend distribution** stops the automatic installations of
that release up to 7 days after its publication (no longer: the security fix must arrive); meanwhile
withdraw it or publish a fix. A release that does not start again on an instance is rolled back and
that instance does not try it again.

**End of support**: 14 days after `supported_until` the instance installs the most recent release by
itself, in its night and its ring; the customer can postpone once by 14 days (Settings → Manager →
Updates). Before the deadline it shows a warning for 30 days.

**Update by the customer**: in MADMIN (Settings → Manager → Updates) **Install** on a more recent
release of the index, or **Upload .release** with a signed file (even without a manager: signature and
version are checked by the updater, the index is not needed).

**Automatic suspension**: if at least 10 % (manager's Settings → Automatic suspension) of the
instances of rings 0 and 1 that tried a release roll it back or fail, the manager suspends it by itself
for 7 days and sends an email. Check the logs, then **Releases → Resume**, or withdraw the release with
a new index. The state of every instance is in the manager's **Updates** view.

**Standalone instances** (without a manager): they receive nothing by themselves. The customer can
choose a repository in Settings → Manager → Release repository (warning only, or automatic security
updates; never end of support). A manager's `/repo/` serves them too only if the manager makes it
public (**Settings → Updates → Release repository → Public**); the address to give is
`https://<manager>:8443/repo` and the CA that of `https://<manager>:8443/agent/ca.pem`. Any repository
works if it has the same layout (`index.json`, `index.json.sig`, `releases/<release_id>.release`):
releases and index are still verified with the keys installed on the instance.

## Other operations

**Withdrawing a release** (a defect found after the release): **Releases → Withdraw** → download the
draft → `sign-index.sh` → upload. No instance installs it any more, neither from the manager nor from
the rescue; those that already have it stay so until the next release.

**Renewing the index** (every 120 days if nothing is released, with reminder emails): **Signed index →
Export draft** → `sign-index.sh` → **Upload signed index**. A new release signed with `--index`
already renews it.

**Changing the end of support or the vulnerabilities** of a release: export the draft, edit
`supported_until` or `fixes` of the entry, sign with `sign-index.sh`, upload.

**The first time with the index**: until the manager has an index, instances accept the manager's
releases without one. An instance that accepted one never goes back: from then on every release from
the manager must be listed in a signed index.

**Installing by hand** (as root, without a manager):
`python3 /opt/madmin/updater/madmin-update install madmin-<id>.release`. No index is needed; a release
signed by an installed key still is.

## Common problems

| Message | Cause | What to do |
|---|---|---|
| `serial N non superiore a quello attuale` | old draft: another index was uploaded afterwards | export the draft again and sign again |
| `firma non valida per nessuna delle chiavi configurate` | public key missing in the manager's settings, or signed with another key | Settings → Updates → Release signing |
| `release non presente nell'indice firmato` (409) | release uploaded without an index | draft → `sign-index.sh` → upload |
| `is a candidate: this instance takes stable releases only` | not a test instance | promote to stable, or `/etc/madmin/channel` = `candidate` on the test instance |
| `index expired` / "index expired" banner | index not renewed for 120 days | renew the index |
| `Draft refused: …` / `Index refused: …` | draft edited by hand with an error | fix the field shown |
