# Update test

A manual test, on a test VM, that the installed version updates to the new one. Do it before every
release, and always when there is a database schema step.

**Why.** A fresh installation creates the tables from the models and runs no schema step: CI tests
start from there, so they do not see an error in a step. It happened with 2.56.0: step `0006` named a
table that did not exist, the tests were green and MADMIN did not start on the updated instance.

## Preparation

- A VM with the **previous** version and a realistic configuration: some firewall rules, a VPN module
  on, an exported backup.
- A snapshot of the VM.
- A test signing key, **never** the real one:

  ```bash
  bash scripts/release-key.sh test                                      # test.key.pem, test.pub.pem
  # on the VM, as root
  install -D -m 644 test.pub.pem /etc/madmin/release-keys.d/test.pem
  ```

  If the instance already trusts ML-DSA keys, a test key for that algorithm is needed too
  (`--alg ml-dsa-65`) and the release must be signed with both.

## Steps

1. On Ubuntu 26.04, with the new version checked out, build and sign:

   ```bash
   bash scripts/build-release.sh
   bash scripts/sign-release.sh dist/madmin-<id>.unsigned.tar test.key.pem
   ```

2. On the VM, as root, verify and install:

   ```bash
   U=/opt/madmin/updater/madmin-update
   sudo -u postgres psql madmin -c 'SELECT component, version FROM schema_version'
   python3 $U verify  madmin-<id>.release
   python3 $U install madmin-<id>.release --no-manager
   ```

   `--no-manager` is needed when the instance is linked to a manager that does not know this release.

3. Check:

   | Check | Expected result |
   |---|---|
   | `python3 $U status` | `current` is the new release, `last_update.result` is `ok` |
   | `SELECT component, version FROM schema_version` | version raised for every new step |
   | `journalctl -u madmin -b -p warning` | no errors |
   | Panel | login, rules and VPN module as before; a firewall change applies |

4. Try going back: `python3 $U rollback`. The previous version starts again, with the database as it
   was before the update.

## If it fails

The updater goes back to the previous version by itself. The reason is in `last_update.detail` of
`madmin-update status` and in the journal. See also [Recovery and diagnosis](recovery-and-diagnosis.md).

## Cleanup

Remove the test key (`rm /etc/madmin/release-keys.d/test.pem`) or restore the snapshot.
