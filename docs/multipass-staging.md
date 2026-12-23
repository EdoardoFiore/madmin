# MADMIN 2 Multipass staging VM

This procedure creates a disposable local staging guest for MADMIN 2. It is not a production deployment. MADMIN 2 requires a clean Ubuntu 26.04 installation; do not upgrade a 24.04 guest in place. The staging VM uses 1 vCPU, 2 GB RAM and a 20 GB disk.

## Safety

- Use only synthetic configuration and disposable credentials. Never copy production credentials, private keys, database dumps or customer data into the VM.
- Do not use bridged networking. Multipass networking may still allow outbound connections; verify routes and avoid production endpoints.
- The installer changes system services and applies a fail-closed firewall. After installation only the HTTPS dashboard on port 7443 is reachable: SSH moves from port 22 to 22123 and new connections to it are refused. `multipass exec`, `shell` and `transfer` use SSH on port 22, so they stop working; prepare [your own SSH access](#keep-ssh-access) before installing.
- Deleting a Multipass instance with `delete --purge` irreversibly removes its disk and snapshots. Confirm the exact instance name and preserve anything needed before doing so.
- MADMIN 2 cannot update a MADMIN 1.x/Ubuntu 24.04 installation in place. For a migration, create a clean 26.04 guest, install MADMIN 2, restore a sanitized supported archive and re-enroll it.

## Use HCS on Windows

Multipass 1.17 uses HCS by default on Windows, but an existing installation may still be configured for the deprecated Hyper-V driver. Check the selected driver before listing or creating instances:

```powershell
$MP = "$env:ProgramFiles\Multipass\bin\multipass.exe"
& $MP get local.driver
& $MP list --snapshots
```

The drivers have separate instance scopes. To migrate existing Hyper-V guests, stop them cleanly while Hyper-V is selected, then switch to HCS; Multipass 1.17 migrates stopped guests automatically and retains the Hyper-V originals:

```powershell
& $MP stop --all
& $MP set local.driver=hcs
& $MP list --snapshots
```

If an instance is in `Saved` state, start and stop it cleanly under Hyper-V before switching. Do not `delete --purge` unless the guest is intentionally disposable and deletion is approved. For a fresh staging VM, select HCS first and create the guest with the launch command below.

## Inspect the host and existing guest

On Windows, use the Multipass executable (adjust if installed elsewhere):

```powershell
$MP = "$env:ProgramFiles\Multipass\bin\multipass.exe"
& $MP version
& $MP list --snapshots
& $MP info madmin-stage
```

Before replacing a guest, inspect its current state and snapshots. Preserve any required data separately. Do not rely on a snapshot as a backup.

## Create a clean Ubuntu 26.04 guest

Run from the repository root in PowerShell. Use this only after confirming that `madmin-stage` is either absent or explicitly approved for replacement:

```powershell
$MP = "$env:ProgramFiles\Multipass\bin\multipass.exe"
$CloudInit = (Resolve-Path "tests/multipass/cloud-init.yaml").Path
& $MP launch 26.04 --name madmin-stage --cpus 1 --memory 2G --disk 20G --timeout 1800 --cloud-init $CloudInit
& $MP exec madmin-stage -- cloud-init status --wait
& $MP exec madmin-stage -- cat /etc/os-release
& $MP exec madmin-stage -- cat /etc/madmin-stage
```

Verify `/etc/os-release` reports Ubuntu 26.04 before installing. The image alias selects Multipass' current image for that release; record `multipass version` and the image hash from `multipass info` with test results.

Optionally create a pre-install snapshot after cloud-init has completed. This Multipass version requires the instance to be stopped for snapshots:

```powershell
& $MP stop madmin-stage
& $MP snapshot madmin-stage --name clean-ubuntu2604 --comment "Clean Ubuntu 26.04 after cloud-init; before MADMIN installation"
& $MP start madmin-stage
& $MP list --snapshots
```

Never restore a snapshot automatically; restoring is destructive.

## Keep SSH access

Before installing, add your own public key to the guest's `ubuntu` user (adjust the key's path):

```powershell
& $MP transfer "$env:USERPROFILE\.ssh\id_ed25519.pub" "madmin-stage:/tmp/stage.pub"
& $MP exec madmin-stage -- bash -c "tr -d '\r' < /tmp/stage.pub >> ~/.ssh/authorized_keys"
ssh ubuntu@<VM-IP> true
```

After installing, open TCP port 22123 from your address in the dashboard (*Firewall*, INPUT) and confirm the change, or do it [through the API](ssh-access-api.md). Then:

```powershell
ssh -p 22123 ubuntu@<VM-IP>
```

A firewall rule for port 22 does not bring `multipass exec` back: nothing listens there any more.

## Install a specific source revision

Use a committed revision and record its full SHA. `git archive` excludes uncommitted and untracked changes; inspect the source for secrets first. Do not use this path as a substitute for a signed release where release-signing is required.

```powershell
git status --short
git fetch origin --tags      # origin: the GitHub repository; use your remote's name if different
$Commit = (git rev-parse --verify "origin/feat/madmin-2^{commit}").Trim()   # or a tag, e.g. "v2.56.2^{commit}"
$Archive = Join-Path $env:TEMP "madmin-$Commit.tar"
git -c core.autocrlf=false archive --format=tar --output=$Archive $Commit
& $MP transfer $Archive "madmin-stage:/tmp/madmin.tar"
& $MP exec madmin-stage -- sudo mkdir -p /opt/madmin-candidate
& $MP exec madmin-stage -- sudo tar -xf /tmp/madmin.tar -C /opt/madmin-candidate
& $MP shell madmin-stage
```

Inside the guest, use a unique disposable administrator password. Do not place it in command arguments, cloud-init, a script or shell history:

```bash
cd /opt/madmin-candidate
sudo -v
read -rsp 'Stage admin password: ' MADMIN_ADMIN_PASSWORD; echo
export MADMIN_ADMIN_PASSWORD
sudo --preserve-env=MADMIN_ADMIN_PASSWORD bash scripts/setup-madmin.sh -u stage-admin
unset MADMIN_ADMIN_PASSWORD
```

## Verify the service

Use the HTTPS dashboard endpoint: after installation `multipass exec` no longer works.

```powershell
& $MP list
curl.exe -k --fail --silent --show-error https://<VM-IP>:7443/api/health
curl.exe -k --fail --silent --show-error https://<VM-IP>:7443/
```

The health endpoint should return HTTP 200 with `status: healthy` (`warmup` for the first 5 minutes) and `database: connected`; the dashboard should return HTTP 200. Checks inside the guest, such as `sudo named-checkconf -z` for DNS, need the [SSH access](#keep-ssh-access) on port 22123. Record actual outputs, tested commit, Ubuntu image/hash and Multipass version. These checks cover the local guest only, not provider networking or production behavior.

## References

- MADMIN 2 OS and migration boundary: [madmin2/architecture.md](madmin2/architecture.md).
- Release signing and installation: [RELEASING.md](RELEASING.md).
- Test coverage: [tests/README.md](../tests/README.md).
- Checks by hand on the VM: [reboot](test-reboot.md), [update](test-update.md), [VPN between two machines](test-vpn-two-vms.md).
- Multipass launch: https://documentation.ubuntu.com/multipass/latest/reference/command-line-interface/launch/
- Multipass snapshots: https://documentation.ubuntu.com/multipass/latest/reference/command-line-interface/snapshot/
