# Opening SSH through the API after the installation

The installer moves SSH to port 22123. The default firewall accepts inbound only the panel's port
(7443). The session you install from stays open, but new SSH connections are refused until a rule is
added. From the panel: *Firewall → Advanced → Filter → INPUT*, `ACCEPT tcp 22123`, above any `DROP`
rule (the block of everything else is implicit, at the bottom). This page explains how to do it from
a script, for automated installations.

## Firewall rules to respect

- Sources and destinations of rules are **address objects**. A rule with a plain `source` field is
  refused (422).
- Every applied change must be **confirmed within 120 s** (commit-confirm). Without a confirmation
  the firewall goes back to the previous configuration.
- The account must log in with the password alone: with 2FA on or a pending password change, the
  login returns a temporary token, which is not enough here.
- Run everything **from the machine itself**, on `https://127.0.0.1:7443`: loopback is always
  accepted, even if the installer's session drops.

## Procedure

```bash
B=https://127.0.0.1:7443
T=$(curl -sk -d "username=admin" --data-urlencode "password@/root/admin.pass" \
      $B/api/auth/token | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
H="Authorization: Bearer $T"

# 1. address object with the management network
OID=$(curl -sk -H "$H" -H 'Content-Type: application/json' -X POST $B/api/firewall/addresses \
      -d '{"name":"mgmt","type":"cidr","value":"10.0.0.0/24","description":"management network"}' \
      | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')

# 2. INPUT rules: SSH (and, if needed, ping) from the management network on the WAN interface
for extra in '"protocol":"tcp","port":"22123","comment":"management SSH"' \
             '"protocol":"icmp","comment":"management ping"'; do
  curl -sk -H "$H" -H 'Content-Type: application/json' -X POST $B/api/firewall/rules -d "{
    \"table_name\":\"filter\",\"chain\":\"INPUT\",\"action\":\"ACCEPT\",
    \"in_interface\":\"ens18\",\"source_refs\":[{\"object_id\":\"$OID\"}],
    \"destination_refs\":[],\"enabled\":true,$extra}"
done

# 3. apply and confirm (within 120 s)
curl -sk -H "$H" -X POST $B/api/firewall/apply
curl -sk -H "$H" -X POST $B/api/firewall/commit/confirm
```

Replace `10.0.0.0/24` with the network you administer from and `ens18` with the WAN interface. Read
the admin password from a file with mode 600, never from the command line. The file must not end
with a newline: `printf '%s' '<password>' > /root/admin.pass; chmod 600 /root/admin.pass`. Delete it
at the end.

## Check

- From a host of the management network: `ssh -p 22123 <user>@<server>`.
- In the panel, in *Firewall → Advanced → Filter → INPUT*, the two rules must sit above any `DROP`
  rule.
- On a cloud VM, open port 22123 in the provider's security group too.
