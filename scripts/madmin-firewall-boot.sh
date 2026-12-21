#!/bin/bash
# MADMIN fail-closed firewall boot guard.
#
# Runs BEFORE the network is configured (network-pre.target) and before madmin
# starts. madmind loads the last applied ruleset (its boot copy), or a
# fail-closed table (inbound and forwarded traffic dropped, loopback and
# established flows accepted; IPv6 as always: only what the machine's own
# IPv6 needs) when there is none or it does not load. madmin
# then rebuilds the full ruleset from the database at startup.
#
# Recovery, if madmin never starts (e.g. crash loop), is via the HYPERVISOR
# CONSOLE ONLY — there is intentionally no SSH lifeline. From the console, fix
# madmin and let it reapply, or load the last applied ruleset by hand:
#   nft -f /var/lib/madmind/firewall.nft
set -u

NFT_STATE=/var/lib/madmind/firewall.nft
MADMIND=/opt/madmin/current/native/madmind

if [ -x "$MADMIND" ] && "$MADMIND" fw-boot --state "$NFT_STATE"; then
    exit 0
fi

# madmind missing or failing: the same fail-closed table, directly
# (madmind-nft fail_closed, golden test fail_closed.nft)
echo "madmin-firewall-boot: madmind fw-boot failed, loading the fail-closed table" >&2
nft -f - <<'NFT'
table inet madmin
delete table inet madmin
table inet madmin {
	chain ipv6_input {
		iifname "lo" accept comment "MADMIN_IPV6"
		ct state established,related accept comment "MADMIN_IPV6"
		icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, mld-listener-query, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment "MADMIN_IPV6"
		ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment "MADMIN_IPV6"
		drop comment "MADMIN_IPV6"
	}
	chain input {
		type filter hook input priority filter; policy drop;
		meta nfproto ipv6 jump ipv6_input comment "MADMIN_IPV6"
		iifname "lo" accept comment "MADMIN_FAIL_CLOSED"
		ct state established,related accept comment "MADMIN_FAIL_CLOSED"
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		meta nfproto ipv6 drop comment "MADMIN_IPV6"
	}
}
NFT
exit 0
