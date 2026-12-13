"""
MADMIN Manager agent (core, not a module).

Connects this instance to a central MADMIN Manager: inventory, backups, support
access (UI and SSH through tunnels opened from here), module licenses.
Enrollment is done by setup-madmin.sh or `python -m core.manager enroll`;
superusers see it in Settings (router.py: card Manager with the link, what it
shares (managed | presence only), leaving it, and the support consent; backups
on the manager and their local restore in Backup). Every manager action is in the audit log
as manager:<operator>. Without an enrollment it does nothing.

    identity.py   certificate identity, DATA_DIR/manager/
    enroll.py     enrollment (CA pinned by the token), renewal, leaving (isolated,
                  or keeping the manager as the release repository)
    client.py     periodic report (HTTPS, mTLS): state out, commands in; command dispatch
    session.py    session channel (WSS), opened only when the manager asks (support)
    protocol.py   wire format, shared with madmin-manager (keep identical)
    commands.py   command registry + audit
    inventory.py  facts and stats sent to the manager
    stats.py      resource and traffic history for the reports
    backups.py    backup.run to the manager; list and local restore from it
    policy.py     the customer's link mode, support consent and standing choice (policy.json)
    router.py     /api/manager/*: status, mode, disconnect, consent, requests, backups, restore
    support.py    temporary support accounts, one-time tickets, SSH grants,
                  only within the consent
    sshd.py       OpenSSH CA + principals for support SSH
    tunnel.py     per-connection tunnels to the local UI / SSH
    licenses.py   Ed25519-signed module licenses
"""
