"""
People and where they sign in (2.57.0).

An account is one person known to MADMIN: local (its password is kept here) or
from Active Directory (its password is checked by a domain controller). An
account alone opens nothing: a module binds it to something of its own (an
OpenVPN client), or it is given a panel user.

Modules use `core.identity.api` only: they never speak LDAP, and nothing here
names a module.
"""
