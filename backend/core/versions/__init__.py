"""
Configuration versions (MADMIN 2 commit model, docs/madmin2/architettura.md).

Every change that reaches the system is recorded as a numbered, immutable
version: the typed state document, its hash and a summary of the diff against
the previous one. Phase 1 records the firewall state each time it is applied
and on a backup restore; Phase 2 moves the apply behind an explicit commit with
confirmation (confirm_mode / confirm_deadline / confirmed_at are already here).
"""
