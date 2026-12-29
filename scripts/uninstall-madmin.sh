#!/bin/bash

# =================================================================
#                     MADMIN - Uninstaller
# =================================================================
# Removes everything installed by setup-madmin.sh so a fresh, updated
# version can be installed cleanly. Reverses, in order:
#   - systemd services (madmin.service, madmin-firewall-boot.service)
#   - Nginx site config (restores the default site if present)
#   - the firewall (table inet madmin + boot copy: no fail-closed DROP left)
#   - PostgreSQL database and user
#   - IP-forwarding sysctl drop-in
#   - the /opt/madmin install directory (code, venv, data, SSL, uploads)
#
# By design it does NOT:
#   - uninstall apt packages (postgres, nginx, python, nftables, module
#     dependencies like bind9/openvpn/...). Use --purge-packages for that.
#   - touch any host data outside the MADMIN footprint.
#
# Usage:
#   sudo bash uninstall-madmin.sh            # interactive confirm
#   sudo bash uninstall-madmin.sh -y         # no prompt
#   sudo bash uninstall-madmin.sh --keep-db  # keep the PostgreSQL DB/user
#   sudo bash uninstall-madmin.sh --purge-packages   # also apt-get purge deps
# =================================================================

set -u

# --- Colors and logging ---
log_info() { echo -e "\033[34m[INFO]\033[0m $1"; }
log_success() { echo -e "\033[32m[SUCCESS]\033[0m $1"; }
log_error() { echo -e "\033[31m[ERROR]\033[0m $1" >&2; }
log_warning() { echo -e "\033[33m[WARNING]\033[0m $1"; }

# --- Configuration (must match setup-madmin.sh) ---
INSTALL_DIR="/opt/madmin"
DB_NAME="madmin"
DB_USER="madmin"

ASSUME_YES="false"
KEEP_DB="false"
PURGE_PACKAGES="false"

while [[ "$#" -gt 0 ]]; do
    case $1 in
        -y|--yes) ASSUME_YES="true" ;;
        --keep-db) KEEP_DB="true" ;;
        --purge-packages) PURGE_PACKAGES="true" ;;
        -h|--help)
            grep '^#' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) log_warning "Unknown argument: $1" ;;
    esac
    shift
done

# --- Root check ---
if [[ $EUID -ne 0 ]]; then
    log_error "This script must be run as root. Use 'sudo bash uninstall-madmin.sh'"
    exit 1
fi

# --- Confirmation ---
echo ""
log_warning "This will REMOVE the MADMIN installation:"
echo "  - systemd services: madmin, madmin-firewall-boot, madmin-update-recover, madmin-rescue,"
echo "    nginx-revproxy.service (reverse proxy module instance, if present)"
echo "  - Nginx site: /etc/nginx/sites-available/madmin.conf and the way to the backend"
echo "  - system user: madmin"
echo "  - reverse proxy instance config: /etc/nginx-revproxy and its certbot"
echo "    renewal hook (logs and certificates are kept)"
echo "  - the firewall: nftables table inet madmin and its boot copy"
echo "    (/var/lib/madmind/firewall.nft); other rules are left alone"
echo "  - sysctl drop-in: /etc/sysctl.d/99-madmin.conf"
if [ "$KEEP_DB" = "true" ]; then
    echo "  - PostgreSQL DB/user: KEPT (--keep-db)"
else
    echo "  - PostgreSQL database '$DB_NAME' and user '$DB_USER' (ALL DATA LOST)"
fi
echo "  - install directory: $INSTALL_DIR"
if [ "$PURGE_PACKAGES" = "true" ]; then
    echo "  - apt packages: PURGED (--purge-packages)"
fi
echo ""

if [ "$ASSUME_YES" != "true" ]; then
    read -r -p "Type 'yes' to continue: " CONFIRM
    if [ "$CONFIRM" != "yes" ]; then
        log_info "Aborted. Nothing was changed."
        exit 0
    fi
fi

# --- Step 1: Stop and remove systemd services ---
log_info "Step 1/7: Removing systemd services..."

# Units of the installed release (an update may have added some) and the known ones
RELEASE_UNITS=$(ls /opt/madmin/current/scripts/systemd/ 2>/dev/null | grep -E '\.(service|timer)$' || true)
for svc in $RELEASE_UNITS madmin.service madmin-prepare.service madmin-firewall-boot.service madmin-update-recover.service \
           madmin-rescue.timer madmin-rescue.service nginx-revproxy.service; do
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
    rm -f "/etc/systemd/system/$svc"
done
# Policy files shipped by the releases, and the update time set by the manager
rm -f /etc/apt/apt.conf.d/99madmin-unattended-upgrades
rm -rf /etc/systemd/system/apt-daily-upgrade.timer.d/50-madmin.conf
systemctl daemon-reload 2>/dev/null || true
if [ -f /etc/default/grub.d/99-madmin.cfg ]; then
    rm -f /etc/default/grub.d/99-madmin.cfg
    update-grub >/dev/null 2>&1 || true
fi
# Reverse proxy module: dedicated nginx instance (see modules/reverseproxy)
rm -rf /etc/nginx-revproxy /var/lib/nginx-revproxy
rm -f /etc/logrotate.d/nginx-revproxy
# certbot deploy hook that reloads the instance (certificates are kept)
rm -f /etc/letsencrypt/renewal-hooks/deploy/madmin-revproxy-reload.sh
systemctl daemon-reload
systemctl reset-failed 2>/dev/null || true
log_success "Systemd services removed."

# --- Step 2: Remove Nginx site ---
log_info "Step 2/7: Removing Nginx site configuration..."

rm -f /etc/nginx/sites-enabled/madmin.conf
rm -f /etc/nginx/sites-available/madmin.conf
rm -f /etc/nginx/sites-enabled/madmin-public.conf /etc/nginx/sites-available/madmin-public.conf
rm -f /etc/nginx/conf.d/madmin-backend.conf /etc/nginx/snippets/madmin-proxy.conf

# setup-madmin.sh deletes the default site; restore it if the sample exists
# and no other enabled site remains, so nginx still has something to serve.
if [ ! -e /etc/nginx/sites-enabled/default ] && [ -f /etc/nginx/sites-available/default ]; then
    ln -sf /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default
    log_info "Restored the default Nginx site."
fi

if command -v nginx >/dev/null 2>&1; then
    if nginx -t 2>/dev/null; then
        systemctl reload nginx 2>/dev/null || systemctl restart nginx 2>/dev/null || true
    else
        log_warning "nginx -t failed after removing the MADMIN site; check the config manually."
    fi
fi
log_success "Nginx site removed."

# --- Step 3: Reset the firewall (CRITICAL) ---
# MADMIN's whole firewall is table inet madmin (input/forward policy drop),
# loaded at boot from madmind's copy by madmin-firewall-boot. Leaving either
# after removing madmin would lock the host out (nothing rebuilds the
# ruleset). Rules of others (other nft tables, iptables) are left alone.
log_info "Step 3/7: Resetting firewall to a clean, open state..."

if command -v nft >/dev/null 2>&1; then
    nft delete table inet madmin 2>/dev/null || true
fi
rm -f /var/lib/madmind/firewall.nft

# Up to 2.10 MADMIN used iptables and ipset: what an older install may have
# left persisted (rules.v4 only when it still holds MADMIN chains)
rm -f /etc/iptables/ipsets.conf
if grep -qs -e ':MADMIN_' -e ':MOD_' /etc/iptables/rules.v4; then
    rm -f /etc/iptables/rules.v4
fi
log_success "Firewall reset (table inet madmin and its boot copy removed)."

# --- Step 4: Remove PostgreSQL database and user ---
if [ "$KEEP_DB" = "true" ]; then
    log_info "Step 4/7: Keeping PostgreSQL database (--keep-db)."
else
    log_info "Step 4/7: Dropping PostgreSQL database and user..."
    if command -v psql >/dev/null 2>&1; then
        # Terminate open connections so DROP DATABASE doesn't block.
        sudo -u postgres psql -c \
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='$DB_NAME';" \
            >/dev/null 2>&1 || true
        sudo -u postgres psql -c "DROP DATABASE IF EXISTS $DB_NAME;" 2>/dev/null \
            || log_warning "Could not drop database $DB_NAME."
        sudo -u postgres psql -c "DROP ROLE IF EXISTS $DB_USER;" 2>/dev/null \
            || log_warning "Could not drop role $DB_USER."
        log_success "PostgreSQL database and user removed."
    else
        log_warning "psql not found; skipping database removal."
    fi
fi

# --- Step 5: Remove sysctl drop-in ---
log_info "Step 5/7: Removing IP-forwarding sysctl drop-in..."
rm -f /etc/sysctl.d/99-madmin.conf /etc/sysctl.d/98-madmin-arp.conf
# Reload sysctl so ip_forward reverts (unless another drop-in sets it).
sysctl --system >/dev/null 2>&1 || true
log_success "sysctl drop-in removed."
# From the next reboot: a reload now could take an address given by hand
rm -f /etc/systemd/network/zzzz-dracut-default.network.d/50-madmin.conf
rmdir /etc/systemd/network/zzzz-dracut-default.network.d 2>/dev/null || true

# MADMIN Manager support SSH (core/manager/sshd.py). The manager is not told: a reinstall
# (the upgrade path) re-enrolls with a re-enroll token and keeps the identity.
if [ -f /etc/ssh/sshd_config.d/20-madmin-manager.conf ]; then
    log_info "Removing MADMIN Manager SSH configuration..."
    rm -f /etc/ssh/sshd_config.d/20-madmin-manager.conf /etc/ssh/madmin_manager_ca.pub
    rm -rf /etc/ssh/madmin_principals
    systemctl try-reload-or-restart ssh.service >/dev/null 2>&1 || true
fi

# --- Step 6: Remove the install directory ---
log_info "Step 6/7: Removing $INSTALL_DIR..."
rm -rf "$INSTALL_DIR" /run/madmin
# The backend's user (only the system account MADMIN created)
if MADMIN_UID="$(id -u madmin 2>/dev/null)" && [ "$MADMIN_UID" -lt 1000 ]; then
    userdel madmin 2>/dev/null || log_warning "Could not remove the user madmin."
fi
log_success "Install directory removed."

# --- Step 7: Optionally purge apt packages ---
if [ "$PURGE_PACKAGES" = "true" ]; then
    log_info "Step 7/7: Purging apt packages installed by setup..."
    log_warning "This removes shared packages (nginx, postgresql, ...). Skip with"
    log_warning "no --purge-packages if other software on this host needs them."
    DEBIAN_FRONTEND=noninteractive apt-get purge -y \
        postgresql postgresql-contrib \
        nginx \
        conntrack \
        2>/dev/null || log_warning "Some packages could not be purged."
    apt-get autoremove -y 2>/dev/null || true
    log_success "Packages purged."
else
    log_info "Step 7/7: Leaving apt packages installed (use --purge-packages to remove)."
fi

# --- Done ---
echo ""
log_success "=========================================="
log_success "   MADMIN UNINSTALLED"
log_success "=========================================="
echo ""
echo "You can now reinstall a fresh version:"
echo "  sudo bash scripts/setup-madmin.sh"
echo ""
if [ "$KEEP_DB" = "true" ]; then
    echo "NOTE: the PostgreSQL database was kept. A reinstall will reuse it."
    echo "      Drop it manually for a truly clean install if needed."
    echo ""
fi
