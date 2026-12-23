#!/bin/bash

# =================================================================
#                     MADMIN - Installer
# =================================================================
# Installs and configures MADMIN (Modular Admin System) on Ubuntu 26.04
# =================================================================

set -e
# Directories and files are created with fixed modes whatever the caller's
# umask: with 077, /opt/madmin would be unreadable by nginx (www-data)
umask 022

# --- Colors and logging ---
log_info() { echo -e "\033[34m[INFO]\033[0m $1"; }
log_success() { echo -e "\033[32m[SUCCESS]\033[0m $1"; }
log_error() { echo -e "\033[31m[ERROR]\033[0m $1" >&2; }
log_warning() { echo -e "\033[33m[WARNING]\033[0m $1"; }

# --- Disable unattended-upgrades for the duration of the installation ---
disable_unattended_upgrades() {
    log_info "Pausing unattended-upgrades for the duration of the installation..."
    systemctl stop unattended-upgrades 2>/dev/null || true
    systemctl stop apt-daily.service 2>/dev/null || true
    systemctl stop apt-daily-upgrade.service 2>/dev/null || true
    # Wait for any in-flight apt processes to finish
    local waited=0
    while pgrep -x "unattended-upgr" >/dev/null 2>&1 || pgrep -x "apt-get" >/dev/null 2>&1; do
        if [ $waited -eq 0 ]; then
            log_warning "An apt process is still running, waiting for it to finish..."
        fi
        sleep 2
        waited=$((waited + 2))
        if [ $waited -ge 120 ]; then
            log_warning "Timed out waiting for apt process. Proceeding anyway."
            break
        fi
    done
}

# Re-enable unattended-upgrades at the end (or on error)
reenable_unattended_upgrades() {
    systemctl start unattended-upgrades 2>/dev/null || true
    systemctl start apt-daily.timer 2>/dev/null || true
    systemctl start apt-daily-upgrade.timer 2>/dev/null || true
}

# --- Wait for apt/dpkg lock to be released ---
wait_for_apt() {
    local max_wait=300
    local waited=0
    while fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || \
          fuser /var/lib/dpkg/lock >/dev/null 2>&1 || \
          fuser /var/lib/apt/lists/lock >/dev/null 2>&1 || \
          fuser /var/cache/apt/archives/lock >/dev/null 2>&1; do
        if [ $waited -eq 0 ]; then
            log_warning "apt lock still held, waiting (max ${max_wait}s)..."
        fi
        sleep 5
        waited=$((waited + 5))
        if [ $waited -ge $max_wait ]; then
            log_warning "apt lock still held after ${max_wait}s — proceeding anyway (apt may fail)."
            log_warning "If installation fails, re-run this script to retry: sudo bash setup-madmin.sh"
            break
        fi
    done
    if [ $waited -gt 0 ] && [ $waited -lt $max_wait ]; then
        log_info "apt lock released after ${waited}s."
    fi
}

# --- Banner ---
print_banner() {
    echo -e "\033[1;36m"
    cat << 'EOF'
    __  __    _    ____  __  __ ___ _   _
   |  \/  |  / \  |  _ \|  \/  |_ _| \ | |
   | |\/| | / _ \ | | | | |\/| || ||  \| |
   | |  | |/ ___ \| |_| | |  | || || |\  |
   |_|  |_/_/   \_\____/|_|  |_|___|_| \_|

     Modular Admin System - Installer
EOF
    echo -e "\033[0m"
}

# --- Arguments ---
ADMIN_USERNAME="admin"
# The password can come from the environment instead of -p, which leaves it
# visible to every local user in the process list while the installer runs.
ADMIN_PASSWORD="${MADMIN_ADMIN_PASSWORD:-}"
FORCE_PW_CHANGE="false"   # opt-in: used by install automations (e.g. madmin-manager)
PROVISION_LAN="false"     # opt-in: auto-provisions a managed LAN (interface + DHCP + NAT)
PROVISION_LAN_IFACES=""   # optional: comma-separated interfaces to lock (first = managed LAN)
PROTECT_WAN="false"       # opt-in: makes the WAN (default route) read-only via UI/API
# MADMIN Manager enrollment token (one line, from the manager's "Enrollment" page).
# Prefer --manager-token-file or the environment: --manager-token stays visible in the
# process list and in the shell history.
MANAGER_TOKEN="${MADMIN_MANAGER_TOKEN:-}"
MANAGER_TOKEN_FILE=""
# Without a token: the manager URL only. The instance asks to be enrolled and an
# operator approves it on the manager (also long after the install). The CA
# fingerprint is optional but recommended: without it the manager CA is trusted
# on first contact.
MANAGER_URL="${MADMIN_MANAGER_URL:-}"
MANAGER_CA_SHA256="${MADMIN_MANAGER_CA_SHA256:-}"
# Reinstall of an enrolled instance: after the enrollment (token), restore the
# configuration from a backup the manager keeps: "latest" or a backup id.
MANAGER_RESTORE=""
# Release channel the updater accepts from a repository's index: stable (the
# default) or candidate (test instances). Root's file, /etc/madmin/channel.
RELEASE_CHANNEL=""

while [[ "$#" -gt 0 ]]; do
    case $1 in
        -u|--username) ADMIN_USERNAME="$2"; shift ;;
        -p|--password) ADMIN_PASSWORD="$2"; shift ;;
        -f|--force-password-change) FORCE_PW_CHANGE="true" ;;
        -l|--provision-lan)
            PROVISION_LAN="true"
            # Optional value: comma-separated interface list (consumed only if the
            # next token is not another flag).
            if [[ -n "$2" && "$2" != -* ]]; then PROVISION_LAN_IFACES="$2"; shift; fi
            ;;
        -w|--protect-wan) PROTECT_WAN="true" ;;
        --manager-token) MANAGER_TOKEN="$2"; shift ;;
        --manager-token-file) MANAGER_TOKEN_FILE="$2"; shift ;;
        --manager-url) MANAGER_URL="$2"; shift ;;
        --manager-ca-sha256) MANAGER_CA_SHA256="$2"; shift ;;
        --manager-restore) MANAGER_RESTORE="$2"; shift ;;
        --channel) RELEASE_CHANNEL="$2"; shift ;;
        # Said, not refused: an automation written for another version still installs
        *) log_warning "Unknown option ignored: $1 (options are given one by one: -f -l -w, not -flw)" ;;
    esac
    shift
done

case "$RELEASE_CHANNEL" in
    ""|stable|candidate) ;;
    *) log_error "--channel: stable or candidate"; exit 1 ;;
esac

# --- Root check ---
if [[ $EUID -ne 0 ]]; then
    log_error "This script must be run as root. Use 'sudo bash setup-madmin.sh'"
    exit 1
fi

print_banner

# --- Admin credentials check ---
# The backend enforces these same rules (backend/core/auth/service.py:
# validate_username / validate_password_strength) when this script calls
# POST /api/auth/init — which happens only at the very end of the install.
# Checking them here turns "fully installed system with no administrator
# account" into an immediate error, before anything is touched.
validate_admin_credentials() {
    local errors=0

    if ! printf '%s' "$ADMIN_USERNAME" | grep -Eq '^[a-zA-Z0-9._-]{3,50}$'; then
        log_error "Invalid username '$ADMIN_USERNAME': use only letters, digits, '.', '_' or '-' (3-50 characters)."
        errors=1
    fi

    if [ ${#ADMIN_PASSWORD} -lt 12 ]; then
        log_error 'Invalid password: must be at least 12 characters long.'
        errors=1
    fi
    if ! printf '%s' "$ADMIN_PASSWORD" | grep -q '[A-Z]'; then
        log_error 'Invalid password: must contain at least one uppercase letter.'
        errors=1
    fi
    if ! printf '%s' "$ADMIN_PASSWORD" | grep -q '[0-9]'; then
        log_error 'Invalid password: must contain at least one digit.'
        errors=1
    fi
    # ']' first and '-' last: both are literal inside the bracket expression.
    if ! printf '%s' "$ADMIN_PASSWORD" | grep -q '[]!@#$%^&*()_=+[{}|;:,.<>?-]'; then
        log_error 'Invalid password: must contain at least one special character (!@#$%^&*()-_=+[]{}|;:,.<>?).'
        errors=1
    fi

    if [ $errors -ne 0 ]; then
        log_error 'Nothing has been installed. Fix the credentials and run again:'
        log_error '  sudo bash setup-madmin.sh -u <username> -p <password>'
        log_error '  (or: sudo MADMIN_ADMIN_PASSWORD=<password> bash setup-madmin.sh -u <username>)'
        exit 1
    fi
}

validate_admin_credentials

# Re-enable unattended-upgrades when the script ends (even on error)
trap reenable_unattended_upgrades EXIT

# --- Configuration variables ---
# SSH is moved off 22 so the common ports stay free for port forwarding to
# internal hosts (the firewall guard protects whatever port sshd really uses).
MADMIN_SSH_PORT=22123
INSTALL_DIR="/opt/madmin"
DB_NAME="madmin"
DB_USER="madmin"
DB_PASSWORD=$(openssl rand -hex 16)
SECRET_KEY=$(openssl rand -hex 32)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

log_info "Installation directory: $INSTALL_DIR"
log_info "Project directory: $PROJECT_DIR"

# Updates are made by madmin-update (a release beside the running one), never
# by running the installer again: it would replace SECRET_KEY and the
# database password. A flat install from before the releases layout is
# reinstalled (backup, uninstall, install, restore).
if [ -e "$INSTALL_DIR/current" ] || [ -d "$INSTALL_DIR/backend" ]; then
    log_error "MADMIN is already installed in $INSTALL_DIR."
    log_error "  Update:    from the manager, or $INSTALL_DIR/updater/madmin-update install <file.release>"
    log_error "  Reinstall: export a backup, run uninstall-madmin.sh, then this script, then restore."
    exit 1
fi

# --- Step 1: System dependencies ---
log_info "Step 1/7: Installing system dependencies..."

disable_unattended_upgrades
wait_for_apt
# A dpkg run cut short (unattended-upgrades stopped mid-upgrade, a previous
# installer interrupted) makes every apt-get install fail until it is completed.
# No-op when nothing is pending.
DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold --configure -a
apt-get update

# Base utilities (needed on Ubuntu Minimal where they are not preinstalled)
log_info "Installing base utilities..."
apt-get install -y \
    cron \
    iproute2 \
    openssl \
    debconf-utils \
    build-essential \
    libffi-dev \
    sudo \
    net-tools \
    curl \
    git

# Rust toolchain of the distribution (1.93 on 26.04): madmind is built from
# the checkout here; releases carry it already built
log_info "Installing the Rust toolchain (madmind)..."
apt-get install -y cargo rustc

# PostgreSQL
log_info "Installing PostgreSQL..."
apt-get install -y postgresql postgresql-contrib libpq-dev

# Python
log_info "Installing Python..."
apt-get install -y python3-pip python3-venv python3-dev python3-full

# Nginx
log_info "Installing Nginx..."
apt-get install -y nginx

# Firewall: nftables, loaded by madmind (sessions through its ctnetlink; the
# conntrack CLI for the admin; tcpdump: traffic capture from the firewall page). No iptables, ipset or iptables-persistent
# from 2.11.0.
apt-get install -y nftables conntrack tcpdump
# nft is run by madmind; the distribution's own nftables.service would load
# /etc/nftables.conf, which starts with `flush ruleset`
systemctl disable --now nftables.service 2>/dev/null || true
systemctl mask nftables.service 2>/dev/null || true

# Enable and start the cron daemon
systemctl enable cron
systemctl start cron

log_success "Dependencies installed."

# --- Step 2: PostgreSQL configuration ---
log_info "Step 2/7: Configuring PostgreSQL..."

# Start PostgreSQL if not running
systemctl start postgresql
systemctl enable postgresql

# Create user and database
sudo -u postgres psql -c "CREATE USER $DB_USER WITH PASSWORD '$DB_PASSWORD';" 2>/dev/null || \
    sudo -u postgres psql -c "ALTER USER $DB_USER WITH PASSWORD '$DB_PASSWORD';"

sudo -u postgres psql -c "CREATE DATABASE $DB_NAME OWNER $DB_USER;" 2>/dev/null || \
    log_warning "Database $DB_NAME already exists."

sudo -u postgres psql -c "GRANT ALL PRIVILEGES ON DATABASE $DB_NAME TO $DB_USER;"

log_success "PostgreSQL configured (DB: $DB_NAME, User: $DB_USER)"

# --- Step 3: Release deployment ---
log_info "Step 3/7: Deploying MADMIN..."

# Layout 1: the code lives in releases/<id>, `current` points at the running
# one; settings, data and the updater are outside any release, so
# madmin-update can install the next release beside it and switch (or go
# back) in one step.
mkdir -p $INSTALL_DIR/releases $INSTALL_DIR/data $INSTALL_DIR/updater
mkdir -p -m 700 $INSTALL_DIR/etc $INSTALL_DIR/state
chmod 755 $INSTALL_DIR

# What is installed (reported to the manager): the commit of the checkout,
# "-dirty" when it has local changes
BUILD_ID="dev"
if git -c safe.directory="$PROJECT_DIR" -C "$PROJECT_DIR" rev-parse --git-dir >/dev/null 2>&1; then
    BUILD_ID="$(git -c safe.directory="$PROJECT_DIR" -C "$PROJECT_DIR" rev-parse --short=12 HEAD)"
    git -c safe.directory="$PROJECT_DIR" -C "$PROJECT_DIR" diff --quiet HEAD -- backend frontend scripts 2>/dev/null || BUILD_ID="$BUILD_ID-dirty"
fi

# Code and venv (PyPI, pinned by requirements.lock, core and module
# dependencies) in releases/<id>; the updater, its rescue and the release
# keys in updater/. The same script installs every later release.
log_info "Installing the release and its Python dependencies..."
RELEASE_ID="$(python3 "$SCRIPT_DIR/madmin-update" bootstrap --from-checkout "$PROJECT_DIR" --build "$BUILD_ID" | tail -1)"
log_success "Release $RELEASE_ID installed in $INSTALL_DIR/releases/"
chmod +x $INSTALL_DIR/current/scripts/*.sh $INSTALL_DIR/current/scripts/madmin-* 2>/dev/null || true

# Scripts that scheduled jobs are allowed to run. MADMIN only ever reads this
# directory: an operator with shell access puts scripts here, which is what
# keeps the scheduler from being an arbitrary-command runner.
mkdir -p $INSTALL_DIR/cron-scripts
chown root:root $INSTALL_DIR/cron-scripts
chmod 755 $INSTALL_DIR/cron-scripts
if [ ! -f $INSTALL_DIR/cron-scripts/README ]; then
    cat > $INSTALL_DIR/cron-scripts/README <<'CRONREADME'
Executable scripts placed here can be scheduled from the MADMIN crontab page.

They run as root. MADMIN never writes to this directory - add scripts over SSH
and make them executable (chmod +x). Anything not executable is ignored.
CRONREADME
fi

# Settings, outside the release (read by config.py and by madmin-update)
cat > $INSTALL_DIR/etc/madmin.env << EOF
DATABASE_URL=postgresql+asyncpg://$DB_USER:$DB_PASSWORD@localhost:5432/$DB_NAME
SECRET_KEY=$SECRET_KEY
DEBUG=false
ALLOWED_ORIGINS=*
DATA_DIR=$INSTALL_DIR/data
MOCK_IPTABLES=false
EOF

chmod 600 $INSTALL_DIR/etc/madmin.env

if [ -n "$RELEASE_CHANNEL" ]; then
    mkdir -p -m 755 /etc/madmin
    printf '%s\n' "$RELEASE_CHANNEL" > /etc/madmin/channel
    chmod 644 /etc/madmin/channel
    log_info "Release channel: $RELEASE_CHANNEL"
fi

log_success "MADMIN deployed."

# --- Step 4: Frontend ---
# Served by nginx from $INSTALL_DIR/current/frontend (part of the release)
log_info "Step 4/7: Frontend in the release (nothing to copy)."

# --- Step 5: Nginx configuration ---
log_info "Step 5/7: Configuring Nginx..."

# Detect public IP
# The response is interpolated into nginx config (server_name) loaded by root:
# a body with ';' or '}' would inject directives. Accept only a bare IPv4,
# fall back to localhost otherwise (mirrors core.network.utils.get_public_ip).
PUBLIC_IP=$(curl -fsS --max-time 5 https://ifconfig.me 2>/dev/null || true)
if ! [[ $PUBLIC_IP =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    PUBLIC_IP=localhost
fi

# The panel's certificate: root's own directory, outside the data directory
# (madmind replaces it when the panel asks: madmind/src/panel.rs)
SSL_DIR=/etc/madmin/ssl
mkdir -p $SSL_DIR
chmod 755 /etc/madmin $SSL_DIR

if [ ! -f "$SSL_DIR/server.crt" ] && [ -f "$INSTALL_DIR/data/ssl/server.crt" ]; then
    # Kept by a version before 2.34.0
    install -m 600 $INSTALL_DIR/data/ssl/server.key $SSL_DIR/server.key
    install -m 644 $INSTALL_DIR/data/ssl/server.crt $SSL_DIR/server.crt
fi
# Generate self-signed certificate (10 years)
if [ ! -f "$SSL_DIR/server.crt" ]; then
    log_info "Generating self-signed SSL certificate (10 years)..."
    (umask 077 && openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
        -keyout $SSL_DIR/server.key -out $SSL_DIR/server.crt \
        -subj "/C=IT/ST=Italy/L=Rome/O=MADMIN/OU=IT/CN=madmin.local" >/dev/null 2>&1)
    chmod 600 $SSL_DIR/server.key
    chmod 644 $SSL_DIR/server.crt
fi

# Security headers, shared by the admin server and the public download server
# (madmind/src/panel.rs includes it when present). A location with
# its own add_header does not inherit the server's, so those include it again.
# No HSTS: with the self-signed certificate it would turn the certificate
# warning into an error the browser does not let the user click through.
# script-src 'self': inline scripts and on*="…" handlers do not run, so the
# frontend binds events from JS (utils.js registerActions).
mkdir -p /etc/nginx/snippets
cat > /etc/nginx/snippets/madmin-security-headers.conf << 'EOF'
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "no-referrer" always;
EOF

# Proxy settings shared by every location that forwards to the backend.
# X-Real-IP is what the login rate limiter and the audit log key on.
cat > /etc/nginx/snippets/madmin-proxy.conf << 'EOF'
proxy_pass http://madmin_backend;
proxy_http_version 1.1;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
EOF

# Note: madmind changes the management port by rewriting the first
# "listen <port>[ ssl];" line of this file, keep that form.
cat > /etc/nginx/sites-available/madmin.conf << EOF
# Login endpoints (password, 2FA, forced password change): a first brake per
# client IP in front of the backend's own per-IP and per-account limits
limit_req_zone \$binary_remote_addr zone=madmin_login:1m rate=10r/m;

server {
    listen 7443 ssl;
    server_name _;

    ssl_certificate $SSL_DIR/server.crt;
    ssl_certificate_key $SSL_DIR/server.key;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:MADMIN:10m;
    ssl_session_timeout 1d;

    # Plain http:// on the TLS port: redirect instead of nginx's 400 page
    error_page 497 =301 https://\$host:\$server_port\$request_uri;

    # Default request body limit; larger only where an upload needs it
    client_max_body_size 4m;

    server_tokens off;
    include snippets/madmin-security-headers.conf;

    root $INSTALL_DIR/current/frontend;
    index index.html;

    # Module static files (served by FastAPI, mounted dynamically)
    location /static/modules {
        include snippets/madmin-proxy.conf;
    }

    # Third-party libraries: the version is in the path, so they never change
    location /static/vendor {
        alias $INSTALL_DIR/current/frontend/assets/vendor;
        expires 1y;
        add_header Cache-Control "public, immutable";
        include snippets/madmin-security-headers.conf;
    }

    # Core static assets: same URL across upgrades, so the browser must
    # revalidate (ETag, 304) or it keeps running the previous release's JS
    location /static {
        alias $INSTALL_DIR/current/frontend/assets;
        add_header Cache-Control "no-cache";
        include snippets/madmin-security-headers.conf;
    }

    # Uploaded files (logos, favicons, etc.)
    location /uploads {
        include snippets/madmin-proxy.conf;
    }

    # First-user bootstrap is for the installer only, which calls the backend
    # directly on its socket (the backend refuses proxied calls as well)
    location = /api/auth/init {
        return 404;
    }

    location /api/auth/token {
        limit_req zone=madmin_login burst=10 nodelay;
        limit_req_status 429;
        include snippets/madmin-proxy.conf;
    }

    # Configuration archives (restore, preview)
    location /api/backup/import {
        client_max_body_size 200m;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        include snippets/madmin-proxy.conf;
    }

    # FastAPI's docs pages use inline bootstrap scripts and load UI bundles
    # from CDNs. Scope this exception to docs; keep the global CSP strict.
    location ~ ^/api/(docs|redoc)$ {
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        include snippets/madmin-proxy.conf;

        add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdn.redoc.ly; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; img-src 'self' data: blob: https:; font-src 'self' data: https://fonts.gstatic.com; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'" always;
        add_header X-Frame-Options "DENY" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Referrer-Policy "no-referrer" always;
    }

    # API reverse proxy. Some calls take minutes (certbot, a backup
    # upload to the remote server): nginx's 60s default would cut them off
    location /api {
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        include snippets/madmin-proxy.conf;
    }

    # Login page
    location /login {
        try_files /login.html =404;
    }

    # SPA fallback
    location / {
        try_files \$uri \$uri/ /index.html;
    }
}
EOF

# The user `madmin` the backend runs as, its directories, its socket's
# directory and the upstream used above (madmin-prepare.service does the same
# before every start)
python3 $INSTALL_DIR/current/scripts/madmin-prepare

# Enable site
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/madmin.conf /etc/nginx/sites-enabled/

# Test and restart Nginx
nginx -t
systemctl restart nginx
systemctl enable nginx

log_success "Nginx configured."

# --- Step 6: Systemd service ---
log_info "Step 6/7: Configuring systemd service..."

# Units: shipped in the release (scripts/systemd/) so an update can change
# them; madmin-update installs the ones of the release it switches to
install -m 0644 "$INSTALL_DIR/current/scripts/systemd/"*.service "$INSTALL_DIR/current/scripts/systemd/"*.timer \
    /etc/systemd/system/
# Files for /etc shipped in the release (apt policy: never reboot by itself);
# updates install them the same way
if [ -d "$INSTALL_DIR/current/scripts/etc" ]; then
    (cd "$INSTALL_DIR/current/scripts/etc" && find . -type f | while read -r f; do
        install -D -m 0644 "$f" "/etc/${f#./}"; done)
fi

# Boot entry chosen by grub-set-default/grub-reboot instead of always the
# first one: a new kernel can then be booted once on trial, with the current
# one still the default (ROADMAP 9.1). Nothing changes until that is used.
# panic=10: a kernel that panics reboots by itself (into the default one)
# instead of hanging until someone opens the hypervisor console.
if command -v update-grub >/dev/null 2>&1 && [ -d /etc/default/grub.d ]; then
    cat > /etc/default/grub.d/99-madmin.cfg << 'GRUBEOF'
GRUB_DEFAULT=saved
GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT panic=10"
GRUBEOF
    update-grub >/dev/null 2>&1 || log_warning "update-grub failed: GRUB_DEFAULT=saved not applied"
fi

# Enable IP forwarding
log_info "Enabling IP forwarding..."
echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-madmin.conf
sysctl -p /etc/sysctl.d/99-madmin.conf

# Fail-closed firewall boot guard (madmin-firewall-boot.service, installed
# above): drops all inbound/forward traffic at boot (before the network is up)
# until madmin loads the real ruleset from the DB. Recovery if madmin never
# starts is via hypervisor console.
# madmin-update-recover.service finishes or undoes an update interrupted by a
# reboot before MADMIN starts. madmin-rescue.timer: every 5 minutes, when
# MADMIN is down or not connected, reports to the manager and runs the one
# action a superuser chose there (restart, rollback, install a signed release).

# Don't start yet — install module dependencies first
systemctl daemon-reload
systemctl enable madmind.service
systemctl enable madmin.service
systemctl enable madmin-firewall-boot.service
systemctl enable madmin-update-recover.service
systemctl enable --now madmin-rescue.timer
systemctl enable --now madmin-boot-check.timer

log_success "Systemd service configured."

# --- Step 7: Module dependencies (dynamic from manifest.json) ---
log_info "Step 7/7: Installing module dependencies..."

MODULE_COUNT=0
for manifest in $INSTALL_DIR/current/backend/modules/*/manifest.json; do
    [ -f "$manifest" ] || continue
    MODULE_COUNT=$((MODULE_COUNT + 1))

    MODULE_NAME=$(python3 -c "import json; print(json.load(open('$manifest'))['name'])" 2>/dev/null || echo "Unknown module")
    MODULE_ID=$(python3 -c "import json; print(json.load(open('$manifest'))['id'])" 2>/dev/null || echo "unknown")
    log_info "Module $MODULE_COUNT: $MODULE_NAME ($MODULE_ID)"

    # apt dependencies
    APT_DEPS=$(python3 -c "
import json
m = json.load(open('$manifest'))
deps = m.get('system_dependencies', {}).get('apt', [])
print(' '.join(deps))
" 2>/dev/null)

    if [ -n "$APT_DEPS" ]; then
        log_info "  Installing apt packages: $APT_DEPS"
        wait_for_apt
        if ! DEBIAN_FRONTEND=noninteractive apt-get install -y $APT_DEPS; then
            log_warning "  apt-get failed, retrying after waiting for lock..."
            wait_for_apt
            DEBIAN_FRONTEND=noninteractive apt-get install -y $APT_DEPS
        fi
    fi

    # pip dependencies: already in the release's venv (madmin-update bootstrap)

    log_success "  $MODULE_NAME — dependencies installed."
done

if [ $MODULE_COUNT -eq 0 ]; then
    log_warning "No modules found in $INSTALL_DIR/current/backend/modules/"
else
    log_success "$MODULE_COUNT modules detected, dependencies installed (modules disabled by default)."
fi

# --- Start service ---
# The backend's socket: root and nginx only (the installer talks to it directly)
BACKEND_SOCKET="/run/madmin/uvicorn.sock"
backend_curl() { curl --unix-socket "$BACKEND_SOCKET" "$@"; }

log_info "Starting MADMIN service..."
systemctl restart madmin.service 2>/dev/null || systemctl start madmin.service

# Wait for the backend to answer (startup creates the schema and loads the
# modules: a fixed sleep was sometimes too short, and every step below then failed)
log_info "Waiting for backend to start..."
BACKEND_READY="false"
for _ in $(seq 1 90); do
    if backend_curl -sf -o /dev/null http://localhost/api/health; then
        BACKEND_READY="true"
        break
    fi
    sleep 2
done
if [ "$BACKEND_READY" = "true" ]; then
    log_success "MADMIN service is up."
else
    log_error "MADMIN did not become ready in 180s. Check: journalctl -u madmin -e"
    exit 1
fi

INIT_OUT=$(mktemp)
PROV_OUT=$(mktemp)
trap 'rm -f "$INIT_OUT" "$PROV_OUT"; reenable_unattended_upgrades' EXIT

# Create the initial administrator user. /init answers only to direct
# calls on its socket (not through nginx), and only while no user exists.
log_info "Creating administrator user..."
INIT_BODY=$(python3 -c "import json,sys; print(json.dumps({'username':sys.argv[1],'password':sys.argv[2]}))" "$ADMIN_USERNAME" "$ADMIN_PASSWORD")
INIT_HTTP=$(backend_curl -s -o "$INIT_OUT" -w "%{http_code}" -X POST http://localhost/api/auth/init \
    -H "Content-Type: application/json" \
    -d "$INIT_BODY")
if [ "$INIT_HTTP" = "201" ]; then
    log_success "Administrator user created: $ADMIN_USERNAME"
else
    # The install must end with the account it was asked to create. A 409 means
    # a user already exists: someone created one before the installer did.
    log_error "Failed to create administrator user (HTTP $INIT_HTTP): $(cat "$INIT_OUT")"
    log_error "Do not use this instance: check the users in the database before exposing it."
    exit 1
fi

# Apply default firewall rules (generated dynamically from live interfaces:
# WAN = default route, LAN = other physical NICs). Names are NOT hardcoded.
log_info "Applying default firewall rules (dynamic interface detection)..."
LOGIN_BODY=$(python3 -c "import urllib.parse,sys; print(urllib.parse.urlencode({'username':sys.argv[1],'password':sys.argv[2],'grant_type':'password'}))" "$ADMIN_USERNAME" "$ADMIN_PASSWORD")
TOKEN_RESPONSE=$(backend_curl -s -X POST http://localhost/api/auth/token \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "$LOGIN_BODY")
JWT_TOKEN=$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('access_token',''))" "$TOKEN_RESPONSE")

if [ -n "$JWT_TOKEN" ]; then
    DEF_HTTP=$(backend_curl -s -o /dev/null -w "%{http_code}" -X POST \
        "http://localhost/api/firewall/apply-defaults" \
        -H "Authorization: Bearer $JWT_TOKEN")
    if [ "$DEF_HTTP" = "200" ]; then
        log_success "Default firewall rules applied."
    else
        log_warning "Default firewall rules failed (HTTP $DEF_HTTP). Apply them manually from the UI."
    fi
else
    log_warning "JWT unavailable. Firewall defaults skipped."
fi

# Managed LAN auto-provisioning (opt-in, used by automations such as madmin-manager).
# Binds DHCP + NAT to the LAN interface so VMs behind the router get connectivity
# right away. The interface IP is NOT set here: it is assigned externally by the
# WAN-managing software, and DHCP derives its subnet/gateway from that live IP.
if [ "$PROVISION_LAN" = "true" ]; then
    if [ -n "$JWT_TOKEN" ]; then
        log_info "Enabling managed LAN provisioning (interface + DHCP + NAT)..."
        # If an explicit interface list was given, send it as JSON body; the first
        # is the managed LAN (DHCP/NAT), all are locked read-only.
        if [ -n "$PROVISION_LAN_IFACES" ]; then
            PROV_BODY=$(python3 -c "import json,sys; print(json.dumps({'interfaces':[s for s in sys.argv[1].split(',') if s.strip()]}))" "$PROVISION_LAN_IFACES")
            PROV_HTTP=$(backend_curl -s -o "$PROV_OUT" -w "%{http_code}" -X POST \
                "http://localhost/api/provisioning/managed-lan/enable" \
                -H "Authorization: Bearer $JWT_TOKEN" \
                -H "Content-Type: application/json" \
                -d "$PROV_BODY")
        else
            PROV_HTTP=$(backend_curl -s -o "$PROV_OUT" -w "%{http_code}" -X POST \
                "http://localhost/api/provisioning/managed-lan/enable" \
                -H "Authorization: Bearer $JWT_TOKEN")
        fi
        if [ "$PROV_HTTP" = "200" ]; then
            # enabled=false means the required interface(s) were not found:
            # provisioning was skipped, as if --provision-lan had not been passed.
            PROV_ENABLED=$(python3 -c "import json,sys; print(str(json.load(open(sys.argv[1])).get('enabled', False)).lower())" "$PROV_OUT" 2>/dev/null)
            PROV_IFACE=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('interface') or '')" "$PROV_OUT" 2>/dev/null)
            PROV_LOCKED=$(python3 -c "import json,sys; print(', '.join(json.load(open(sys.argv[1])).get('locked_interfaces') or []))" "$PROV_OUT" 2>/dev/null)
            if [ "$PROV_ENABLED" = "true" ]; then
                log_success "Managed LAN configured: DHCP/NAT on '$PROV_IFACE', locked interfaces: $PROV_LOCKED."
            elif [ -n "$PROVISION_LAN_IFACES" ]; then
                log_warning "Managed LAN NOT configured: one or more specified interfaces ($PROVISION_LAN_IFACES) not found. DHCP/NAT not set up."
            else
                log_warning "Managed LAN NOT configured: no known LAN interface (eth1/ens19) found. DHCP/NAT not set up."
            fi
        else
            log_warning "Managed LAN provisioning failed (HTTP $PROV_HTTP): $(cat "$PROV_OUT")"
        fi
    else
        log_warning "JWT unavailable: managed LAN provisioning not enabled."
    fi
fi

# Force password change at first login (opt-in, used by automations).
# Done AFTER the firewall import: the admin already obtained a full token above,
# avoiding the chicken-and-egg with the "password_change_required" login gate.
if [ "$FORCE_PW_CHANGE" = "true" ]; then
    if [ -n "$JWT_TOKEN" ]; then
        log_info "Enabling forced password change at first login..."
        PW_HTTP=$(backend_curl -s -o /dev/null -w "%{http_code}" -X PATCH \
            "http://localhost/api/auth/users/$ADMIN_USERNAME" \
            -H "Authorization: Bearer $JWT_TOKEN" \
            -H "Content-Type: application/json" \
            -d '{"must_change_password": true}')
        if [ "$PW_HTTP" = "200" ]; then
            log_success "Forced password change enabled for $ADMIN_USERNAME."
        else
            log_warning "Could not enable forced password change (HTTP $PW_HTTP)."
        fi
    else
        log_warning "JWT unavailable: forced password change not enabled."
    fi
fi

# Enable WAN protection (default-route interface read-only, opt-in used by automations).
if [ "$PROTECT_WAN" = "true" ]; then
    if [ -n "$JWT_TOKEN" ]; then
        log_info "Enabling WAN protection (WAN editing read-only)..."
        WAN_HTTP=$(backend_curl -s -o /dev/null -w "%{http_code}" -X PATCH \
            "http://localhost/api/settings/system" \
            -H "Authorization: Bearer $JWT_TOKEN" \
            -H "Content-Type: application/json" \
            -d '{"wan_protection_enabled": true}')
        if [ "$WAN_HTTP" = "200" ]; then
            log_success "WAN protection enabled: WAN editing blocked."
        else
            log_warning "Could not enable WAN protection (HTTP $WAN_HTTP)."
        fi
    else
        log_warning "JWT unavailable: WAN protection not enabled."
    fi
fi

# The defaults and the managed LAN change access to the machine: as changes
# made with the admin's token they are loaded on trial (commit-confirm) and
# would be undone after FIREWALL_CONFIRM_TIMEOUT or at the next restart. The
# installer is the one who knows they are right: confirm them.
if [ -n "$JWT_TOKEN" ]; then
    CONFIRM_HTTP=$(backend_curl -s -o /dev/null -w "%{http_code}" -X POST \
        "http://localhost/api/firewall/commit/confirm" \
        -H "Authorization: Bearer $JWT_TOKEN")
    if [ "$CONFIRM_HTTP" != "200" ]; then
        log_warning "Firewall changes not confirmed (HTTP $CONFIRM_HTTP): confirm them from the banner in the UI within 2 minutes."
    fi
fi

# If LAN provisioning enabled the DHCP module, restart the service so the module's
# router is mounted cleanly (Kea runs regardless: madmind starts it).
if [ "$PROVISION_LAN" = "true" ]; then
    log_info "Restarting MADMIN to mount the DHCP module..."
    systemctl restart madmin.service
fi

# --- SSH port ---
# Last step on purpose: everything above is done even if this fails, and a
# failure puts the previous configuration back. Sessions already open survive
# the restart (ssh.service has KillMode=process, logged-in sessions live in
# their own scope) and the firewall keeps accepting them (ESTABLISHED).
SSH_DROPIN=/etc/ssh/sshd_config.d/10-madmin-port.conf
SSH_MAIN_CONF=/etc/ssh/sshd_config
SSH_PORT_RESULT="unchanged"   # changed | already | absent | busy | failed

# With socket activation /run/sshd exists only while ssh.service runs (nobody
# connected yet: console install), and without it `sshd -t`/`-T` fail with
# "Missing privilege separation directory" even on a valid configuration
ensure_sshd_rundir() {
    mkdir -p -m 0755 /run/sshd
}

sshd_ports() {
    ensure_sshd_rundir
    /usr/sbin/sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }' | sort -un | tr '\n' ' ' | sed 's/ $//'
}

port_listening() {
    ss -ltnH "sport = :$1" 2>/dev/null | grep -q .
}

# Ubuntu starts sshd from ssh.socket, whose listening ports are generated
# from sshd_config: restarting ssh.service alone keeps listening on the old port
# (LP: #2069041). Older layouts run ssh.service directly.
reload_sshd() {
    if systemctl is-enabled --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; then
        systemctl daemon-reload && timeout 60 systemctl restart ssh.socket
    else
        timeout 60 systemctl restart ssh.service
    fi
}

wait_listening() {
    for _ in $(seq 1 10); do
        port_listening "$1" && return 0
        sleep 1
    done
    return 1
}

configure_ssh_port() {
    local port=$MADMIN_SSH_PORT backup=""

    if [ ! -x /usr/sbin/sshd ]; then
        SSH_PORT_RESULT="absent"
        log_info "OpenSSH server not installed: nothing to move."
        return 0
    fi
    if [ "$(sshd_ports)" = "$port" ]; then
        SSH_PORT_RESULT="already"
        log_info "SSH already on port $port."
        return 0
    fi
    if port_listening "$port" && ! sshd_ports | grep -qw "$port"; then
        SSH_PORT_RESULT="busy"
        log_warning "Port $port is used by another service: SSH left on $(sshd_ports)."
        return 0
    fi

    # Port lines add up across sshd_config and its drop-ins: an active one in
    # the main file would keep 22 open next to the new port
    if grep -Eq '^[[:space:]]*Port[[:space:]]' "$SSH_MAIN_CONF"; then
        backup="$SSH_MAIN_CONF.madmin-bak"
        cp -p "$SSH_MAIN_CONF" "$backup"
        sed -i -E 's/^([[:space:]]*Port[[:space:]])/#\1/' "$SSH_MAIN_CONF"
    fi
    mkdir -p "$(dirname "$SSH_DROPIN")"
    printf '# Managed by MADMIN (setup-madmin.sh): SSH off 22, free for port forwarding\nPort %s\n' "$port" > "$SSH_DROPIN"
    chmod 644 "$SSH_DROPIN"

    ensure_sshd_rundir
    if /usr/sbin/sshd -t && reload_sshd && wait_listening "$port"; then
        SSH_PORT_RESULT="changed"
        log_success "SSH moved to port $port."
        local others
        others=$(sshd_ports | tr ' ' '\n' | grep -vx "$port" | tr '\n' ' ' | sed 's/ $//')
        if [ -n "$others" ]; then
            log_warning "sshd also listens on: $others (Port lines in another sshd_config.d file)."
        elif port_listening 22; then
            log_warning "Something still listens on port 22 (an ssh.socket override?): check 'ss -ltnp'."
        fi
        return 0
    fi

    log_error "Could not move SSH to port $port: previous configuration restored."
    rm -f "$SSH_DROPIN"
    [ -n "$backup" ] && mv -f "$backup" "$SSH_MAIN_CONF"
    reload_sshd || log_error "sshd restart failed: check 'systemctl status ssh' from the console."
    SSH_PORT_RESULT="failed"
    return 0
}

# MADMIN Manager enrollment (opt-in). Done from the CLI as root, never over HTTP:
# the private key is generated here; a token (immediate) pins the manager CA, the
# manager URL alone (--manager-url) makes a request to approve on the manager. A failure
# does not fail the install: it can be repeated with the same command.
MANAGER_RESULT="none"
if [ -n "$MANAGER_TOKEN_FILE" ] && [ -z "$MANAGER_TOKEN" ]; then
    if [ -r "$MANAGER_TOKEN_FILE" ]; then
        MANAGER_TOKEN="$(tr -d '[:space:]' < "$MANAGER_TOKEN_FILE")"
    else
        log_warning "Manager token file not readable: $MANAGER_TOKEN_FILE"
    fi
fi
if [ -n "$MANAGER_TOKEN" ]; then
    log_info "Enrolling this instance to the MADMIN Manager..."
    if (cd $INSTALL_DIR/current/backend && MADMIN_MANAGER_TOKEN="$MANAGER_TOKEN" $INSTALL_DIR/current/venv/bin/python -m core.manager enroll); then
        MANAGER_RESULT="enrolled"
        log_success "Instance enrolled to the MADMIN Manager."
        if [ -n "$MANAGER_RESTORE" ]; then
            if [ "$MANAGER_RESTORE" = "latest" ]; then RESTORE_ARGS="--latest"; else RESTORE_ARGS="--id $MANAGER_RESTORE"; fi
            log_info "Restoring the configuration from the manager's backup ($MANAGER_RESTORE)..."
            # The service may still be starting: the backups list needs the enrollment in place
            if (cd $INSTALL_DIR/current/backend && $INSTALL_DIR/current/venv/bin/python -m core.manager restore $RESTORE_ARGS --yes); then
                log_success "Configuration restored from the manager: MADMIN restarts."
            else
                log_warning "Restore from the manager failed. Retry with:"
                log_warning "  cd $INSTALL_DIR/current/backend && sudo $INSTALL_DIR/current/venv/bin/python -m core.manager restore $RESTORE_ARGS"
            fi
        fi
    else
        MANAGER_RESULT="failed"
        log_warning "Manager enrollment failed. Retry with:"
        log_warning "  cd $INSTALL_DIR/current/backend && sudo MADMIN_MANAGER_TOKEN='<token>' $INSTALL_DIR/current/venv/bin/python -m core.manager enroll"
    fi
    unset MANAGER_TOKEN MADMIN_MANAGER_TOKEN
elif [ -n "$MANAGER_URL" ]; then
    if [ -n "$MANAGER_RESTORE" ]; then
        log_warning "--manager-restore needs a token: after the approval run python -m core.manager restore --latest"
    fi
    log_info "Requesting enrollment to the MADMIN Manager (approval on the manager)..."
    if (cd $INSTALL_DIR/current/backend && MADMIN_MANAGER_URL="$MANAGER_URL" MADMIN_MANAGER_CA_SHA256="$MANAGER_CA_SHA256" \
            $INSTALL_DIR/current/venv/bin/python -m core.manager register); then
        MANAGER_RESULT="pending"
        log_success "Enrollment requested: approve it on the manager (Enrollment > In attesa)."
    else
        MANAGER_RESULT="failed"
        log_warning "Manager registration failed. Retry with:"
        log_warning "  cd $INSTALL_DIR/current/backend && sudo $INSTALL_DIR/current/venv/bin/python -m core.manager register --url $MANAGER_URL"
    fi
fi

log_info "Moving SSH to port $MADMIN_SSH_PORT..."
configure_ssh_port

# --- Completed ---
echo ""
log_success "=========================================="
log_success "   INSTALLATION COMPLETED!"
log_success "=========================================="
echo ""
echo "Dashboard: https://$PUBLIC_IP:7443"
echo ""
echo "Administrator credentials:"
echo "  Username: $ADMIN_USERNAME"
echo "  Password: (the one provided during installation)"
echo ""
echo "Database:"
echo "  Name:     $DB_NAME"
echo "  User:     $DB_USER"
echo "  Password: in $INSTALL_DIR/etc/madmin.env (root only)"
echo ""

# SSH: always spelled out, the port is not the one the operator connected on
if [ "$SSH_PORT_RESULT" != "absent" ]; then
    SSH_NOW="$(sshd_ports)"
    SSH_NOW="${SSH_NOW:-22}"
    echo "SSH:"
    case "$SSH_PORT_RESULT" in
        changed|already)
            echo "  Port: $MADMIN_SSH_PORT (no longer 22: port 22 stays free for port forwarding)" ;;
        busy)
            echo "  Port: $SSH_NOW (NOT moved: port $MADMIN_SSH_PORT is used by another service)" ;;
        *)
            echo "  Port: $SSH_NOW (NOT moved to $MADMIN_SSH_PORT: see the error above)" ;;
    esac
    echo ""
    log_warning "The MADMIN firewall does NOT accept new SSH connections: this session stays"
    log_warning "open, but once it is closed SSH answers only after you open the port from the"
    log_warning "dashboard (Firewall > Advanced > Filter > INPUT: ACCEPT tcp $SSH_NOW,"
    log_warning "above the final DROP rule). Otherwise the server is reachable only from its console."
    log_warning "On a cloud VM open the port in the provider's security group / firewall as well."
    echo "  Connect with: ssh -p ${SSH_NOW%% *} <user>@$PUBLIC_IP"
    echo ""
fi

# Auto-provisioning options actually enabled by flags
if [ "$FORCE_PW_CHANGE" = "true" ] || [ "$PROVISION_LAN" = "true" ] || [ "$PROTECT_WAN" = "true" ]; then
    echo "Auto-provisioning options enabled:"
    [ "$FORCE_PW_CHANGE" = "true" ] && echo "  - Forced password change at first login"
    [ "$PROVISION_LAN" = "true" ]  && echo "  - Managed LAN (interface + DHCP + NAT)"
    [ "$PROTECT_WAN" = "true" ]    && echo "  - WAN edit protection (WAN config read-only)"
    echo ""
fi

case "$MANAGER_RESULT" in
    enrolled) echo "MADMIN Manager: enrolled (status: cd $INSTALL_DIR/current/backend && sudo $INSTALL_DIR/current/venv/bin/python -m core.manager status)"; echo "" ;;
    pending)  echo "MADMIN Manager: waiting for approval on the manager (connects by itself once approved)"; echo "" ;;
    failed)   echo "MADMIN Manager: enrollment FAILED (see the warning above)"; echo "" ;;
esac

# Password reminder: only meaningful when a change is not already forced
if [ "$FORCE_PW_CHANGE" = "true" ]; then
    echo "NOTE: You will be required to change the admin password at first login."
else
    echo "NOTE: Remember to change the admin password after first login."
fi
echo ""
echo "Useful commands:"
echo "  Logs:     journalctl -u madmin -f"
echo "  Restart:  systemctl restart madmin"
echo "  Status:   systemctl status madmin"
echo ""
