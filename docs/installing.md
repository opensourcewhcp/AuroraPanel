# Installing and configuring

For the short version and the first sign-in see [Getting started](getting-started.md).

## Supported systems

Works on any Raspberry Pi running Raspberry Pi OS Bookworm or newer, and on any
Ubuntu or Debian server or VPS with systemd, under any user name. On 64-bit systems the installer gives the panel its own
Python 3.15 in `/opt/aurora` and leaves the system's Python alone. On 32-bit systems, or if it can't download it, the panel
uses the system's Python 3.11 or newer.

**Email** installs on all of them. Where Dovecot publishes its own packages (Debian 12 and 13, Ubuntu 24.04 and 26.04, on
x86_64) the panel adds Dovecot's repository and installs the newest release. Everywhere else, a Raspberry Pi and Ubuntu
22.04 included, it uses the system's own Dovecot, 2.3 or 2.4.

**Fedora Server** (tested on Fedora 45 with SELinux enforcing and firewalld): the panel, websites, PHP, MariaDB,
PostgreSQL, WordPress, the WAF, DNS, FTP, Docker, fail2ban, WireGuard and email work. Fedora has no Rspamd package, so
email uses SpamAssassin for spam filtering and OpenDKIM for signing, and greylisting isn't available. Only one PHP
version can be installed at a time.

**Red Hat family** (RHEL, AlmaLinux, Rocky Linux and CentOS Stream, versions 9 and 10): works the same way as Fedora.
The installer turns on EPEL and CRB. Docker comes from
Docker's repository and the newest Dovecot from Dovecot's, added when you install them. Dovecot only publishes x86_64 packages, so on other
processors email uses the system's own Dovecot 2.3 (not tried on these systems yet). Version 10 has no packages for ModSecurity on Nginx, Azure CLI or ddclient, and gets the OWASP Core
Rule Set from its GitHub release. PHP is the system's default: 8.0 on version 9, 8.3 on version 10. Tested in containers on
AlmaLinux 9 and 10 and Rocky Linux 9, so SELinux and firewalld haven't been tried on these systems yet, and neither has RHEL itself.

**openSUSE** (Leap 15.6 and Tumbleweed, a first step): the panel installs, and Apache, Nginx and Caddy install from the
Domains page and from System Applications through zypper. Websites on all three were tested in containers, and so
were the Packages and Updates pages. Updates there doesn't tell security updates apart or set up automatic updates yet, and
email, the WAF, DNS, VPN, Docker and the App Installer haven't been tried there, so expect gaps. SUSE Linux Enterprise is detected the same way but hasn't been tried either.

**Nginx and Caddy websites**: the Domains page lists the websites of every web server under its own label, and Nginx
Websites and Caddy Websites create and run PHP, static and reverse proxy sites. Nginx sites can get Let's Encrypt
certificates and WordPress; Caddy gets certificates on its own. The rest of the App Installer works with Apache. Nginx has its own WAF (ModSecurity 3 and the
OWASP Core Rule Set), switched on from that page. Caddy, Lighttpd and Docker apps get the same WAF by listening on 127.0.0.1
behind a reverse proxy site. They have no WAF built in here.
A fresh server doesn't need anything else first: pages that need Apache, PHP,
MariaDB, an FTP server and so on offer to install them in one click, with a
progress bar.

## Install

```bash
git clone https://github.com/opensourcewhcp/AuroraPanel.git ~/AuroraPanel
cd ~/AuroraPanel
sudo bash install.sh
```

The installer asks which port to use (default `8088`), installs the needed
packages, creates `.venv`, and sets up an `aurorapanel` systemd service that
starts on boot. It then prints the URLs to open, e.g. `https://<pi-ip>:8088`.

New installs use HTTPS with a self-signed certificate, so your login is never
sent in the clear. Your browser warns once ("Not private"): choose Advanced →
Proceed. Switch to a Let's Encrypt certificate or back to plain HTTP under
Security → Panel HTTPS, or install with `--no-https`.

| Command | What it does |
| ------- | ------------ |
| `sudo bash install.sh` | Interactive install (prompts for port) |
| `sudo bash install.sh --port 9000` | Non-interactive install on port 9000 |
| `sudo bash install.sh --no-https` | New install on plain HTTP instead of HTTPS |
| `sudo bash install.sh` (again) | Change the port / repair; keeps your admin account |
| `sudo bash install.sh --reset-password` | Lost the admin password: print a new one-time password |
| `sudo bash install.sh --uninstall` | Remove AuroraPanel completely (asks first; add `--yes` to skip the question) |

If `ufw` is active, the chosen port is allowed automatically. The panel runs as
**root** so it can control services and read privileged files.

## Configuration

Environment variables (set them before launch or in the systemd unit):

| Var | Default | Meaning |
| --- | ------- | ------- |
| `HOST` | `0.0.0.0` (Linux) / `127.0.0.1` (Win) | Bind address |
| `PORT` | `8088` | Bind port |
| `AURORA_USER` | user who ran `install.sh` | The Pi's regular login (default home, protected from deletion) |
| `AURORA_FILE_ROOT` | not set (whole Pi; opens in the web root) | Confine the File Manager to this one folder |

Credentials are stored in `aurora_config.json` (git-ignored). Delete that file
to re-run first-time setup.
