# Every feature

The full list, in the same order as the panel's own menu. For a short version see the [README](../README.md).

## System

Live dashboard (CPU, per-core load, temperature, throttling, memory, disks, uptime, and a **Problems** notice for any background job that failed), `systemd` services grouped by state, processes, `apt` packages, `ufw` firewall (with lock-out protection), Linux users. **Updates** (security fixes marked, one-click install, automatic security or full updates with an optional restart time). **Alerts** by email, Telegram, webhook (Discord, Slack, ntfy) or the **Slack app**: alerts and per-attacker reports with Ban / Trust / Allow-rule buttons that can always be undone, plus `/aurora` (works behind a home router; [Slack guide](slack.md)) for disk, memory, temperature, power, stopped services, expiring certificates, attack bursts, failed logins, failed backups, waiting updates and restarts. **Servers**: every AuroraPanel you run on one page, with pinned certificates and ban-everywhere. **Panel Users** with roles: administrator, read-only viewer and website manager.

## Network

VPN servers: **WireGuard** (QR codes), **OpenVPN** (per-user logins: certificate + password, password only or certificate only) and **IPsec/IKEv2** (native on iPhone/Mac/Windows), each with an end-to-end self-test. **UltraSonic VPN** for networks that block VPNs: a tunnel whose packets look like a WebRTC video call, with one login per device, a single-file Python client (SOCKS5 proxy) and a note on every option about what Deep Packet Inspection can still see. Dynamic DNS (DuckDNS, No-IP, Dynu, deSEC, Cloudflare, FreeDNS, custom). Port Checker (outside probe, double-NAT/CGNAT detection, router instructions, UPnP). Network Monitor (who tried to connect). IP Blocker & Trust (ban IPs/ranges with expiry, trusted list). Fail2ban. Interfaces & Wi-Fi with confirm-or-revert.

## Databases

MariaDB and PostgreSQL databases and users, wizards, phpMyAdmin link. Export a database as a `.sql.gz` download and import a `.sql`, `.sql.gz` or `.zip` (from phpMyAdmin or cPanel) in one click.

## Domains

Apache virtual hosts (Force HTTPS, Let's Encrypt), folder sites at `http://<pi-ip>/<name>` (no domain needed), redirects, a bare IP address that never shows one of your domains (it answers 404 unless you turn on a built-in site), BIND zone editor, DNS setup for domains whose DNS lives elsewhere (the panel names the provider, lists the exact records to add, checks them at the domain's nameservers, and with a Cloudflare API token adds them itself), cPanel-style Dynamic DNS hosts (`home.example.com` follows a changing IP via a secret update URL or the DynDNS2 protocol most routers speak).

## Email

A full mail server in one click (Postfix, Dovecot, Rspamd, Redis): email accounts with quotas and sign-in / receive / send restrictions, forwarders and domain forwarders (with a “where does this go?” trace), default address (catch-all), email routing (local / backup / remote MX), autoresponders (schedule, HTML, %subject%/%from% tags), mailing lists (members-only, announcements, DMARC-safe), per-account and global filters (Sieve), spam filters (thresholds, Junk folder, auto-delete, allow/block lists, greylisting), track delivery (every message, spam score, reason), deliverability checks with one-click DNS records (MX, SPF, DKIM, DMARC, PTR), DKIM signing, address importer (CSV), TLS (Let's Encrypt), mail queue, disk usage, AuroMail (read and answer mail inside the panel, as conversations or a list, with HTML mail in a locked frame), webmail (Roundcube), calendars & contacts with sharing (CalDAV/CardDAV), and one-tap iPhone/Mac setup profiles.

## Security

fail2ban jails (SSH, panel, OpenVPN, FTP, Apache, Nginx, MariaDB, port scans, repeat offenders), SSH keys, SSL/TLS, **AutoSSL** (Let's Encrypt for every site and the mail host, wildcards through the built-in DNS), **Site Isolation** (each site as its own user with its own PHP-FPM pool), **Activity Log** (who changed what, from where), an IP card for any address (owner, what it did here, ban / trust / report abuse), InstaWAFF (ModSecurity + OWASP Core Rule Set: blocking or detect-only, rule levels, app exclusions, trusted IPs, per-site off switch, recent attacks with one-click “allow this rule” and ban), hotlink protection, API tokens, TOTP two-factor login, panel HTTPS. **Security Report**: what an outside vulnerability scanner checks (web headers and CSP, TLS, open ports and exposed services, SSH, FTP, DNS, DMARC / SPF / DKIM), with Nmap, testssl.sh and ssh-audit in one click, one-click fixes, accepted findings and a score trend. **DMARC** settings per domain with a wizard.

## Metrics

Visitors (every request, searchable, sortable, column picker, bot filter, live mode, CSV export, ban an IP in one click), Errors from Apache, PHP, mail, database, DNS and the system, sorted into categories with repeats grouped and a hint for each, Bandwidth (HTTP, IMAP, POP3, SMTP, FTP and all interface traffic; 24 h / week / year, per site per month), Raw Access (download logs as-is or gzipped, retention), Analytics (AWStats-style: visitors, visits, pages, referrers, search engines, browsers, devices, 404s, robots, with no tracking script) and Resource Usage (CPU, memory, disk I/O, network, load, temperature, out-of-memory and under-voltage events, kept for a year).

## Files

File manager (upload, edit, zip, recycle bin, 1 to 4 windows with drag and drop between them, every drive as a tile, a clickable path line, a player for video, music and pictures, a PDF viewer, view / edit / preview of text and HTML files), Images (thumbnails, resize, WebP), Directory Privacy (password-protected folders), Disk & Inodes usage (every drive, sizes fill in as they are measured), **Disk Manager** (mount, unmount, eject, rename, scan and repair, format as ext4 / exFAT / FAT32 / NTFS / Btrfs / XFS, create, delete and grow partitions, erase a drive, mount at every start; the system disk is protected), Web Disk (WebDAV), FTP accounts (locked to a folder; full / read-only / upload-only), Backups (folders, single databases, upload & import `.sql` dumps, categories, live progress bars, several restores at once) + Backup Wizard (files and databases, selective restore), **Scheduled Backups** (hourly to monthly, AES-256 encrypted, to another disk, S3/R2/Wasabi, Backblaze B2, SFTP, WebDAV or any rclone remote, with retention), **Move from cPanel** (import a full cPanel backup: sites, databases and mailboxes keeping their passwords, mail, forwarders, DNS zones), Git Version Control (clone, pull, deploy, deploy keys).

## Cloud Apps

Manage **Amazon Web Services**, **Google Cloud** and **Microsoft Azure** from the Pi through their official command-line tools (installed in one click): virtual servers (list, start, stop), storage (browse, push and pull files), databases, Kubernetes, functions, containers and analytics side by side, plus each provider's free options. **Google Drive**: connect with a Google sign-in, then push and pull files between the Pi and your Drive (copies never delete anything). See the [Cloud Apps guide](cloud-apps.md).

## Advanced

Browser terminal, cron wizard, `.htaccess` tools, ClamAV virus scanner (scans keep running in the background, every report is kept, infected files go to quarantine and can be put back or deleted), DNS tracing.

## Software

One-click Apache / Nginx / Lighttpd / Caddy / PHP-FPM / MariaDB / vsftpd, each with a settings page, config editor (validated, auto-rollback) and logs; PHP settings and extensions; App Manager. Apache is kept connected to PHP by the panel itself, and PHP files are refused rather than shown as text when nothing can run them.

## App Installer

Softaculous-style catalog of 40+ web apps in 18 categories (WordPress, Joomla, Drupal, phpBB, MediaWiki, Nextcloud, Moodle, OpenCart, Roundcube, Matomo, Laravel, Symfony…). Pick an app, choose Local / IP / domain / subdomain / existing site / any folder, and it downloads the latest release (checksum-verified where published), creates the database and, for apps with a command-line installer, sets up the admin account too, with a live progress bar. **WordPress Toolkit**: updates, hacked-file scan against wordpress.org checksums, hardening, auto-updates, maintenance mode and private staging copies. **Docker Apps**: Home Assistant, Jellyfin, Vaultwarden, Uptime Kuma, Pi-hole, Gitea, n8n and more, private by default behind an HTTPS web address.

## Accounts and permissions

The installer creates the owner account `admin` with a random password and prints it; the first
sign-in asks you to choose your own before anything else opens, so a fresh panel can never be claimed
by whoever finds it first (lost it? `sudo bash install.sh --reset-password`). Passwords are
PBKDF2-hashed, sessions are signed 8-hour cookies, TOTP 2FA is optional. More people can be added as administrators, read-only viewers
or website managers who only see their own sites. The panel can be installed as an app from the
browser (with a trusted certificate). Most system actions require the panel to run as **root** (the systemd
unit does); features degrade gracefully where a tool (`ufw`, `systemctl`) is
absent.
