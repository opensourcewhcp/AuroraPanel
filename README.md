<h1 align="center">AuroraPanel</h1>

<p align="center"><b>The control panel your Raspberry Pi deserves.</b><br>
Websites, email, VPN, backups, security and monitoring, all from one browser tab.<br>
Free, open source, MIT licensed.</p>

<p align="center">
  <a href="https://github.com/opensourcewhcp/AuroraPanel/releases"><img alt="Version 1.2.21" src="https://img.shields.io/badge/version-1.2.21-ff7a1a"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-green"></a>
  <img alt="Python 3.15" src="https://img.shields.io/badge/python-3.15-blue">
  <img alt="Runs on Raspberry Pi" src="https://img.shields.io/badge/runs%20on-Raspberry%20Pi-c51a4a">
  <img alt="Runs on Debian" src="https://img.shields.io/badge/runs%20on-Debian-a80030">
  <img alt="Runs on Ubuntu" src="https://img.shields.io/badge/runs%20on-Ubuntu-e95420">
  <img alt="Runs on Fedora" src="https://img.shields.io/badge/runs%20on-Fedora-294172">
  <img alt="Runs on GCP" src="https://img.shields.io/badge/runs%20on-GCP-4285f4">
  <a href="https://forums.raspberrypi.com/viewtopic.php?p=2388892"><img alt="Raspberry Pi Forums thread" src="https://img.shields.io/badge/community-Raspberry%20Pi%20Forums-555"></a>
</p>

<p align="center">
  <a href="https://aurora51.com"><img alt="The AuroraPanel dashboard: CPU, memory, temperature, disks and services of a Raspberry Pi 5 at a glance" src="docs/screenshots/dashboard.jpg" width="900"></a>
</p>

AuroraPanel is a lightweight web hosting control panel for **Raspberry Pi** and any
Debian, Ubuntu or Fedora server, laid out like cPanel. It runs comfortably on a Raspberry Pi 3 B+.

**[Website](https://aurora51.com)** · **[Documentation](docs/README.md)** · **[All features](docs/features.md)** · **[Forum thread](https://forums.raspberrypi.com/viewtopic.php?p=2388892)**

## New feature: AuroMail

Read, write and answer the mail of your server's own mailboxes right inside the panel. The Inbox shows
each person with the conversation next to it, or every email as a plain list, with Drafts, Sent, Spam
and Trash one click away. HTML mail opens in a locked frame where scripts never run.

<p align="center">
  <img alt="AuroMail in AuroraPanel: people on the left, the conversation with one of them as bubbles on the right, and an answer box underneath" src="docs/screenshots/auromail.png" width="900">
</p>

We keep improving the user interface and are targeting an LTS release. Please stay tuned!

## Install in one minute

```bash
git clone https://github.com/opensourcewhcp/AuroraPanel.git ~/AuroraPanel
cd ~/AuroraPanel
sudo bash install.sh
```

Open the address it prints (`https://<pi-ip>:8088`) and sign in with the `admin` password shown by the
installer. You choose your own password before anything else opens.

Works on Raspberry Pi OS Bookworm or newer, Debian, Ubuntu, Fedora Server and the Red Hat family. See
[supported systems and options](docs/installing.md).

## Why AuroraPanel

- **Everything in one place.** Sites, email, DNS, databases, VPN, firewall, backups and
  metrics live under one login, with one search box (`Ctrl+K`) that jumps to any tool.
- **Made for small hardware.** Pages load fast on a Pi 3, and the panel itself needs
  under 100 MB of RAM. Services such as Apache, PHP or MariaDB are installed
  only when a page needs them, with a progress bar.
- **Your own VPN in minutes.** WireGuard with QR codes, OpenVPN and IPsec/IKEv2, each
  with an end-to-end self-test and router instructions for home connections.
- **Mail that actually delivers.** Postfix, Dovecot, Rspamd and Roundcube in one click,
  with DKIM, SPF, DMARC and PTR checks, spam filters, mailing lists and webmail.
- **Safe by default.** HTTPS out of the box, two-factor login, fail2ban jails, a WAF
  with the OWASP Core Rule Set, per-site isolation and an activity log of every change.
- **Alerts where you already are.** Email, Telegram, Discord, Slack, ntfy or any webhook,
  including attack reports you can answer with Ban, Trust or Allow buttons.
- **Backups you can trust.** Scheduled, AES-256 encrypted backups to another disk, S3,
  Backblaze B2, SFTP, WebDAV or any rclone remote, plus a wizard to move in from cPanel.
- **One-click apps.** WordPress, Nextcloud, Joomla, Drupal, phpBB, MediaWiki, OpenCart,
  Moodle and more, with Docker apps for everything else.

## Run a whole fleet from one panel

<p align="center">
  <img alt="The Servers page: four Raspberry Pis side by side with CPU, memory, disk, services and waiting updates" src="docs/screenshots/servers.png" width="900">
</p>

See every machine running AuroraPanel on one screen, and act on it from there: restart a service, install
updates, open a root terminal, or ban an address on every server at once. Each link uses a token that you
limit (read only, fleet control, full admin or unlimited), and the limit is enforced on the server itself.
[How it works](docs/servers.md).

You can also manage **Amazon Web Services, Google Cloud and Microsoft Azure** from the same panel.
[Cloud Apps](docs/cloud-apps.md).

## Features

| Section | Highlights |
| ------- | ---------- |
| **System** | Live dashboard, services, processes, firewall, updates, alerts, user roles |
| **Network** | WireGuard, OpenVPN and IPsec servers, dynamic DNS, port checker, IP blocking |
| **Domains** | Apache, Nginx and Caddy sites, Let's Encrypt, DNS zone editor, redirects |
| **Email** | Full mail server, webmail, spam filters, mailing lists, delivery tracking, DNS checks |
| **Databases** | MariaDB and PostgreSQL, setup wizards, phpMyAdmin link |
| **Security** | Web application firewall, fail2ban, AutoSSL, site isolation, security report, two-factor login |
| **Files** | File manager, FTP, WebDAV, encrypted scheduled backups, Git, import from cPanel |
| **Metrics** | Visitors, errors, bandwidth, analytics without a tracking script, resource history |
| **Apps** | 40+ one-click web apps, WordPress Toolkit, Docker apps |
| **Advanced** | Browser terminal, cron wizard, virus scanner |

The [full feature list](docs/features.md) goes into detail.

## Screenshots

<p align="center">
  <img alt="App Installer: a Softaculous-style catalog of 40+ web apps (WordPress, Joomla, Drupal, Nextcloud, Moodle and more) with one-click setup" src="docs/screenshots/app-installer.jpg" width="900">
  <br><em>App Installer: pick an app, choose where it lives, and AuroraPanel downloads the latest release, creates the database and sets it up.</em>
</p>

<p align="center">
  <img alt="Docker: every container on the server in one place, with images, volumes and a one-click app catalog" src="docs/screenshots/docker.jpg" width="900">
  <br><em>Docker: start, pause, open a root shell, change ports or remove any container, with a one-click catalog (Home Assistant, Jellyfin, Vaultwarden, Pi-hole and more).</em>
</p>

<p align="center">
  <img alt="Google Drive: push and pull files between the server and your Drive, both ways" src="docs/screenshots/google-drive.jpg" width="900">
  <br><em>Google Drive: push and pull files between your Raspberry Pi (or any server) and your Drive, both ways. Copies never delete anything.</em>
</p>

## Updating

Open **Preferences → About & Updates → Check for updates** in the panel. It contacts aurora51.com only when
you click.

## Security

The panel runs as root so it can manage the server. Keep it on your local network or reach it through its
built-in VPN instead of opening its port to the internet. [How it protects itself](docs/security.md#how-the-panel-protects-itself).

Found a security problem? Please report it privately, as described in [SECURITY.md](SECURITY.md).

## Contributing

Bug reports, ideas and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), or share
feedback in the [Raspberry Pi Forums thread](https://forums.raspberrypi.com/viewtopic.php?p=2388892).

## License

AuroraPanel is released under the [MIT License](LICENSE). You're free to use,
modify and share it. It comes as-is, without warranty.

## Trademarks

cPanel is a registered trademark of cPanel, L.L.C. Raspberry Pi is a trademark of
Raspberry Pi Ltd. AuroraPanel is an independent project and is not affiliated with
or endorsed by either company. All other names are trademarks of their respective owners.

<p align="center">Made with love in San Francisco, CA ❤️</p>
