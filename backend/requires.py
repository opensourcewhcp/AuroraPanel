"""Software a panel page needs, and a one-click install for it.

A Raspberry Pi set up for AuroraPanel usually already has Apache, PHP and MariaDB;
a fresh Ubuntu/Debian server has none of them. Pages ask status(ids) which of
their components are missing and offer install(id), a background job whose
apt progress drives an orange bar in the browser.

Only ids from COMPONENTS are accepted; package names never come from the client.
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
from pathlib import Path

from . import distro
from . import jobs, sysapps

PATH = distro.PATH
PHP_PKGS = ["libapache2-mod-php", "php-cli", "php-mysql", "php-curl", "php-gd", "php-mbstring",
            "php-xml", "php-zip", "php-intl", "php-bcmath"]


class RequiresError(RuntimeError):
    pass


def _run(argv: list[str], timeout: int = 120, env: dict | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              env={**os.environ, "PATH": PATH, "DEBIAN_FRONTEND": "noninteractive", **(env or {})})
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(argv, 1, "", str(e))


def _have(*pkgs: str) -> bool:
    st = sysapps._dpkg_status(list(pkgs))
    return all(st.get(p) for p in pkgs)


def _apache_php() -> bool:
    """PHP for Apache: mod_php, or PHP-FPM that Apache is really connected to. PHP-FPM that is only installed
    does not count: Apache would hand out PHP files as text."""
    from . import phpserve
    if phpserve.supported():
        return phpserve.runs()
    return any(Path("/etc/apache2/mods-enabled").glob("php*.load")) or bool(list(Path("/usr/sbin").glob("php-fpm*")))


def _ufw_allow(*ports: str) -> list[str]:
    """Open ports in ufw when it's active, so a new server is reachable from outside."""
    from . import firewall
    opened = firewall.open_ports(*ports)
    if opened:
        return [f"• Firewall (firewalld): allowed {', '.join(opened)}"]
    ufw = shutil.which("ufw", path=PATH)
    if not ufw or "Status: active" not in _run([ufw, "status"]).stdout:
        return []
    for p in ports:
        _run([ufw, "allow", p])
    return [f"• Firewall (ufw): allowed {', '.join(ports)}"]


def _enable(*units: str) -> list[str]:
    out = []
    for u in units:
        r = _run(["systemctl", "enable", "--now", u], 180)
        out.append(f"• Started {u}" if r.returncode == 0 else f"! Couldn't start {u}: {(r.stderr or r.stdout).strip()[-300:]}")
    return out


PHP_NOJIT = ("; Written by AuroraPanel. PHP's regex JIT can't get executable memory under Apache on some systems\n"
             "; (\"Allocation of JIT memory failed\" in the error log); without it regexes work the same, slightly slower.\n"
             "pcre.jit=0\n")


def php_no_jit() -> bool:
    """Turn PHP's PCRE JIT off for Apache's PHP when it fails there (Ubuntu 26.04 + PHP 8.5 does)."""
    changed = False
    for d in Path("/etc/php").glob("*/apache2/conf.d"):
        f = d / "99-aurora-pcre.ini"
        if not f.exists() or f.read_text() != PHP_NOJIT:
            f.write_text(PHP_NOJIT)
            changed = True
    if changed and _run(["apache2ctl", "configtest"]).returncode == 0:
        _run(["systemctl", "reload", "apache2"])
    return changed


def _apache_can_start() -> tuple[bool, str]:
    """Apache installed onto a port another web server holds can't start, and its package is left half set up."""
    other = None if _have("apache2") else sysapps._running_web_server("apache")
    if not other:
        return True, ""
    name = sysapps.CATALOG[other]["name"]
    return False, (f"{name} is running on port {sysapps._http_port('apache')}, so Apache can't start there. Add Apache under System Applications: "
                   f"there you choose between stopping {name} and giving Apache a port of its own.")


def _post_apache() -> list[str]:
    out = []
    mods = ["rewrite", "headers", "expires", "ssl", "deflate"]
    r = _run(["a2enmod", "-q", *mods])
    out.append(f"• Apache modules on: {', '.join(mods)}" if r.returncode == 0 else f"! a2enmod: {r.stderr.strip()[-300:]}")
    web = Path("/var/www/html")
    web.mkdir(parents=True, exist_ok=True)
    _run(["chown", "www-data:www-data", str(web)])
    out += _enable("apache2")
    _run(["systemctl", "restart", "apache2"])
    out += _ufw_allow("80/tcp", "443/tcp")
    try:
        from . import catchall
        if catchall.ensure_not_found():
            out.append("• Websites show the panel's Page Not Found page for addresses that aren't there")
    except Exception as quiet_exc:   # a nicety: never a reason for the install to fail
        from . import problems
        problems.quiet(quiet_exc)
    return out


def _post_web() -> list[str]:
    php_no_jit()
    from . import phpserve
    lines = phpserve.repair_quietly()
    _run(["systemctl", "restart", "apache2"])
    return [*lines, "• PHP is ready for websites"]


def _mail():
    from . import mail
    return mail


def _waf():
    from . import waf
    return waf


def _waf_setup() -> list[str]:
    try:
        return _waf().setup()
    except _waf().WafError as e:
        return [f"! {e}"]


def _docker():
    from . import dockerapps
    return dockerapps


def _candidate(pkg: str) -> bool:
    """Is pkg available from this system's apt sources?"""
    out = _run(["apt-cache", "policy", pkg], 60).stdout
    return bool(re.search(r"Candidate:\s*(?!\(none\))\S", out))


def _pkgs(c: dict) -> list[str]:
    return c["pkgs"]() if callable(c["pkgs"]) else c["pkgs"]


def _gcloud_env() -> dict:
    """Asked at install time: _gcloud_repo may have just added the Python this names."""
    return {"CLOUDSDK_PYTHON": distro.system_python()}


def _collect(fn) -> list[str]:
    lines: list[str] = []
    fn(lines.append)
    return lines


def _preseed(*lines: str) -> list[str]:
    """Answer a package's install questions ahead of time (apt runs non-interactively)."""
    subprocess.run(["debconf-set-selections"], input="\n".join(lines) + "\n", text=True, capture_output=True,
                   timeout=60, env={**os.environ, "PATH": PATH})
    return []


def _bind_defaults() -> list[str]:
    from . import dnszones
    try:
        r = dnszones.apply_options()
    except dnszones.ZoneError as e:
        return [f"! {e}"]
    return ["• DNS server: lookups only for this machine, its local network and VPN; secondary DNS detected from NS records"
            + (f" ({', '.join(r['allowed'])})" if r.get("allowed") else "")]


def _bind_zones() -> list[str]:
    from . import dnszones
    return dnszones.publish_saved()


GCLOUD_KEYRING = Path("/usr/share/keyrings/cloud.google.gpg")
GCLOUD_LIST = Path("/etc/apt/sources.list.d/google-cloud-sdk.list")


def _gcloud_repo() -> list[str]:
    """Google ships the Google Cloud CLI from its own apt repository (Debian has no package)."""
    if distro.is_dnf():
        repo = Path("/etc/yum.repos.d/google-cloud-sdk.repo")
        if not repo.exists():
            repo.write_text("[google-cloud-cli]\nname=Google Cloud CLI\n"
                            f"baseurl=https://packages.cloud.google.com/yum/repos/cloud-sdk-el{distro.el_major() or 9}-{os.uname().machine}\n"
                            "enabled=1\ngpgcheck=1\nrepo_gpgcheck=0\n"
                            "gpgkey=https://packages.cloud.google.com/yum/doc/rpm-package-key.gpg\n")
        # The CLI needs Python 3.10 or newer, and RHEL 9's python3 stays at 3.9. The panel's own Python is too new for it.
        if distro.el_major() == 9 and not os.path.exists("/usr/bin/python3.12"):
            r = _run(["dnf", "install", "-y", "-q", "python3.12"], 600)
            if r.returncode != 0:
                raise RequiresError("Could not install Python 3.12 for the Google Cloud CLI: " + (r.stderr or "")[-200:])
        return ["• Added Google's package source for the Google Cloud CLI"]
    if GCLOUD_LIST.exists() and GCLOUD_KEYRING.exists():
        return []
    key = _run(["curl", "-fsSL", "--max-time", "60", "https://packages.cloud.google.com/apt/doc/apt-key.gpg"], 90)
    if key.returncode != 0 or "BEGIN PGP" not in key.stdout:
        raise RequiresError("Could not download Google's package signing key: " + (key.stderr or "no answer")[-200:])
    r = subprocess.run(["gpg", "--dearmor", "--yes", "-o", str(GCLOUD_KEYRING)], input=key.stdout, text=True,
                       capture_output=True, timeout=60, env={**os.environ, "PATH": PATH})
    if r.returncode != 0:
        raise RequiresError("Could not save Google's package signing key: " + r.stderr[-200:])
    GCLOUD_LIST.write_text(f"deb [signed-by={GCLOUD_KEYRING}] https://packages.cloud.google.com/apt cloud-sdk main\n")
    return ["• Added Google's package source for the Google Cloud CLI"]


def rclone_version() -> tuple[int, ...]:
    """(1, 60, 1) for "rclone v1.60.1-DEV", () when rclone is missing or doesn't answer."""
    if not shutil.which("rclone", path=PATH):
        return ()
    m = re.search(r"rclone v(\d+)\.(\d+)\.(\d+)", _run(["rclone", "version"], 30).stdout or "")
    return tuple(int(x) for x in m.groups()) if m else ()


def _post_certbot() -> list[str]:
    return _enable("certbot.timer")


COMPONENTS: dict[str, dict] = {
    # Websites, domains, redirects, SSL and stats need only the web server; PHP only for PHP pages
    # (App Installer, WordPress, PHP settings) — a static site never needs it.
    "apache": {
        "name": "Apache", "icon": "globe", "size": "about 10 MB",
        "desc": "The web server your websites, domains, redirects and certificates run on.",
        "pkgs": ["apache2"],
        "precheck": _apache_can_start,
        "check": lambda: _have("apache2"),
        "post": _post_apache,
    },
    "web": {
        "name": "Apache + PHP", "icon": "globe", "size": "about 35 MB",
        "desc": "PHP for your websites — needed by WordPress, the App Installer and most web apps (not for plain HTML sites).",
        "pkgs": [*PHP_PKGS, "unzip"],
        "needs": ["apache"],
        "check": lambda: _have("apache2") and _apache_php(),
        "post": _post_web,
    },
    "mariadb": {
        "name": "MariaDB", "icon": "database", "size": "about 40 MB",
        "desc": "MySQL-compatible database server for WordPress and most PHP apps.",
        "pkgs": ["mariadb-server", "mariadb-client"],
        "check": lambda: _have("mariadb-server") or _have("mysql-server"),
        "post": lambda: _enable("mariadb"),
    },
    "postgresql": {
        "name": "PostgreSQL", "icon": "database", "size": "about 50 MB",
        "desc": "Advanced SQL database used by Django, Rails, Nextcloud and many Python apps.",
        "pkgs": ["postgresql"],
        "check": lambda: bool(sysapps._pg_server_pkgs()),
        "post": lambda: _enable("postgresql"),
    },
    "ftp": {
        "name": "FTP server (vsftpd)", "icon": "folder", "size": "about 1 MB",
        "desc": "Lets you upload site files with FileZilla or any FTP client.",
        "pkgs": ["vsftpd"],
        "check": lambda: _have("vsftpd"),
        "post": lambda: _enable("vsftpd") + _ufw_allow("21/tcp", "40000:40100/tcp"),
    },
    "bind9": {
        "name": "BIND9 DNS server", "icon": "dns", "size": "about 5 MB",
        "desc": "Answers DNS for your own domains, so the Zone Editor's records go live.",
        "pkgs": ["bind9", "bind9-utils", "bind9-dnsutils"],  # dnsutils: dig, to see which nameservers a domain really uses
        "check": lambda: _have("bind9"),
        "post": lambda: _enable("named") + _ufw_allow("53") + _bind_defaults() + _bind_zones(),
    },
    "certbot": {
        "name": "Certbot (Let's Encrypt)", "icon": "lock", "size": "about 10 MB",
        "desc": "Free HTTPS certificates for your domains, renewed automatically.",
        "pkgs": ["certbot", "python3-certbot-apache"],
        "needs": ["apache"],
        "check": lambda: _have("certbot"),
        "post": _post_certbot,
    },
    "git": {
        "name": "Git", "icon": "git", "size": "about 10 MB",
        "desc": "Clone, pull and deploy repositories into your sites.",
        "pkgs": ["git"],
        "check": lambda: shutil.which("git", path=PATH) is not None,
    },
    "cron": {
        "name": "Cron", "icon": "cron", "size": "under 1 MB",
        "desc": "Runs scheduled jobs (backups, scripts, app tasks) at the times you choose.",
        "pkgs": ["cron"],
        "check": lambda: shutil.which("crontab", path=PATH) is not None,
        "post": lambda: _enable("cron"),
    },
    "clamav": {
        "name": "ClamAV antivirus", "icon": "virus", "size": "about 60 MB plus its virus database",
        "desc": "Scans your files and uploads for malware.",
        "pkgs": ["clamav"],
        "check": lambda: shutil.which("clamscan", path=PATH) is not None,
    },
    "modsecurity": {
        "name": "InstaWAFF firewall", "icon": "shield", "size": "about 6 MB",
        "desc": "ModSecurity with the OWASP Core Rule Set: blocks SQL injection, XSS, path traversal, scanners and other web attacks before they reach your sites.",
        "pkgs": ["libapache2-mod-security2", "modsecurity-crs"],
        "needs": ["apache"],
        "check": lambda: _waf().installed(),
        "post": lambda: _waf_setup(),
    },
    "ddclient": {
        "name": "ddclient", "icon": "refresh", "size": "about 1 MB",
        "desc": "Keeps a dynamic DNS name pointed at this server's changing IP.",
        "pkgs": ["ddclient"],
        "check": lambda: _have("ddclient"),
    },
    # Scanners the Security Report uses when present (it runs its built-in checks without them).
    "nmap": {
        "name": "Nmap", "icon": "network", "size": "about 25 MB",
        "desc": "Port scanner: the Security Report shows the product and version every open port announces, as an outside scan sees them.",
        "pkgs": ["nmap"],
        "check": lambda: shutil.which("nmap", path=PATH) is not None,
    },
    "testssl": {
        "name": "testssl.sh", "icon": "lock", "size": "about 5 MB",
        "desc": "Deep TLS scan for the Security Report: every protocol and cipher, and known attacks (Heartbleed, ROBOT, LUCKY13, SWEET32 …) on each HTTPS and mail port.",
        "pkgs": ["testssl.sh"],
        "check": lambda: shutil.which("testssl", path=PATH) is not None or shutil.which("testssl.sh", path=PATH) is not None,
    },
    "sshaudit": {
        "name": "ssh-audit", "icon": "key", "size": "under 1 MB",
        "desc": "SSH audit for the Security Report: rates every key exchange, host key, cipher and MAC, and lists known OpenSSH weaknesses.",
        "pkgs": ["ssh-audit"],
        "check": lambda: shutil.which("ssh-audit", path=PATH) is not None,
    },
    "ufw": {
        "name": "Firewall (ufw)", "icon": "firewall", "size": "about 1 MB",
        "desc": "A simple firewall: choose which ports the outside world may reach. Installing it doesn't turn it on.",
        "pkgs": ["ufw"],
        "check": lambda: shutil.which("ufw", path=PATH) is not None or shutil.which("firewall-cmd", path=PATH) is not None,
    },
    "fail2ban": {
        "name": "Fail2ban", "icon": "trap", "size": "about 2 MB",
        "desc": "Bans addresses that keep guessing passwords for SSH, this panel, FTP and web logins.",
        "pkgs": ["fail2ban", "nftables"],
        "check": lambda: _have("fail2ban"),
        "post": lambda: _enable("fail2ban"),
    },
    "mail": {
        "name": "Mail server", "icon": "mail", "size": "about 60 MB",
        "desc": ("Postfix (sending & receiving), Dovecot (IMAP/POP3, quotas, filters), SpamAssassin (spam filtering) and OpenDKIM (DKIM signing)."
                 if distro.is_dnf() else "Postfix (sending & receiving), Dovecot (IMAP/POP3, quotas, filters) and Rspamd (spam filtering, DKIM signing)."),
        "pkgs": ["postfix", "postfix-pcre", "dovecot-core", "dovecot-imapd", "dovecot-pop3d", "dovecot-lmtpd", "dovecot-sieve", "dovecot-managesieved",
                 *(["opendkim", "spamassassin", "spamass-milter-postfix"] if distro.is_dnf() else ["rspamd", "redis-server"]), "openssl"],
        "check": lambda: _mail().installed() and _mail().configured(),
        "pre": lambda: _preseed("postfix postfix/main_mailer_type select Internet Site",
                                f"postfix postfix/mailname string {socket.getfqdn() or socket.gethostname()}") + _mail().dovecot_repo_add(),
        # Dovecot's own packages are preferred; when they don't install, the system's own are used instead.
        "fallback": lambda: _mail().dovecot_repo_remove(),
        "post": lambda: _collect(_mail().setup),
    },
    "webmail": {
        "name": "Webmail (Roundcube)", "icon": "mail", "size": "about 25 MB",
        "desc": "Read and send mail in the browser at /webmail — the modern Elastic look, works on phones.",
        "pkgs": ["roundcube", "roundcube-sqlite3", "roundcube-plugins"],
        "needs": ["web", "mail"],
        "check": lambda: _mail().webmail_installed(),
        "pre": lambda: _preseed("roundcube-core roundcube/dbconfig-install boolean true",
                                "roundcube-core roundcube/database-type select sqlite3",
                                "roundcube-core roundcube/reconfigure-webserver multiselect",
                                "roundcube-core roundcube/restart-webserver boolean false"),
        "post": lambda: _mail().setup_webmail(),
    },
    "dav": {
        "name": "Calendars & Contacts (Radicale)", "icon": "calendar", "size": "about 5 MB",
        "desc": "CalDAV / CardDAV for every mailbox: sync calendars and contacts with iPhone, Android, Thunderbird and Outlook.",
        "pkgs": ["radicale", "python3-passlib", "python3-bcrypt"],
        "needs": ["apache", "mail"],
        "check": lambda: _mail().dav_installed(),
        "post": lambda: _mail().setup_dav(),
    },
    "rclone": {
        "name": "rclone", "icon": "backup", "size": "about 20 MB",
        "desc": "Copies backups to cloud storage: S3, Cloudflare R2, Backblaze B2, SFTP, WebDAV/Nextcloud, Google Drive and more.",
        "pkgs": ["rclone"],
        "check": lambda: shutil.which("rclone", path=PATH) is not None,
    },
    "docker": {
        "name": "Docker", "icon": "packages", "size": "about 120 MB",
        "desc": "Runs apps in containers: one-click Home Assistant, Jellyfin, Vaultwarden, Pi-hole and more, plus your own custom containers from any image — with ports, settings and a root shell for each.",
        # Debian 13 (and Pi OS trixie) split the client out of docker.io into docker-cli; Ubuntu keeps it inside.
        "pkgs": lambda: ["docker.io"] + (["docker-cli"] if _candidate("docker-cli") else [])
                        + ["docker-compose-v2" if _candidate("docker-compose-v2") else "docker-compose"],
        "check": lambda: _docker().installed(),
        "post": lambda: _docker().post_install(),
    },
    "awscli": {
        "name": "AWS CLI", "icon": "t_cloud", "size": "about 150 MB",
        "desc": "Amazon's command-line tool. Cloud Apps uses it to manage EC2 servers, S3 storage and the rest of your AWS account.",
        "pkgs": ["awscli"],
        "check": lambda: shutil.which("aws", path=PATH) is not None,
    },
    "gcloud": {
        "name": "Google Cloud CLI", "icon": "t_cloud", "size": "about 600 MB",
        "desc": "Google's command-line tools (gcloud, gsutil, bq). Cloud Apps uses them for Compute Engine, Cloud Storage, BigQuery and more.",
        "pkgs": ["google-cloud-cli"],
        "pre": _gcloud_repo,
        # The Python bundled with the package crashes on some Raspberry Pi kernels; Debian's works.
        "env": _gcloud_env,
        "check": lambda: shutil.which("gcloud", path=PATH) is not None,
    },
    "azurecli": {
        "name": "Azure CLI", "icon": "t_cloud", "size": "about 500 MB",
        "desc": "Microsoft's command-line tool. Cloud Apps uses it for virtual machines, Blob Storage and the rest of your Azure subscription.",
        "pkgs": ["azure-cli"],
        "check": lambda: shutil.which("az", path=PATH) is not None,
    },
    "composer": {
        "name": "Composer", "icon": "packages", "size": "about 2 MB",
        "desc": "PHP's package manager, used by Laravel, Symfony and other frameworks.",
        "pkgs": ["composer"],
        "needs": ["web"],
        "check": lambda: shutil.which("composer", path=PATH) is not None,
    },
}


def _get(cid: str) -> dict:
    if cid not in COMPONENTS:
        raise RequiresError("Unknown component")
    return COMPONENTS[cid]


def installed(cid: str) -> bool:
    try:
        return bool(_get(cid)["check"]())
    except (OSError, subprocess.SubprocessError):
        return False


def _missing_needs(cid: str, seen: set | None = None) -> list[str]:
    """Every prerequisite, deepest first, each once."""
    seen = seen if seen is not None else set()
    out = []
    for n in COMPONENTS[cid].get("needs", []):
        if n in seen:
            continue
        seen.add(n)
        out += _missing_needs(n, seen) + [n]
    return out


def status(ids: list[str]) -> dict:
    out = {}
    for cid in ids:
        if cid not in COMPONENTS:
            continue
        c = COMPONENTS[cid]
        running = jobs.find(requires=cid)
        job = running[0] if running and running[0].status == "running" else None
        out[cid] = {"id": cid, "name": c["name"], "icon": c["icon"], "desc": c["desc"], "size": c["size"],
                    "installed": installed(cid), "job": job.id if job else None,
                    "needs": [n for n in _missing_needs(cid) if not installed(n)]}
    # A page that wants Apache on a server that runs Nginx or Caddy says so, and doesn't push Apache onto it.
    web = sysapps.web_servers() if any(c in ("apache", "web") or "apache" in _missing_needs(c) for c in out) else []
    return {"supported": shutil.which("apt-get", path=PATH) is not None, "components": out, "web_servers": web}


def install(cid: str) -> jobs.Job:
    c = _get(cid)
    if not shutil.which("apt-get", path=PATH):
        raise RequiresError("This system has no apt-get — install the software with your package manager")
    for j in jobs.find(requires=cid):
        if j.status == "running":
            return j  # already installing (another tab, or a double click)
    # Missing prerequisites (and theirs: webmail → Apache + PHP → Apache) go into the same job, in order.
    plan = [n for n in _missing_needs(cid) if not installed(n)] + [cid]
    for n in plan:
        chk = COMPONENTS[n].get("precheck")
        if chk:
            ok, why = chk()
            if not ok:
                raise RequiresError(why)
    if distro.is_rpm():
        # What the system doesn't seem to carry. Not said yet: a server that never fetched its package lists shows
        # nothing as available, so the job fetches them first and asks again. The Google Cloud repository is only added by the job.
        absent = [p for n in plan if n != "gcloud" for p in _pkgs(COMPONENTS[n]) if not _candidate(p)]
    else:
        absent = []

    def fn(log):
        pkgs = [p for n in plan for p in _pkgs(COMPONENTS[n])]
        names = " + ".join(COMPONENTS[n]["name"] for n in plan)
        log(f"• Installing {names}: {' '.join(pkgs)}")
        for n in plan:
            pre = COMPONENTS[n].get("pre")
            if pre:
                for line in pre():
                    log(line)
        log.progress(1, "Updating the package lists")
        log.apt(["update"], (1, 8))
        gone = [p for p in absent if not _candidate(p)]
        if gone:
            raise RequiresError(f"{distro.name()}'s package repositories don't have: {', '.join(gone)}")
        log.progress(8, "Downloading packages")
        aenv = {k: v for n in plan if COMPONENTS[n].get("env") for k, v in COMPONENTS[n]["env"]().items()}
        rc = log.apt(["install", "--no-install-recommends", *pkgs], (8, 92), env=aenv)
        if rc != 0:
            # A half-finished earlier install blocks apt: finish it and retry once.
            log("• apt failed — repairing any interrupted install and retrying")
            _run(["dpkg", "--force-confold", "--configure", "-a"], 900, env=aenv)
            rc = log.apt(["install", "--no-install-recommends", "-f", *pkgs], (8, 92), env=aenv)
            if rc != 0:
                # A vendor repository added above got in the way: drop it and install what the system itself offers.
                undone = [line for n in plan if COMPONENTS[n].get("fallback") for line in COMPONENTS[n]["fallback"]()]
                if undone:
                    for line in undone:
                        log(line)
                    log.apt(["update"], (8, 12))
                    rc = log.apt(["install", "--no-install-recommends", "-f", *pkgs], (12, 92), env=aenv)
            if rc != 0:
                raise RequiresError(f"apt-get install failed (exit {rc}) — see the log")
        log.progress(93, "Configuring")
        for n in plan:
            post = COMPONENTS[n].get("post")
            if post:
                for line in post():
                    log(line)
        sysapps._web_cache = (0.0, None)
        missing = [COMPONENTS[n]["name"] for n in plan if not installed(n)]
        if missing:
            raise RequiresError(f"Installed, but {', '.join(missing)} still isn't detected — see the log")
        log.progress(100, f"{names} installed")
        log(f"✓ {names} installed")
        return {"installed": plan}

    return jobs.launch_fn(f"install {c['name']}", fn, meta={"requires": cid})
