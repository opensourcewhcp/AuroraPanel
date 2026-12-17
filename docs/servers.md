# Several servers

**System → Servers** shows every AuroraPanel you run on one page: status, load, memory, disk,
updates waiting and alerts, with a link to open each panel.

## Adding a server

1. On the other server, create an API token (**Security → API Tokens**).
2. Here, **Add server**: its address (`https://host:8088`) and the token.

The first connection remembers the other server's certificate fingerprint (trust on first use).
If the certificate later changes, the connection is refused until you re-confirm the server (after
a renewal), so a self-signed panel certificate is still safe to use. Plain `http://` is only allowed for
private (LAN) addresses.

## What a token may do

The link between panels is an API token you create on each server and paste into the controlling panel.
You choose exactly how much that token may do, and the limit is enforced on the server itself, not just
hidden in the interface:

- **Read only.** Watch the server: CPU, memory, disk, services, alerts, waiting updates and bans. It
  changes nothing. Optional address lock and expiry.
- **Fleet control.** Everything Read only can, plus day-to-day care: restart services, install updates,
  update AuroraPanel, and ban or unban addresses. No commands, files or settings.
- **Full admin.** Everything Fleet control can, plus running commands as root from the terminal. It
  carries extra locks: it asks for your password on the controlling panel again every 10 minutes
  (double validation), works only from the addresses you name, only over HTTPS, and expires within
  90 days.
- **Unlimited.** Everything Full admin can, with no password prompt while controlling and the option to
  never expire. This is the extreme setting, total access for convenience, so give it only to a panel
  you fully trust.

Every token is shown once, stored only as a hash, and can be revoked at any time.

## Ban everywhere

Banning an IP from the IP card, the Network Monitor or the IP Blocker can be applied to **all
servers** at once; unbanning works the same way. Each server shows where the ban came from.

Removing a server here doesn't change the other server; revoke its token there too.
