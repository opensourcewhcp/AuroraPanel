# Slack: alerts you can answer

With the Slack app connected, AuroraPanel posts to a Slack channel. It works on a Raspberry Pi at home
too: the panel opens the connection to Slack itself (Slack's Socket Mode), so no public address, open
port or certificate is needed.

## What it sends

- **Every alert** (disk, services, certificates, backups, updates, attack waves…), with:
  - **Snooze 24 h**;
  - **Restart** for a stopped service;
  - for attack alerts, **Ban** / **Trust** for each address.
- **A message for each new attacker** (at most once a day per address):
  - when the WAF blocks it several times in 10 minutes;
  - when it fails to sign in to the panel several times in 15 minutes;
  - when fail2ban bans it.

  The message says in plain words what kind of attack it was and where in the request it sat (a header,
  a cookie, a parameter), with **Ban**, **Ban range**, **Ban network**, **Ban country**, **Trust** and
  **Allow this WAF rule** (for a false alarm).

  The three wider bans, from small to large. Each asks first, and none is offered for addresses on your
  own network:

  - **Ban range** blocks the addresses next to the attacker: the /24 around an IPv4 address (256 addresses),
    the /64 around an IPv6 one.
  - **Ban network** blocks the whole block the attacker's provider was given, as the internet registries
    record it (for example `173.239.216.0/21`). The button names the block and the question shows who owns
    it and how many addresses it holds. It is offered for blocks up to 65,536 addresses (a /16); for a
    larger one use `/aurora ban` with the range.
  - **Ban country** blocks every address registered in the attacker's country. It stops connections coming
    in from there; this server can still reach services hosted there, so updates, outgoing mail and Slack
    keep working. Trusted addresses stay allowed, so trust your own address before banning the country you
    are in.

  Banned countries are also listed in **IP Blocker & Trust**, with Unban. The country lists come from
  ipdeny.com (built from the registries' records), are downloaded to the server on first use and refreshed
  every two weeks.

Every button flips: Ban ⇄ Unban, Ban range or network ⇄ Unban range, Ban country ⇄ Unban country, Trust ⇄ Untrust, Allow rule ⇄ Undo. So a click can always be reversed,
and the message keeps a line for each action: who, what and when. Everything is also in the Activity Log
as `slack:<name>`.

## /aurora

- `/aurora status`: load, memory, disk, problems.
- `/aurora alerts`: what's wrong right now.
- `/aurora ip 1.2.3.4`: what an address did here, with buttons.
- `/aurora ban 1.2.3.4`, `unban`, `trust`, `untrust`. A range works too: `/aurora ban 203.0.113.0/24`.
- `/aurora ban country RU`, `/aurora unban country RU`: a whole country, by its two-letter code.

## Setting it up (about 2 minutes)

1. **System → Alerts → Slack → Copy the app manifest.**
2. At api.slack.com/apps: **Create New App → From a manifest**, pick your workspace, paste, then
   **Create** and **Install to Workspace**.
3. Copy two tokens into the panel:
   - **Bot token:** *OAuth & Permissions → Bot User OAuth Token* (`xoxb-…`).
   - **App-level token:** *Basic Information → App-Level Tokens → Generate*, with the
     `connections:write` scope (`xapp-…`).
4. Enter the channel (e.g. `#alerts`; for a private channel, invite the bot first), switch it on and
   **Save**.
5. **Send a test message.** In Slack, press **Allow me to use the buttons**. Only allowed members can
   press buttons or use `/aurora`. Add more people by member ID (Slack profile → ⋮ → Copy member ID).

Several servers in one workspace: create one app per server. Each server's manifest names its app after
the server.
