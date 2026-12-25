"""AuroMail: read, write and answer the mail of this server's own mailboxes, inside the panel.

It works on the Maildir folders Dovecot keeps under /var/vmail (Inbox, Drafts, Sent, Spam, Trash), so
whatever happens here shows up in every mail app, and the other way round. No mailbox password is asked:
the panel's administrator owns the server.

Mail is written by strangers, so nothing from a message reaches the page as markup the panel trusts:
plain text is shown as text, and HTML is rebuilt from an allowlist of tags and attributes (sanitize_html)
and then shown in a sandboxed frame that cannot run scripts.
"""
from __future__ import annotations

import base64
import html as html_mod
import json
import os
import re
import shutil
import subprocess
import time
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formataddr, formatdate, getaddresses, make_msgid, parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path

from . import mail
from . import problems

STATE = Path("/var/lib/aurora/auromail.json")
# What the page calls a folder -> its Maildir++ directory under the mailbox ("" is the inbox itself).
FOLDERS = {"inbox": "", "drafts": ".Drafts", "sent": ".Sent", "spam": ".Junk", "trash": ".Trash"}
STATUSES = ("waiting", "answered", "closed")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._,=+-]{3,200}$")
MAX_PARSE = 25 * 1024 * 1024      # a larger message is listed, but not opened here
MAX_SNIPPET_FILE = 512 * 1024     # the list reads the text of messages up to this size for its preview line
MAX_HTML = 1024 * 1024
MAX_TEXT = 512 * 1024
MAX_RCPT = 50
PAGE = 50


class AuroMailError(RuntimeError):
    pass


# ----------------------------------------------------------------------------- where things are
def _box(address: str) -> tuple[str, Path]:
    """(the address, its Maildir). Only mailboxes of this server, and only ones the caller may manage."""
    from . import authz
    try:
        a = mail._addr(address)
    except mail.MailError as e:
        raise AuroMailError(str(e))
    if a not in (mail.load().get("accounts") or {}):
        raise AuroMailError(f"No mailbox {a} on this server")
    if not authz.domain_ok(a.split("@")[1]):
        raise AuroMailError("That mailbox isn't on one of your websites' domains")
    return a, mail._home(a) / "Maildir"


def _folder(name: str) -> str:
    if name not in FOLDERS:
        raise AuroMailError("Unknown folder")
    return name


def _dir(md: Path, folder: str) -> Path:
    sub = FOLDERS[_folder(folder)]
    return md / sub if sub else md


def _own(p: Path) -> None:
    try:
        uid, gid = mail._vmail_ids()
        os.chown(p, uid, gid)
    except (KeyError, OSError, AttributeError) as quiet_exc:  # no vmail user (tests, another system): leave it
        problems.quiet(quiet_exc)


def _ensure(d: Path, sub: bool) -> None:
    """A Maildir folder with its cur, new and tmp, owned like the rest of the mailbox."""
    for p in (d, d / "cur", d / "new", d / "tmp"):
        if not p.is_dir():
            p.mkdir(parents=True, exist_ok=True)
            os.chmod(p, 0o700)
            _own(p)
    marker = d / "maildirfolder"
    if sub and not marker.exists():
        marker.touch()
        _own(marker)


def _entries(d: Path) -> list[dict]:
    """Every message file of a folder: id (the name without its flags), path, flags, newest first."""
    out = []
    for sub in ("new", "cur"):
        try:
            names = os.listdir(d / sub)
        except OSError:
            continue
        for n in names:
            base, sep, flags = n.partition(":2,")
            p = d / sub / n
            try:
                st = p.lstat()
            except OSError:
                continue
            if not _ID.match(base) or not os.path.isfile(p) or os.path.islink(p):
                continue
            out.append({"id": base, "path": p, "flags": flags if sep else "", "new": sub == "new", "ts": st.st_mtime, "size": st.st_size})
    out.sort(key=lambda e: e["ts"], reverse=True)
    return out


def _find(d: Path, mid: str) -> dict:
    if not _ID.match(mid or ""):
        raise AuroMailError("Unknown message")
    for e in _entries(d):
        if e["id"] == mid:
            return e
    raise AuroMailError("That message is no longer in this folder")


def _set_flags(e: dict, add: str = "", remove: str = "") -> None:
    """Maildir flags live in the file name: rename it into cur/ with the new set."""
    flags = "".join(sorted((set(e["flags"]) | set(add)) - set(remove)))
    dest = e["path"].parent.parent / "cur" / f"{e['id']}:2,{flags}"
    if dest != e["path"]:
        os.rename(e["path"], dest)
        e.update(path=dest, flags=flags, new=False)


def _recalc(a: str) -> None:
    """Tell Dovecot the mailbox changed size (best effort, the quota counter also corrects itself)."""
    if shutil.which("doveadm", path=mail.PATH):
        try:
            subprocess.run(["doveadm", "quota", "recalc", "-u", a], capture_output=True, timeout=30)
        except (subprocess.SubprocessError, OSError) as quiet_exc:
            problems.quiet(quiet_exc)


# ----------------------------------------------------------------------------- closed conversations
def _state() -> dict:
    try:
        d = json.loads(STATE.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _closed(a: str) -> set[str]:
    return set((_state().get(a) or {}).get("closed") or [])


def _save_closed(a: str, ids: set[str]) -> None:
    s = _state()
    s[a] = {"closed": sorted(ids)[-5000:]}
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_name(STATE.name + ".tmp")
    tmp.write_text(json.dumps(s), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(STATE)


def _status(e: dict, closed: set[str]) -> str:
    return "closed" if e["id"] in closed else "answered" if "R" in e["flags"] else "waiting"


# ----------------------------------------------------------------------------- reading
def _hdr(msg, name: str) -> str:
    try:
        return re.sub(r"\s+", " ", str(msg.get(name, "") or "")).strip()
    except Exception as quiet_exc:  # a header too broken to decode
        problems.quiet(quiet_exc)
        return ""


def _parse(path: Path, headers_only: bool = False):
    with open(path, "rb") as fh:
        return BytesParser(policy=policy.default).parse(fh, headersonly=headers_only)


def _part_text(part) -> str:
    try:
        return part.get_content()
    except Exception as quiet_exc:  # unknown charset or broken encoding: show what can be read
        problems.quiet(quiet_exc)
        raw = part.get_payload(decode=True) or b""
        return raw.decode("utf-8", "replace")


def _bodies(msg) -> tuple[str, str]:
    """(plain text, html) of a message, either may be empty."""
    text = html = ""
    try:
        p = msg.get_body(preferencelist=("plain",))
        h = msg.get_body(preferencelist=("html",))
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
        p = h = None
    if p is not None:
        text = _part_text(p)[:MAX_TEXT]
    if h is not None:
        html = _part_text(h)[:MAX_HTML]
    return text, html


class _Text(HTMLParser):
    """The words of an HTML message, for previews and for quoting it in an answer."""
    SKIP = {"script", "style", "head", "title", "template", "noscript"}
    BREAK = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "table"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        elif tag in self.BREAK:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip:
            self.skip -= 1
        elif tag in self.BREAK:
            self.out.append("\n")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)


def html_to_text(html: str) -> str:
    p = _Text()
    try:
        p.feed(html or "")
        p.close()
    except Exception as quiet_exc:
        problems.quiet(quiet_exc)
    lines = [re.sub(r"[ \t\xa0\u200b\u200c\u034f]+", " ", l).strip() for l in "".join(p.out).splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def _snippet(msg) -> str:
    text, html = _bodies(msg)
    s = text or html_to_text(html)
    return re.sub(r"\s+", " ", s).strip()[:160]


def _who(value: str) -> tuple[str, str]:
    name, addr = parseaddr(value or "")
    return (name or addr or "").strip(), addr.strip()


def _row(e: dict, closed: set[str], folder: str) -> dict:
    try:
        msg = _parse(e["path"], headers_only=e["size"] > MAX_SNIPPET_FILE)
    except OSError:
        return {}
    name, addr = _who(_hdr(msg, "From"))
    try:
        ts = parsedate_to_datetime(_hdr(msg, "Date")).timestamp()
    except Exception:
        ts = e["ts"]
    snippet = ""
    if e["size"] <= MAX_SNIPPET_FILE:
        try:
            snippet = _snippet(msg)
        except Exception as quiet_exc:
            problems.quiet(quiet_exc)
    return {"id": e["id"], "from": name or "unknown sender", "from_addr": addr, "to": _hdr(msg, "To")[:200],
            "subject": _hdr(msg, "Subject")[:300] or "(no subject)", "ts": int(ts), "snippet": snippet,
            "unread": e["new"] or "S" not in e["flags"], "status": _status(e, closed) if folder == "inbox" else ""}


def _counts(md: Path, closed: set[str]) -> dict:
    out = {"folders": {}, "status": {s: 0 for s in STATUSES}, "unread": 0}
    for f in FOLDERS:
        es = _entries(_dir(md, f))
        out["folders"][f] = len(es)
        if f == "inbox":
            for e in es:
                out["status"][_status(e, closed)] += 1
                out["unread"] += e["new"] or "S" not in e["flags"]
    return out


def mailboxes() -> dict:
    """Every mailbox the caller may open, with what is in its inbox."""
    acc = mail.list_accounts()
    boxes = []
    for a in acc["accounts"]:
        es = _entries(mail._home(a["address"]) / "Maildir")
        boxes.append({"address": a["address"], "name": a.get("name", ""), "messages": len(es),
                      "unread": sum(1 for e in es if e["new"] or "S" not in e["flags"])})
    return {"mailboxes": boxes, "domains": [d for d in acc["domains"] if not mail.is_ip_name(d)],
            "messages": sum(b["messages"] for b in boxes), "ready": mail.installed() and mail.configured()}


def list_messages(address: str, folder: str = "inbox", status: str = "all", offset: int = 0, limit: int = PAGE) -> dict:
    a, md = _box(address)
    folder = _folder(folder)
    closed = _closed(a)
    es = _entries(_dir(md, folder))
    if folder == "inbox" and status in STATUSES:
        es = [e for e in es if _status(e, closed) == status]
    offset, limit = max(0, int(offset or 0)), max(1, min(200, int(limit or PAGE)))
    rows = [r for r in (_row(e, closed, folder) for e in es[offset:offset + limit]) if r]
    return {"address": a, "folder": folder, "status": status if status in STATUSES else "all", "messages": rows,
            "total": len(es), "offset": offset, "limit": limit, "counts": _counts(md, closed)}


def _attachments(msg) -> list[dict]:
    out = []
    for n, part in enumerate(msg.walk()):
        if part.is_multipart():
            continue
        name = part.get_filename()
        if not name and part.get_content_disposition() != "attachment":
            continue
        try:
            size = len(part.get_payload(decode=True) or b"")
        except Exception as quiet_exc:
            problems.quiet(quiet_exc)
            size = 0
        out.append({"n": n, "name": mail._line(name or "attachment", 120), "type": part.get_content_type(), "size": size})
    return out


def _inline_images(msg) -> dict[str, str]:
    """Pictures a message carries inside itself (cid:), as data: URIs. Nothing is fetched from anywhere."""
    out, total = {}, 0
    for part in msg.walk():
        cid = (part.get("Content-ID") or "").strip().strip("<>")
        ctype = part.get_content_type()
        if not cid or ctype not in ("image/png", "image/jpeg", "image/gif", "image/webp"):
            continue
        try:
            raw = part.get_payload(decode=True) or b""
        except Exception as quiet_exc:
            problems.quiet(quiet_exc)
            continue
        total += len(raw)
        if len(raw) > 1024 * 1024 or total > 4 * 1024 * 1024:
            continue
        out[cid.lower()] = f"data:{ctype};base64,{base64.b64encode(raw).decode()}"
    return out


def _reply_subject(subject: str) -> str:
    s = (subject or "").strip()
    return s if re.match(r"(?i)^re\s*:", s) else f"Re: {s}".strip()


def get_message(address: str, folder: str, mid: str, mark_read: bool = True) -> dict:
    a, md = _box(address)
    folder = _folder(folder)
    e = _find(_dir(md, folder), mid)
    if e["size"] > MAX_PARSE:
        raise AuroMailError("This message is too large to open here, use a mail app for it")
    msg = _parse(e["path"])
    text, html = _bodies(msg)
    safe = sanitize_html(html, _inline_images(msg)) if html else ""
    name, addr = _who(_hdr(msg, "From"))
    reply_to = _who(_hdr(msg, "Reply-To"))[1] or addr
    plain = text or html_to_text(html)
    when = _hdr(msg, "Date")
    quote = "\n".join("> " + l for l in plain[:20000].splitlines())
    if mark_read and folder != "drafts" and (e["new"] or "S" not in e["flags"]):
        try:
            _set_flags(e, add="S")
        except OSError as quiet_exc:
            problems.quiet(quiet_exc)
    return {"address": a, "folder": folder, "id": e["id"], "subject": _hdr(msg, "Subject")[:300] or "(no subject)",
            "from": _hdr(msg, "From")[:300], "from_name": name, "to": _hdr(msg, "To")[:1000], "cc": _hdr(msg, "Cc")[:1000],
            "date": when[:80], "text": plain, "html": safe, "attachments": _attachments(msg),
            "status": _status(e, _closed(a)) if folder == "inbox" else "",
            "reply": {"to": reply_to, "subject": _reply_subject(_hdr(msg, "Subject")[:300]),
                      "body": f"\n\nOn {when}, {name or addr} wrote:\n{quote}\n" if plain else ""}}


def attachment(address: str, folder: str, mid: str, n: int) -> tuple[str, bytes]:
    a, md = _box(address)
    e = _find(_dir(md, _folder(folder)), mid)
    if e["size"] > MAX_PARSE:
        raise AuroMailError("This message is too large to open here, use a mail app for it")
    msg = _parse(e["path"])
    for i, part in enumerate(msg.walk()):
        if i == int(n) and not part.is_multipart():
            name = re.sub(r"[^\w. ()+-]", "_", mail._line(part.get_filename() or "attachment", 120), flags=re.U).strip(". ") or "attachment"
            return name, part.get_payload(decode=True) or b""
    raise AuroMailError("That attachment isn't in this message")


# ----------------------------------------------------------------------------- HTML from strangers
# Everything not listed here is left out. Tags in DROP go with all they contain.
_TAGS = {"a", "abbr", "address", "b", "big", "blockquote", "br", "caption", "center", "cite", "code", "col", "colgroup", "dd", "del",
         "div", "dl", "dt", "em", "font", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img", "ins", "li", "ol", "p", "pre", "q", "s",
         "small", "span", "strike", "strong", "sub", "sup", "table", "tbody", "td", "tfoot", "th", "thead", "tr", "tt", "u", "ul"}
_VOID = {"br", "hr", "img", "col"}
_DROP = {"script", "iframe", "object", "embed", "applet", "frame", "frameset", "svg", "math", "textarea", "select",
         "noscript", "template", "title", "audio", "video", "canvas", "xml", "noembed", "noframes", "plaintext", "xmp", "listing"}
_ATTRS = {"align", "alt", "bgcolor", "border", "cellpadding", "cellspacing", "class", "color", "colspan", "dir", "face", "height",
          "lang", "nowrap", "rowspan", "size", "span", "title", "valign", "width"}
_CSS_BAD = re.compile(r"(?i)url\s*\(|expression\s*\(|@import|behaviou?r\s*:|-moz-binding|javascript\s*:|vbscript\s*:|\\|/\*")
_SAFE_HREF = re.compile(r"(?i)^(https?://|mailto:)[^\s\x00-\x1f]*$")
_DATA_IMG = re.compile(r"^data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=\s]+$")


def _css(value: str) -> str:
    """Inline style with anything that could load a file or run code taken out, declaration by declaration."""
    keep = []
    for decl in (value or "").split(";"):
        d = decl.strip()
        if d and ":" in d and not _CSS_BAD.search(d) and not re.search(r"[<>{}]", d) \
                and not re.match(r"(?i)\s*position\s*:\s*(fixed|sticky)", d):
            keep.append(d)
    return "; ".join(keep)


def _stylesheet(text: str) -> str:
    """A <style> block: kept for the look of the message, without rules that reach outside it."""
    text = re.sub(r"/\*.*?\*/", "", text or "", flags=re.S)
    if "<" in text or "\\" in text:
        return ""
    out = []
    for rule in re.findall(r"[^{}]+\{[^{}]*\}", re.sub(r"@media[^{]*\{((?:[^{}]+\{[^{}]*\}\s*)*)\}", r"\1", text)):
        sel, _, body = rule.partition("{")
        sel = sel.strip()
        if not sel or sel.startswith("@") or _CSS_BAD.search(sel):
            continue
        body = _css(body.rstrip("}"))
        if body:
            out.append(f"{sel} {{ {body} }}")
    return "\n".join(out)[:200000]


class _Sanitizer(HTMLParser):
    def __init__(self, cids: dict[str, str]):
        super().__init__(convert_charrefs=True)
        self.cids, self.out, self.drop, self.style = cids, [], [], None

    def handle_starttag(self, tag, attrs):
        if self.drop:
            if tag in _DROP:
                self.drop.append(tag)
            return
        if tag == "style":
            self.style = []
            return
        if tag in _DROP:
            self.drop.append(tag)
            return
        if tag not in _TAGS:
            return
        keep = []
        for k, v in attrs:
            k, v = (k or "").lower(), (v or "").strip()
            if k in _ATTRS and len(v) <= 500:
                keep.append((k, v))
            elif k == "style":
                css = _css(v)
                if css:
                    keep.append(("style", css))
            elif k == "href" and tag == "a" and _SAFE_HREF.match(v) and len(v) <= 2000:
                keep.append(("href", v))
            elif k == "src" and tag == "img":
                src = self.cids.get(v[4:].strip().lower(), "") if v.lower().startswith("cid:") else v if _DATA_IMG.match(v) else ""
                if src:
                    keep.append(("src", src))
        if tag == "a":
            keep += [("target", "_blank"), ("rel", "noopener noreferrer nofollow")]
        self.out.append("<" + tag + "".join(f' {k}="{html_mod.escape(v, quote=True)}"' for k, v in keep) + ">")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in _DROP and self.drop and self.drop[-1] == tag:
            self.drop.pop()
        elif tag == "style":
            self.style = None

    def handle_endtag(self, tag):
        if self.drop:
            if tag == self.drop[-1]:
                self.drop.pop()
            return
        if tag == "style":
            if self.style is not None:
                css = _stylesheet("".join(self.style))
                if css:
                    self.out.append(f"<style>{css}</style>")
            self.style = None
        elif tag in _TAGS and tag not in _VOID:
            self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if self.drop:
            return
        if self.style is not None:
            self.style.append(data)
        else:
            self.out.append(html_mod.escape(data, quote=False))


def sanitize_html(html: str, cids: dict[str, str] | None = None) -> str:
    """The message rebuilt from allowed tags only: no scripts, no event handlers, no forms, no frames, no
    links other than http(s) and mailto, no pictures other than the ones inside the message itself."""
    p = _Sanitizer(cids or {})
    try:
        p.feed((html or "")[:MAX_HTML])
        p.close()
    except Exception as quiet_exc:  # markup the parser gives up on: fall back to its words
        problems.quiet(quiet_exc)
        return "<pre>" + html_mod.escape(html_to_text(html), quote=False) + "</pre>"
    return "".join(p.out)


# ----------------------------------------------------------------------------- moving and deleting
def _targets(md: Path, folder: str, ids: list[str]) -> list[dict]:
    want = {i for i in (ids or [])[:500] if isinstance(i, str) and _ID.match(i)}
    return [e for e in _entries(_dir(md, folder)) if e["id"] in want]


def move(address: str, folder: str, ids: list[str], to: str) -> dict:
    """Move messages between folders (to the Trash, to Spam, or back to the Inbox)."""
    a, md = _box(address)
    folder, to = _folder(folder), _folder(to)
    if to not in ("inbox", "spam", "trash") or to == folder:
        raise AuroMailError("Messages can be moved to the Inbox, Spam or the Trash")
    dest = _dir(md, to)
    _ensure(dest, sub=to != "inbox")
    moved = 0
    for e in _targets(md, folder, ids):
        os.rename(e["path"], dest / "cur" / f"{e['id']}:2,{e['flags']}")
        moved += 1
    return {"ok": True, "moved": moved, "counts": _counts(md, _closed(a))}


def delete(address: str, folder: str, ids: list[str] | None = None, everything: bool = False) -> dict:
    """Delete for good. Only from the Trash, Spam and Drafts: the Inbox and Sent go through the Trash first."""
    a, md = _box(address)
    folder = _folder(folder)
    if folder not in ("trash", "spam", "drafts"):
        raise AuroMailError("Move the message to the Trash first")
    es = _entries(_dir(md, folder)) if everything else _targets(md, folder, ids or [])
    for e in es:
        try:
            e["path"].unlink()
        except OSError as quiet_exc:
            problems.quiet(quiet_exc)
    closed = _closed(a)
    gone = {e["id"] for e in es}
    if closed & gone:
        _save_closed(a, closed - gone)
    _recalc(a)
    return {"ok": True, "deleted": len(es), "counts": _counts(md, _closed(a))}


def set_closed(address: str, ids: list[str], closed: bool) -> dict:
    """Closed: nothing more to do about it. Reopening puts it back under waiting (or answered)."""
    a, md = _box(address)
    have = {e["id"] for e in _targets(md, "inbox", ids)}
    cur = _closed(a)
    _save_closed(a, (cur | have) if closed else (cur - have))
    return {"ok": True, "counts": _counts(md, _closed(a))}


# ----------------------------------------------------------------------------- writing
def _recipients(value: str, what: str) -> list[str]:
    out = []
    if any(ord(c) < 32 for c in value or ""):  # a line break in an address field is how extra headers get smuggled in
        raise AuroMailError(f"{what} can hold addresses only, separated by commas")
    for _name, addr in getaddresses([(value or "").replace(";", ",")]):
        if not addr:
            continue
        try:
            out.append(mail._ext_addr(addr))
        except mail.MailError:
            raise AuroMailError(f"“{mail._line(addr, 80)}” in {what} isn't an email address")
    return list(dict.fromkeys(out))


def _build(a: str, to: list[str], cc: list[str], subject: str, body: str, refs: dict | None = None) -> EmailMessage:
    name = mail._line((mail.load()["accounts"].get(a) or {}).get("name", ""), 80)
    msg = EmailMessage(policy=policy.default)
    msg["From"] = formataddr((name, a)) if name else a
    if to:
        msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    msg["Subject"] = mail._line(subject, 300)
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=a.split("@")[1])
    if refs and refs.get("id"):
        msg["In-Reply-To"] = refs["id"]
        msg["References"] = (refs.get("refs", "") + " " + refs["id"]).strip()[-900:]
    msg["X-Mailer"] = "AuroMail"
    msg.set_content((body or "").replace("\r\n", "\n")[:MAX_TEXT], subtype="plain", charset="utf-8")
    return msg


def _store(md: Path, folder: str, data: bytes, flags: str) -> str:
    """Write a message into a folder the Maildir way: into tmp/, then renamed into cur/."""
    d = _dir(md, folder)
    _ensure(d, sub=folder != "inbox")
    base = f"{int(time.time())}.M{time.time_ns() % 1000000}P{os.getpid()}R{os.urandom(4).hex()}.auromail,S={len(data)}"
    tmp = d / "tmp" / base
    tmp.write_bytes(data)
    os.chmod(tmp, 0o600)
    _own(tmp)
    os.rename(tmp, d / "cur" / f"{base}:2,{''.join(sorted(flags))}")
    return base


def keep_sent(address: str, data: bytes) -> bool:
    """Keep a copy of a message the panel itself sent from this mailbox (an abuse report) in its Sent folder,
    so the owner sees in AuroMail what went out in their name. Best effort: the message has already left."""
    try:
        a = mail._addr(address)
        if a not in (mail.load().get("accounts") or {}):
            return False
        _store(mail._home(a) / "Maildir", "sent", data, "S")
    except (mail.MailError, OSError) as quiet_exc:
        problems.quiet(quiet_exc)
        return False
    _recalc(a)
    return True


def _drop_draft(md: Path, draft_id: str | None) -> None:
    if draft_id and _ID.match(draft_id):
        for e in _targets(md, "drafts", [draft_id]):
            try:
                e["path"].unlink()
            except OSError as quiet_exc:
                problems.quiet(quiet_exc)


def save_draft(address: str, to: str = "", cc: str = "", subject: str = "", body: str = "", draft_id: str | None = None) -> dict:
    """Keep an unfinished message in Drafts (replacing the copy it was opened from)."""
    a, md = _box(address)

    def loose(value: str) -> list[str]:  # a draft may hold half-typed addresses: keep the ones that parse
        out = []
        for _n, addr in getaddresses([re.sub(r"[;\r\n]+", ",", value or "")]):
            try:
                out.append(mail._ext_addr(addr))
            except mail.MailError:
                continue
        return out[:MAX_RCPT]
    msg = _build(a, loose(to), loose(cc), subject, body)
    new_id = _store(md, "drafts", msg.as_bytes(), "DS")
    _drop_draft(md, draft_id)
    _recalc(a)
    return {"ok": True, "id": new_id, "counts": _counts(md, _closed(a))}


def send(address: str, to: str, cc: str = "", subject: str = "", body: str = "", reply: dict | None = None,
         draft_id: str | None = None) -> dict:
    """Send a message from this mailbox through the server's own Postfix, keep a copy in Sent, and mark the
    message it answers as answered."""
    a, md = _box(address)
    try:
        mail._require()
    except mail.MailError as e:
        raise AuroMailError(str(e))
    if ((mail.load()["accounts"].get(a) or {}).get("suspend") or {}).get("outgoing"):
        raise AuroMailError(f"Sending is switched off for {a}")
    rcpt_to, rcpt_cc = _recipients(to, "To"), _recipients(cc, "Cc")
    if not rcpt_to:
        raise AuroMailError("Enter who the message is for")
    if len(rcpt_to) + len(rcpt_cc) > MAX_RCPT:
        raise AuroMailError(f"A message can go to at most {MAX_RCPT} addresses")
    if not (subject or "").strip() and not (body or "").strip():
        raise AuroMailError("The message is empty")
    orig, refs = None, None
    if reply and reply.get("id"):
        orig = _find(_dir(md, _folder(reply.get("folder") or "inbox")), str(reply["id"]))
        with open(orig["path"], "rb") as fh:  # the raw header lines: an id is copied as it stands, never re-read as an address
            head = BytesParser(policy=policy.compat32).parse(fh, headersonly=True)
        mid = re.search(r"<[^<>\s,;]{1,300}>", str(head.get("Message-ID", "") or ""))
        if mid:
            refs = {"id": mid.group(0), "refs": " ".join(re.findall(r"<[^<>\s,;]{1,300}>", str(head.get("References", "") or "")))}
    msg = _build(a, rcpt_to, rcpt_cc, subject, body, refs)
    data = msg.as_bytes()
    try:
        r = subprocess.run(["sendmail", "-i", "-f", a, "--", *rcpt_to, *rcpt_cc], input=data, capture_output=True, timeout=60,
                           env={"PATH": mail.PATH})
    except (subprocess.SubprocessError, OSError) as e:
        raise AuroMailError(f"The mail server didn't take the message: {e}")
    if r.returncode != 0:
        raise AuroMailError((r.stderr or b"").decode("utf-8", "replace").strip()[-300:] or "The mail server didn't take the message")
    _store(md, "sent", data, "S")
    if orig is not None:
        try:
            _set_flags(orig, add="RS")
        except OSError as quiet_exc:
            problems.quiet(quiet_exc)
    _drop_draft(md, draft_id)
    _recalc(a)
    return {"ok": True, "to": rcpt_to + rcpt_cc, "counts": _counts(md, _closed(a))}


# ----------------------------------------------------------------------------- conversations
# The Inbox as people: everyone who wrote to this mailbox or was written to from it, and with each of
# them the mail in both directions, oldest first, the way a chat reads.
MAX_SCAN = 1000      # newest messages looked at per folder
MAX_THREAD = 200     # messages shown in one conversation
_QUOTE_START = re.compile(r"(?im)^(on .{5,200} wrote:|-{2,} ?original message ?-{2,}|_{10,}|from: .+\n(sent|date): .+)\s*$")


def _own_words(text: str) -> str:
    """What the writer added: the text without the older messages quoted under it."""
    t = (text or "").replace("\r\n", "\n")
    m = _QUOTE_START.search(t)
    if m and t[:m.start()].strip():
        t = t[:m.start()]
    lines = t.split("\n")
    while lines and (lines[-1].startswith(">") or not lines[-1].strip()):
        lines.pop()
    out = re.sub(r"\n{3,}", "\n\n", "\n".join(l for l in lines if not l.startswith(">"))).strip()
    return out or (text or "").strip()


def _other(msg, folder: str) -> tuple[str, str]:
    """(name, address) of the other side of a message: who sent it, or who it was sent to."""
    if folder == "inbox":
        name, addr = _who(_hdr(msg, "From"))
    else:
        pairs = getaddresses([_hdr(msg, "To")])
        name, addr = (pairs[0][0] or pairs[0][1], pairs[0][1]) if pairs else ("", "")
    return name.strip(), addr.strip().lower()


def _scan(md: Path):
    """(entry, folder, headers, other side, time) for the newest mail of the Inbox and Sent."""
    for folder in ("inbox", "sent"):
        for e in _entries(_dir(md, folder))[:MAX_SCAN]:
            try:
                msg = _parse(e["path"], headers_only=True)
            except OSError:
                continue
            name, addr = _other(msg, folder)
            try:
                ts = parsedate_to_datetime(_hdr(msg, "Date")).timestamp()
            except Exception:
                ts = e["ts"]
            yield e, folder, msg, name, addr, int(ts)


def people(address: str) -> dict:
    """Everyone this mailbox has mail with, the latest conversation first."""
    a, md = _box(address)
    closed = _closed(a)
    out: dict[str, dict] = {}
    last: dict[str, dict] = {}
    for e, folder, msg, name, addr, ts in _scan(md):
        key = addr or "unknown"
        p = out.setdefault(key, {"contact": key, "name": "", "messages": 0, "unread": 0, "ts": 0, "subject": "", "snippet": "",
                                 "_st": {s: 0 for s in STATUSES}})
        p["messages"] += 1
        if folder == "inbox":
            p["name"] = p["name"] or name
            p["unread"] += e["new"] or "S" not in e["flags"]
            p["_st"][_status(e, closed)] += 1
        if ts >= p["ts"]:
            p["ts"], p["subject"] = ts, _hdr(msg, "Subject")[:300] or "(no subject)"
            last[key] = {"e": e, "out": folder == "sent"}
        if not p["name"] and folder == "sent":
            p["_sent_name"] = name
    rows = []
    for key, p in out.items():
        st = p.pop("_st")
        # waiting while anything of theirs is unanswered; closed once all of it is closed; mail we only sent has no status
        p["status"] = "waiting" if st["waiting"] else "answered" if st["answered"] else "closed" if st["closed"] else ""
        p["name"] = p["name"] or p.pop("_sent_name", "") or key
        p.pop("_sent_name", None)
        le = last[key]
        p["last_out"] = le["out"]
        if le["e"]["size"] <= MAX_SNIPPET_FILE:
            try:
                text, html = _bodies(_parse(le["e"]["path"]))
                p["snippet"] = re.sub(r"\s+", " ", _own_words(text or html_to_text(html))).strip()[:120]
            except Exception as quiet_exc:
                problems.quiet(quiet_exc)
        rows.append(p)
    rows.sort(key=lambda p: p["ts"], reverse=True)
    chips = {s: sum(1 for p in rows if p["status"] == s) for s in STATUSES}
    chips["all"] = len(rows)
    return {"address": a, "people": rows, "chips": chips, "counts": _counts(md, closed)}


def thread(address: str, contact: str, mark_read: bool = True) -> dict:
    """The mail between this mailbox and one person, oldest first. Each message as plain words only:
    the full message (with its HTML, in the locked frame) opens on its own page."""
    a, md = _box(address)
    want = (contact or "").strip().lower()
    if not want or len(want) > 320:
        raise AuroMailError("Unknown person")
    closed = _closed(a)
    found, name = [], ""
    for e, folder, _msg, n, addr, ts in _scan(md):
        if (addr or "unknown") == want:
            found.append((ts, e, folder))
            if folder == "inbox":
                name = name or n
    if not found:
        raise AuroMailError("No mail with that person in this mailbox")
    found.sort(key=lambda x: (x[0], x[1]["ts"]))  # by its date, then by when it arrived
    msgs = []
    for ts, e, folder in found[-MAX_THREAD:]:
        row = {"id": e["id"], "folder": folder, "out": folder == "sent", "ts": ts, "subject": "(no subject)", "text": "", "more": False,
               "attachments": 0, "unread": folder == "inbox" and (e["new"] or "S" not in e["flags"]),
               "status": _status(e, closed) if folder == "inbox" else ""}
        try:
            big = e["size"] > MAX_SNIPPET_FILE
            msg = _parse(e["path"], headers_only=big)
            row["subject"] = _hdr(msg, "Subject")[:300] or "(no subject)"
            if not big:
                text, html = _bodies(msg)
                words = _own_words(text or html_to_text(html))
                row["text"], row["more"] = words[:3000], bool(html) or len(words) > 3000
                row["attachments"] = len(_attachments(msg))
            else:
                row["more"] = True
        except Exception as quiet_exc:  # one unreadable message must not hide the conversation
            problems.quiet(quiet_exc)
            row["more"] = True
        if mark_read and row["unread"]:
            try:
                _set_flags(e, add="S")
            except OSError as quiet_exc:
                problems.quiet(quiet_exc)
        msgs.append(row)
    return {"address": a, "contact": want, "name": name or want, "messages": msgs, "total": len(found),
            "status": "waiting" if any(m["status"] == "waiting" for m in msgs) else
                      "answered" if any(m["status"] == "answered" for m in msgs) else
                      "closed" if any(m["status"] == "closed" for m in msgs) else ""}
