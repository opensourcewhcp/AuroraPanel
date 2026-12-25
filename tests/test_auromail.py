"""AuroMail: reading and writing the server's own mailboxes, and above all keeping a stranger's HTML harmless."""
import os
import re
from email.message import EmailMessage
from pathlib import Path

import pytest

from backend import auromail as A
from backend import mail

ADDR = "akella@example.com"
ROOT = Path(__file__).resolve().parent.parent


# ----------------------------------------------------------------------------- HTML from strangers
XSS = [
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '<img src="javascript:alert(1)">',
    '<a href="javascript:alert(1)">x</a>',
    '<a href="JaVaScRiPt:alert(1)">x</a>',
    '<a href=" javascript:alert(1)">x</a>',
    '<a href="jav&#x09;ascript:alert(1)">x</a>',
    '<a href="data:text/html,<script>alert(1)</script>">x</a>',
    '<a href="vbscript:msgbox(1)">x</a>',
    '<svg onload=alert(1)><circle/></svg>',
    '<svg><script>alert(1)</script></svg>',
    '<math><mtext><script>alert(1)</script></mtext></math>',
    '<iframe src="https://evil.example/"></iframe>',
    '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
    '<object data="https://evil.example/x.swf"></object><embed src="https://evil.example/x.swf">',
    '<form action="https://evil.example/"><input name=p><button>go</button></form>',
    '<body onload=alert(1)><div onclick="alert(1)" onmouseover=alert(1)>x</div>',
    '<meta http-equiv="refresh" content="0;url=https://evil.example/">',
    '<link rel="stylesheet" href="https://evil.example/x.css">',
    '<base href="https://evil.example/">',
    '<div style="background:url(https://evil.example/t.gif)">x</div>',
    '<div style="width:expression(alert(1))">x</div>',
    '<div style="behavior:url(x.htc)">x</div>',
    '<style>@import url(https://evil.example/x.css); body{background:url(https://evil.example/t.gif)}</style>',
    '<style></style><script>alert(1)</script>',
    '<style>a{color:red}</style></style><script>alert(1)</script>',
    '<img src="https://evil.example/track.gif">',
    '<img src="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+">',
    '<noscript><p title="</noscript><img src=x onerror=alert(1)>"></noscript>',
    '<textarea></textarea><script>alert(1)</script>',
    '<a href="https://ok.example/" target="_top" onclick="alert(1)">x</a>',
    '<p title="x" onmouseenter=alert(1) style="position:fixed;top:0">x</p>',
    '<!--[if gte IE 4]><script>alert(1)</script><![endif]-->',
    '<video><source onerror="alert(1)"></video><audio src=x onerror=alert(1)>',
    '<details open ontoggle=alert(1)>x</details>',
    '<input autofocus onfocus=alert(1)>',
    '<<script>script>alert(1)<</script>/script>',
    '<a href="https://ok.example/"onclick=alert(1)>x</a>',
    '<img src="cid:nope" onerror="alert(1)">',
    '<div style="color:red;background-image:\\75rl(https://evil.example/t.gif)">x</div>',
    '<div style="color:red/**/;x:e/**/xpression(alert(1))">x</div>',
]

# What must never survive in markup: a tag that runs or loads something, an event handler, a scheme that
# runs code, or anything that fetches from outside the message.
TAG = re.compile(r"<\s*/?\s*([a-zA-Z0-9]+)([^>]*)>")
BAD_TAGS = {"script", "iframe", "object", "embed", "svg", "math", "form", "input", "button", "textarea", "select", "meta", "link",
            "base", "video", "audio", "source", "details", "noscript", "frame", "body", "html", "head"}


def _markup_problems(out: str) -> list[str]:
    bad = []
    for tag, attrs in TAG.findall(out):
        if tag.lower() in BAD_TAGS:
            bad.append(f"tag {tag}")
        for name, value in re.findall(r'([a-zA-Z-]+)="([^"]*)"', attrs):
            n, v = name.lower(), value.lower()
            if n.startswith("on") or n in ("srcdoc", "action", "formaction", "data"):
                bad.append(f"attribute {name}")
            if n == "href" and not v.startswith(("http://", "https://", "mailto:")):
                bad.append(f"href {value}")
            if n == "src" and not v.startswith("data:image/"):
                bad.append(f"src {value}")
            if n == "src" and "svg" in v:
                bad.append(f"svg image {value[:30]}")
            if n == "style" and re.search(r"url|expression|import|behavio|fixed|\\|/\*", v):
                bad.append(f"style {value}")
        if re.search(r"\son[a-z]+\s*=", attrs, re.I):
            bad.append(f"handler in {attrs}")
    for css in re.findall(r"<style>(.*?)</style>", out, re.S):
        if re.search(r"url|@import|expression|<|\\", css, re.I):
            bad.append(f"stylesheet {css[:60]}")
    return bad


@pytest.mark.parametrize("payload", XSS)
def test_nothing_that_runs_or_phones_home_survives(payload):
    out = A.sanitize_html(f"<p>before</p>{payload}<p>after</p>")
    assert not _markup_problems(out), out
    assert "before" in out


def test_ordinary_mail_keeps_its_look():
    out = A.sanitize_html('<style>.b{color:#333;font-weight:bold}</style><table width="600" cellpadding="0"><tr><td class="b" style="padding:8px; color:#111">'
                          'Hi <b>Akella</b>, <a href="https://shop.example/a?b=1&amp;c=2">open</a> or <a href="mailto:hi@shop.example">write</a><br></td></tr></table>')
    assert '<table width="600" cellpadding="0">' in out and '<td class="b" style="padding:8px; color:#111">' in out
    assert '<a href="https://shop.example/a?b=1&amp;c=2" target="_blank" rel="noopener noreferrer nofollow">open</a>' in out
    assert 'href="mailto:hi@shop.example"' in out and "<b>Akella</b>" in out and "<br>" in out
    assert "<style>.b { color:#333; font-weight:bold }</style>" in out


def test_text_is_escaped_not_trusted():
    out = A.sanitize_html('<p>1 &lt; 2 &amp;&amp; "x" &lt;script&gt;alert(1)&lt;/script&gt;</p>')
    assert out == '<p>1 &lt; 2 &amp;&amp; "x" &lt;script&gt;alert(1)&lt;/script&gt;</p>'
    assert A.sanitize_html('<p title="a&quot; onmouseover=&quot;alert(1)">x</p>') == '<p title="a&quot; onmouseover=&quot;alert(1)">x</p>'


def test_only_pictures_inside_the_message_are_shown():
    cid = {"logo@x": "data:image/png;base64,AAAA"}
    out = A.sanitize_html('<img src="cid:logo@x" alt="Logo" width="80"><img src="cid:other"><img src="//evil.example/t.gif">', cid)
    assert out == '<img src="data:image/png;base64,AAAA" alt="Logo" width="80"><img><img>'


def test_html_to_text():
    assert A.html_to_text("<style>p{}</style><p>Hello <b>there</b></p><script>x()</script><div>Second&nbsp;line</div>") == "Hello there\n\nSecond line"


def test_the_page_shows_html_only_in_a_scriptless_frame():
    js = (ROOT / "frontend" / "js" / "auromail.js").read_text(encoding="utf-8")
    assert 'f.setAttribute("sandbox", "allow-popups allow-popups-to-escape-sandbox")' in js
    assert "allow-scripts" not in js and "allow-same-origin" not in js and "innerHTML = m." not in js and "html: m." not in js
    assert "default-src 'none'; img-src data:; style-src 'unsafe-inline'" in js
    assert re.search(r'el\("pre", \{ class: "card aum-text", text: m\.text', js)


# ----------------------------------------------------------------------------- a mailbox on disk
@pytest.fixture
def box(tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("Maildir file names hold a colon, which Windows doesn't allow")
    monkeypatch.setattr(mail, "VMAIL", tmp_path / "vmail")
    monkeypatch.setattr(A, "STATE", tmp_path / "auromail.json")
    state = {"accounts": {ADDR: {"name": "Akella Miler", "suspend": {}}, "other@example.com": {}}, "domains": {"example.com": {}}}
    monkeypatch.setattr(mail, "load", lambda: state)
    monkeypatch.setattr(mail, "_require", lambda: None)
    monkeypatch.setattr(A, "_recalc", lambda a: None)
    monkeypatch.setattr(A, "_own", lambda p: None)
    md = tmp_path / "vmail" / "example.com" / "akella" / "Maildir"
    for sub in ("cur", "new", "tmp"):
        (md / sub).mkdir(parents=True)
    return md


def _deliver(md: Path, name: str, subject: str, body: str = "Hello", html: str = "", sub: str = "new", sender: str = "Sender <s@remote.example>", mtime: int = 0):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, ADDR, subject
    m["Message-ID"] = f"<{name.split(',')[0]}@remote.example>"
    m["Date"] = "Sun, 13 Dec 2026 23:40:02 +0000"
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    p = md / sub / name
    p.write_bytes(m.as_bytes())
    if mtime:
        os.utime(p, (mtime, mtime))
    return p


def test_list_read_and_mark_as_read(box):
    _deliver(box, "1000.M1P1.host,S=10", "Older", mtime=1000)
    _deliver(box, "2000.M2P2.host,S=10", "Newer", body="First line\nsecond", html="<p>First <b>line</b></p><script>alert(1)</script>", mtime=2000)
    r = A.list_messages(ADDR)
    assert [m["subject"] for m in r["messages"]] == ["Newer", "Older"]
    assert r["messages"][0] == {**r["messages"][0], "from": "Sender", "from_addr": "s@remote.example", "unread": True, "status": "waiting", "snippet": "First line second"}
    assert r["counts"]["folders"] == {"inbox": 2, "drafts": 0, "sent": 0, "spam": 0, "trash": 0} and r["counts"]["unread"] == 2
    m = A.get_message(ADDR, "inbox", "2000.M2P2.host,S=10")
    assert m["html"].strip() == "<p>First <b>line</b></p>" and m["text"].startswith("First line") and m["from"] == "Sender <s@remote.example>"
    assert m["reply"]["to"] == "s@remote.example" and m["reply"]["subject"] == "Re: Newer" and "> First line" in m["reply"]["body"]
    assert (box / "cur" / "2000.M2P2.host,S=10:2,S").exists() and not (box / "new" / "2000.M2P2.host,S=10").exists()
    assert A.list_messages(ADDR)["counts"]["unread"] == 1


def test_statuses_trash_restore_and_delete(box):
    _deliver(box, "1000.M1P1.host,S=10", "One", mtime=1000)
    _deliver(box, "2000.M2P2.host,S=10:2,RS", "Two", sub="cur", mtime=2000)
    _deliver(box, "3000.M3P3.host,S=10", "Three", mtime=3000)
    A.set_closed(ADDR, ["3000.M3P3.host,S=10", "nope.nope"], True)
    c = A.list_messages(ADDR)["counts"]["status"]
    assert c == {"waiting": 1, "answered": 1, "closed": 1}
    assert [m["subject"] for m in A.list_messages(ADDR, "inbox", "closed")["messages"]] == ["Three"]
    assert [m["subject"] for m in A.list_messages(ADDR, "inbox", "answered")["messages"]] == ["Two"]
    A.set_closed(ADDR, ["3000.M3P3.host,S=10"], False)
    assert A.list_messages(ADDR)["counts"]["status"]["waiting"] == 2

    with pytest.raises(A.AuroMailError, match="Trash first"):
        A.delete(ADDR, "inbox", ["1000.M1P1.host,S=10"])
    assert A.move(ADDR, "inbox", ["1000.M1P1.host,S=10"], "trash")["counts"]["folders"]["trash"] == 1
    assert (box / ".Trash" / "maildirfolder").exists() and (box / ".Trash" / "cur" / "1000.M1P1.host,S=10:2,").exists()
    assert A.move(ADDR, "trash", ["1000.M1P1.host,S=10"], "inbox")["counts"]["folders"] == {"inbox": 3, "drafts": 0, "sent": 0, "spam": 0, "trash": 0}
    A.move(ADDR, "inbox", ["1000.M1P1.host,S=10", "2000.M2P2.host,S=10"], "trash")
    assert A.delete(ADDR, "trash", ["1000.M1P1.host,S=10"])["deleted"] == 1
    assert A.delete(ADDR, "trash", everything=True)["counts"]["folders"]["trash"] == 0
    with pytest.raises(A.AuroMailError):
        A.move(ADDR, "inbox", ["3000.M3P3.host,S=10"], "sent")


def test_only_this_servers_mailboxes_and_only_real_message_names(box, monkeypatch):
    for bad in ("nobody@example.com", "akella@elsewhere.example", "not an address", "../../etc/passwd@example.com"):
        with pytest.raises(A.AuroMailError):
            A.list_messages(bad)
    with pytest.raises(A.AuroMailError, match="Unknown folder"):
        A.list_messages(ADDR, "../../../etc")
    secret = box.parent / "secret"
    secret.write_text("x")
    for bad in ("../secret", "..", "", "a/b", "cur/../../secret", "x" * 300):
        with pytest.raises(A.AuroMailError):
            A.get_message(ADDR, "inbox", bad)
    if hasattr(os, "symlink"):
        try:
            os.symlink(secret, box / "cur" / "9000.M9P9.host,S=1:2,S")
        except OSError:
            return
        assert A.list_messages(ADDR)["messages"] == []
    from backend import authz
    monkeypatch.setattr(authz, "domain_ok", lambda d: False)
    with pytest.raises(A.AuroMailError, match="your websites"):
        A.list_messages(ADDR)


def test_send_keeps_a_copy_and_marks_the_original_answered(box, monkeypatch):
    _deliver(box, "1000.M1P1.host,S=10", "Question")
    sent = {}

    def fake_run(argv, **kw):
        sent.update(argv=argv, data=kw["input"])
        return type("R", (), {"returncode": 0, "stderr": b""})()
    monkeypatch.setattr(A.subprocess, "run", fake_run)
    draft = A.save_draft(ADDR, "s@remote.example, half@", "", "Re: Question", "Working on it")["id"]
    assert A.list_messages(ADDR, "drafts")["messages"][0]["to"] == "s@remote.example"
    r = A.send(ADDR, "s@remote.example; Second <b@remote.example>", "", "Re: Question", "Here is the answér",
               {"folder": "inbox", "id": "1000.M1P1.host,S=10"}, draft)
    assert r["to"] == ["s@remote.example", "b@remote.example"]
    assert sent["argv"] == ["sendmail", "-i", "-f", ADDR, "--", "s@remote.example", "b@remote.example"]
    data = sent["data"].decode()
    assert "In-Reply-To: <1000.M1P1.host@remote.example>" in data and "From: Akella Miler <akella@example.com>" in data
    assert r["counts"]["folders"] == {"inbox": 1, "drafts": 0, "sent": 1, "spam": 0, "trash": 0}
    assert r["counts"]["status"] == {"waiting": 0, "answered": 1, "closed": 0}
    copy = next((box / ".Sent" / "cur").iterdir())
    assert copy.name.endswith(":2,S") and f",S={copy.stat().st_size}:" in copy.name
    assert "answér" in A.get_message(ADDR, "sent", copy.name.split(":2,")[0])["text"]


def test_a_report_the_panel_sent_is_kept_in_sent(box, monkeypatch, tmp_path):
    from backend import abuse
    monkeypatch.setattr(abuse, "CONF", tmp_path / "abuse.json")
    monkeypatch.setattr(mail, "installed", lambda: True)
    monkeypatch.setattr(mail, "configured", lambda: True)
    monkeypatch.setattr(mail, "hostname", lambda: "mail.example.com")
    monkeypatch.setattr(mail, "_public_ip", lambda: "203.0.113.9")
    monkeypatch.setattr(abuse, "lookup", lambda ip: {"contacts": ["abuse@isp.example"], "network": "ISP", "country": "", "suggestions": []})
    monkeypatch.setattr(abuse, "evidence", lambda ip, days=7: [{"ts": 1000, "source": "web firewall", "kind": "attack", "detail": "GET /.env"}])
    monkeypatch.setattr(abuse, "_body", lambda *a: "Evidence follows")
    monkeypatch.setattr(abuse.subprocess, "run", lambda argv, **kw: type("R", (), {"returncode": 0, "stderr": b""})())
    (tmp_path / "abuse.json").write_text('{"from": "%s", "reported": {}}' % ADDR)
    r = abuse.report("8.8.8.8")
    assert r["to"] == ["abuse@isp.example"] and r["from"] == ADDR
    copy = next((box / ".Sent" / "cur").iterdir())
    assert copy.name.endswith(":2,S")
    m = A.get_message(ADDR, "sent", copy.name.split(":2,")[0])
    assert "Abuse report: 8.8.8.8" in m["subject"] and "Evidence follows" in m["text"]
    assert A.keep_sent("nobody@example.com", b"x") is False  # not a mailbox here: nothing is written anywhere


def test_send_refuses_bad_input_and_header_injection(box, monkeypatch):
    monkeypatch.setattr(A.subprocess, "run", lambda *a, **k: pytest.fail("nothing may be sent"))
    for to in ("", "not-an-address", "a@b.example\nBcc: victim@x.example", "-oQ/tmp@x.example\r\nX: y"):
        with pytest.raises(A.AuroMailError):
            A.send(ADDR, to, "", "Hi", "Body")
    with pytest.raises(A.AuroMailError, match="empty"):
        A.send(ADDR, "a@b.example", "", " ", "")
    with pytest.raises(A.AuroMailError, match="at most"):
        A.send(ADDR, ",".join(f"u{i}@b.example" for i in range(60)), "", "Hi", "Body")
    msg = A._build(ADDR, ["a@b.example"], [], "Hi\r\nBcc: victim@x.example", "Body")
    assert "Bcc" not in msg and msg["Subject"] == "Hi Bcc: victim@x.example"
    mail.load()["accounts"][ADDR]["suspend"] = {"outgoing": True}
    with pytest.raises(A.AuroMailError, match="switched off"):
        A.send(ADDR, "a@b.example", "", "Hi", "Body")


def test_attachments_are_listed_and_named_safely(box):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = "s@remote.example", ADDR, "Files"
    m.set_content("See attached")
    m.add_attachment(b"<script>alert(1)</script>", maintype="text", subtype="html", filename='../../evil".html')
    (box / "new" / "5000.M5P5.host,S=10").write_bytes(m.as_bytes())
    got = A.get_message(ADDR, "inbox", "5000.M5P5.host,S=10")
    assert got["html"] == "" and got["text"].strip() == "See attached" and len(got["attachments"]) == 1
    name, data = A.attachment(ADDR, "inbox", "5000.M5P5.host,S=10", got["attachments"][0]["n"])
    assert "/" not in name and '"' not in name and not name.startswith(".") and data == b"<script>alert(1)</script>"
    with pytest.raises(A.AuroMailError):
        A.attachment(ADDR, "inbox", "5000.M5P5.host,S=10", 99)


def test_mailboxes_overview(box, monkeypatch):
    _deliver(box, "1000.M1P1.host,S=10", "One")
    monkeypatch.setattr(mail, "list_accounts", lambda: {"accounts": [{"address": ADDR, "name": ""}], "domains": ["example.com", "10.0.0.1"]})
    monkeypatch.setattr(mail, "installed", lambda: True)
    monkeypatch.setattr(mail, "configured", lambda: True)
    assert A.mailboxes() == {"mailboxes": [{"address": ADDR, "name": "", "messages": 1, "unread": 1}], "domains": ["example.com"], "messages": 1, "ready": True}


def test_read_only_accounts_cannot_read_mail():
    from backend import authz
    for path in ("/api/auromail", "/api/auromail/list", "/api/auromail/message", "/api/auromail/attachment"):
        assert authz._decide({"role": "viewer", "_caps": {}}, "GET", path)
        assert authz._decide({"role": "site", "_caps": {}}, "GET", path)
    assert authz._decide({"role": "viewer", "_caps": {}}, "POST", "/api/auromail/send")


def test_conversations_group_mail_by_person(box, monkeypatch):
    _deliver(box, "1000.M1P1.host,S=10", "Order", body="Where is my order?", sender="Ann <ann@remote.example>", mtime=1000)
    _deliver(box, "3000.M3P3.host,S=10", "Order", body="Any news?\n\nOn Sun, Ann wrote:\n> Where is my order?", sender="Ann <ann@remote.example>", mtime=3000)
    _deliver(box, "2000.M2P2.host,S=10:2,S", "Invoice", body="Paid", sub="cur", sender="bob@remote.example", mtime=2000)
    monkeypatch.setattr(A.subprocess, "run", lambda *a, **k: type("R", (), {"returncode": 0, "stderr": b""})())
    A.send(ADDR, "bob@remote.example", "", "Re: Invoice", "Thanks <b>Bob</b>", {"folder": "inbox", "id": "2000.M2P2.host,S=10"})
    p = A.people(ADDR)
    assert {x["contact"]: (x["messages"], x["status"], x["unread"]) for x in p["people"]} == \
        {"ann@remote.example": (2, "waiting", 2), "bob@remote.example": (2, "answered", 0)}
    assert p["chips"] == {"waiting": 1, "answered": 1, "closed": 0, "all": 2}
    bob = next(x for x in p["people"] if x["contact"] == "bob@remote.example")
    assert bob["last_out"] and bob["snippet"] == "Thanks <b>Bob</b>" and bob["name"] == "bob@remote.example"
    t = A.thread(ADDR, "Ann@Remote.example")
    assert [(m["out"], m["text"]) for m in t["messages"]] == [(False, "Where is my order?"), (False, "Any news?")]
    assert t["name"] == "Ann" and t["status"] == "waiting" and all(m["unread"] for m in t["messages"])
    assert A.people(ADDR)["people"][0]["unread"] == 0 or A.people(ADDR)["counts"]["unread"] == 0   # reading it marked it read
    t = A.thread(ADDR, "bob@remote.example")
    assert [m["out"] for m in t["messages"]] == [False, True] and t["messages"][1]["text"] == "Thanks <b>Bob</b>"
    A.set_closed(ADDR, ["1000.M1P1.host,S=10", "3000.M3P3.host,S=10"], True)
    assert A.people(ADDR)["chips"] == {"waiting": 0, "answered": 1, "closed": 1, "all": 2}
    for bad in ("", "nobody@remote.example", "x" * 400):
        with pytest.raises(A.AuroMailError):
            A.thread(ADDR, bad)


def test_own_words_drops_the_quoted_mail():
    assert A._own_words("Hello\n\n> old line\n> more") == "Hello"
    assert A._own_words("Yes.\n\n-----Original Message-----\nFrom: x") == "Yes."
    assert A._own_words("> only a quote") == "> only a quote"


def test_the_conversation_view_never_puts_mail_text_into_markup():
    js = (ROOT / "frontend" / "js" / "auromail.js").read_text(encoding="utf-8")
    chat = js[js.index("async function viewChat"):js.index("one mailbox, one folder")]
    assert 'el("div", { class: "aum-btext", text: m.text' in chat
    assert "innerHTML = t." not in chat and "innerHTML = m." not in chat and "html: m." not in chat and "html: t." not in chat and "html: x." not in chat
