"""Frontend: every script parses, and the API helpers point at routes that exist."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from backend.app import app

JS = sorted((Path(__file__).resolve().parent.parent / "frontend" / "js").glob("*.js"))


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js not installed")
@pytest.mark.parametrize("path", JS, ids=lambda p: p.name)
def test_js_parses(path):
    r = subprocess.run(["node", "--check", str(path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_api_js_routes_exist():
    api = (Path(__file__).resolve().parent.parent / "frontend" / "js" / "api.js").read_text(encoding="utf-8")
    routes = [re.compile("^" + re.sub(r"\{[^}]+\}", "[^/]+", r.path) + "$") for r in app.routes if hasattr(r, "path")]
    used = set()
    for m in re.finditer(r"[\"'`](/api/[^\"'`?]*)", api):
        path = re.sub(r"\$\{[^}]+\}", "x", m.group(1)).rstrip("/")
        if path:
            used.add(path)
    missing = sorted(p for p in used if not any(rx.match(p) for rx in routes))
    assert not missing, f"api.js calls routes the backend doesn't have: {missing}"


def test_login_401_detail_reaches_the_login_form():
    """2FA sign-in: /api/login answers 401 "otp_required" to ask for the code. The fetch wrapper must pass
    that detail on as the error message (1.0.4–1.1.7 replaced every 401 with "Not authenticated", so the
    code field never appeared and owners with 2FA were locked out)."""
    api = (Path(__file__).resolve().parent.parent / "frontend" / "js" / "api.js").read_text(encoding="utf-8")
    block = api[api.index("res.status === 401"):api.index("err.status = 401")]
    assert "detail" in block and "res.json()" in block
    login = (Path(__file__).resolve().parent.parent / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    assert 'err.message === "otp_required"' in login


FRONT = Path(__file__).resolve().parent.parent / "frontend"


def test_about_page_proposes_server_updates_beside_the_panel_version():
    """Preferences → About & Updates: the server's apt updates (security first) sit beside the panel's own
    version, with one click to install them, a switch for nightly security updates, and a way to the
    Updates page or Crontab; every kept version can be put back from one picker; "up to date" is a
    notice that slides in at the right instead of another card."""
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    about = app_js[app_js.index("function viewAbout("):app_js.index("function viewLanguage(")]
    for needle in ("API.updates()", "API.updatesInstall(", "API.updatesRefresh()", 'API.updatesAuto(true, "security"',
                   'navigate("cron")', 'navigate("updates")', "API.aboutRollback(", "about-back-prev",
                   "popNotice({ title: \"You're up to date\""):
        assert needle in about, needle
    assert "card about-result" not in about  # the old inline "you're up to date" card is gone
    assert "function popNotice(" in app_js and '"aria-label": "Close"' in app_js
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    for cls in (".about-grid {", ".about-col {", ".about-srv.bad", ".about-back-row {", ".pop-notice {", ".pop-notice.out", "@keyframes popOut"):
        assert cls in css, cls


def test_dashboard_tool_tiles_keep_one_line_per_tool():
    """All tools: every group uses the same column width and a tool's name never wraps (the old 200px
    columns left ~110px for the label, so "Manage Databases" broke onto two lines next to one-liners)."""
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    last = css.rindex(".tile-grid { grid-template-columns: repeat(")
    assert re.search(r"minmax\((2[3-9]\d|[3-9]\d\d)px, 1fr\)", css[last:last + 200]), "tile columns too narrow"
    rule = css[css.index(".tile-grid .tile-label {"):]
    rule = rule[:rule.index("}")]
    assert "white-space: nowrap" in rule and "text-overflow: ellipsis" in rule


def test_dashboard_all_tools_header_keeps_reset_layout_on_the_right():
    """Dashboard: "All tools" and "Reset layout" share one header row between the cards and the tool
    panels (title left, button right, padded like the panel titles) instead of a lone button above the cards."""
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    assert 'class: "dash-section-row" }, [el("h2", { class: "section-title dash-section", text: "All tools" }), resetBtn]' in app_js
    assert 'class: "dash-tools"' not in app_js and ".dash-tools" not in css
    rule = css[css.index(".dash-section-row {"):]
    rule = rule[:rule.index("}")]
    assert "justify-content: space-between" in rule and "padding: 0 20px" in rule


def test_applications_section_opens_on_an_overview_of_everything_installed():
    """Applications: the section lands on an Overview that lists every installed thing (App Installer apps,
    Docker apps, WordPress sites) with a way to open and manage each, plus the doors to add more. The
    duplicate "WordPress" tab is gone (the page stays at #/wordpress and highlights App Installer)."""
    html = (FRONT / "index.html").read_text(encoding="utf-8")
    nav = html[html.index('<div class="nav-group">Applications</div>'):html.index('<div class="nav-group">Software</div>')]
    views = re.findall(r'data-view="([a-z]+)"', nav)
    assert views == ["apphub", "appstore", "dockerapps", "wptoolkit"], views
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    assert "apphub: viewAppHub," in app_js and 'apphub: "Applications",' in app_js
    assert 'view === "app" || view === "wordpress" ? "appstore"' in app_js
    hub = app_js[app_js.index("function viewAppHub("):app_js.index("function viewAppPage(")]
    for needle in ("appStatus(true)", "API.docker()", "appCatalog()", 'navigate("appstore")', '"dockerapps"', '"wptoolkit"', 'navigate("wordpress")', '{ arg: "mine" }', "Installed on this server", "need a look", "Nothing installed yet", "Finish setup", "const dkTrouble = "):
        assert needle in hub, needle
    assert '{ label: "Applications Overview", icon: "apps", view: "apphub" }' in app_js
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    for cls in (".ah-hero {", ".ah-stat {", ".ah-start {", ".ah-go {", ".ah-attn {", ".ah-chip.active"):
        assert cls in css, cls


def test_docker_container_actions_queue_up_with_a_panel_at_the_right():
    """Docker: Stop/Start/Restart clicks are queued and run one at a time; a slide-in panel at the right shows
    each container as "In queue to stop", then "Stopping…", then "Stopped" (or the error)."""
    ops_js = (FRONT / "js" / "ops.js").read_text(encoding="utf-8")
    assert "const dkQueue = {" in ops_js and "In queue to ${j.action}" in ops_js and '"Working on your containers"' in ops_js
    assert "dkQueue.add({ key: `${c.name}:${action}`" in ops_js
    assert 'act(c, "stop")' in ops_js and 'act(c, "start")' in ops_js and 'act(c, "restart")' in ops_js
    assert "API.dockerAction(c.name, action)" in ops_js
    assert 'class: "pop-notice dk-queue"' in ops_js  # same slide-in look as the "You're up to date" notice
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    assert ".dk-q.working .dk-q-dot" in css and "@keyframes dkSpin" in css


def test_local_site_dialog_lets_you_pick_html_www_or_any_folder():
    """Domains: a local site's folder is chosen with a switch: inside the web root (html, highlighted), a folder of
    its own next to the other sites (www), or any folder typed by hand; the path is built from that choice."""
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    seg = app_js[app_js.index('id="nf-where"'):app_js.index("function viewDomainManage(")]
    for needle in ('["html", ', '["www", ', '["custom", ', 'class: "nf-hl"', "API.folderSiteCreate(n, folderPath())",
                   "Enter the folder for the site", "Pick a folder"):
        assert needle in seg, needle
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    assert ".nf-hl" in css and ".dm-prefix span[hidden]" in css


def test_interface_languages_ship_as_dictionaries():
    """Change Language: a dictionary per language, applied where text is made; English stays the fallback."""
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    langs = re.findall(r'\["([a-zA-Z-]+)", "[^"]+", "[^"]+"\]', app_js[app_js.index("const LANGS = ["):app_js.index("const I18N = ")])
    assert langs[0] == "en" and {"es", "de", "ru", "uk", "pl", "fr", "it", "pt-BR", "tr", "zh-CN", "ja", "hi"} <= set(langs)
    for lang in langs[1:]:
        d = json.loads((FRONT / "i18n" / f"{lang}.json").read_text(encoding="utf-8"))
        assert d["Preferences"] and d["Sign in"] and d["Save"] and d["Password & Security"], lang
    assert "const h = attrs.raw ? (s) => s : (s) => tr(host(s));" in app_js and "t.textContent = tr(host(msg));" in app_js
    assert 'tr(TITLES[view] || view)' in app_js and "translateStatic(document.body)" in app_js
    assert 'class: `lang-opt' in app_js


def test_preferences_pages_got_their_depth():
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    for s in ("More ways to protect this panel", "Turn on two-factor", 'navigate("security")', "Account name", "You're ${r.username} from now on",
              "Mailboxes on this server", "API.contactSuggestions()", "Previous build", "Go back to ${prev.label}", "none kept"):
        assert s in app_js, s
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    for c in (".ps-grid {", ".ct-chip {", ".lang-opt {", ".about-back-prev {", ".u-legend {", ".am-mail-item {", ".mx-sel {", ".dk-gone {", ".fm-trash td"):
        assert c in css, c
    assert "align-items: stretch; margin-bottom: 16px; }\n.about-grid > .about-card { display: flex" in css


def test_users_page_two_factor_delete_dialog_and_no_native_prompts():
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    users = app_js[app_js.index("function viewUsers("):app_js.index("\n  function ", app_js.index("function viewUsers(") + 10)]
    assert "confirmInline" not in users and "promptInline" not in users
    for s in ("API.userTwofa()", "API.userTwofaEnroll(u.name)", "API.userTwofaConfirm(u.name, code.value.trim())", "API.userTwofaDisable(u.name)",
              "API.userDelete(u.name, rm.checked, bk.checked)", "u.home_owner", "openModal(`Delete user ${u.name}`", "SSH on", "Panel ${tf.panel.enabled"):
        assert s in users, s


def test_small_fixes_everywhere():
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    ops_js = (FRONT / "js" / "ops.js").read_text(encoding="utf-8")
    extras = (FRONT / "js" / "extras.js").read_text(encoding="utf-8")
    mail_js = (FRONT / "js" / "mail.js").read_text(encoding="utf-8")
    assert 'if (n == null) return "n/a";' in app_js and '|| ", "' not in app_js   # the lost dash: no stray commas
    assert 'popNotice({ title: "Panel HTTPS is on"' in app_js
    assert 'tbl.classList.add("fm-trash")' in app_js and 'm.classList.add("em-modal")' in app_js
    assert ".filter((j) => j.live).length + (S.f2b.other_jails || []).length)} jails" in ops_js   # only running jails are counted
    assert 'sr-glow' in ops_js and 'fetch("/api/secreport/html"' in ops_js
    assert 'a.state === "missing"' in ops_js and 'API.dockerCtl(a.name, "start")' in ops_js and "Forget" in ops_js
    assert "onRange" in extras and 'class: "mx-sel"' in extras and "Selected: ${f(from)} to ${f(to)}" in extras
    assert "remoteAccounts(remoteBox)" in mail_js and "API.mailRemoteAdd(data)" in mail_js and "password never stored here" in mail_js
    assert "mailGuard(guardBox)" in mail_js and 'jails.forEach((j) => { jl[j.id] = { enabled, maxretry: +sel.value' in mail_js
    assert "inboxMenu.start();" in app_js and "API.mailInbox()" in app_js and 'text: "View all"' in app_js and "API.mailInboxClear(ids)" in app_js
    html = (FRONT / "index.html").read_text(encoding="utf-8")
    assert 'id="am-mail"' in html and 'id="avatar-dot"' in html


def test_instawaff_is_one_page_for_the_firewall_and_the_ban_list():
    """Security → InstaWAFF: the WAF and the ban list merged. Attacker text is shown as text only (never HTML),
    every feature of the two old pages is there, and it can be searched, paged, investigated and reported from."""
    extras = (FRONT / "js" / "extras.js").read_text(encoding="utf-8")
    view = extras[extras.index("function viewInstaWaff("):extras.index("//  Domains → Dynamic DNS")]
    assert "html:" not in view and "innerHTML =" not in view.replace('innerHTML = ""', "")   # attacker text is never rendered as HTML
    for s in ("API.waf()", "API.instaban()", "API.wafSave(data)", "API.wafTest()", "API.wafAllow(r.id, r.msg)", "API.wafRestore(id)", "API.wafEvents(hours, \"\", IW_MAX)",
              "API.instabanSettings(patch)", "API.instabanAdd(pat.value, kind.value, note.value)", "API.instabanImport(ta.value)", "API.instabanDelete(p.id)", "API.instabanClear()",
              "API.instabanBehavior(", "API.instabanExport()", "API.guardBan(ip,", "API.guardUnban(ip)", "reportIp(h.ip, load)", "reportIp(ip, loadEvents)", "ipCard(h.ip, load)", "ipCard(ip, loadEvents)",
              'raw: true, text: p.pattern', "paranoia", "threshold", "sites_off", "trusted", "server_ips", "panel_trusted"):
        assert s in view, s
    for tab in ("Overview", "Attacks", "Bans", "Detection", "Exceptions", "Rule level"):
        assert f'"{tab}"]' in extras, tab
    assert 'IW_CATS = [["app", "Application firewall"], ["knocks", "Knocks"], ["other", "Other"]]' in extras
    assert "IW_SIZES = [100, 300, 500, 1000, 5000]" in extras and 'value: "custom", text: "Custom"' in view   # page sizes, and any number
    assert "words().every((w) => t.includes(w))" in view                                                    # search: an address or any text
    assert 'type: "checkbox"' not in view and view.count("sw(") >= 7                                         # switches, not checkmarks
    assert "instawaff: viewInstaWaff" in extras and "modsec: (root) => viewInstaWaff(" in extras and "instaban: (root) => viewInstaWaff(" in extras
    assert "function viewWaf(" not in extras and "function viewInstaBan(" not in extras
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    assert 'instawaff: "InstaWAFF"' in app_js and '{ label: "InstaWAFF", icon: "shield", view: "instawaff" }' in app_js
    assert 'view: "modsec" }' not in app_js and 'view: "instaban" }' not in app_js
    index = (FRONT / "index.html").read_text(encoding="utf-8")
    assert 'data-view="instawaff"' in index and 'data-view="modsec"' not in index and 'data-view="instaban"' not in index
    ops = (FRONT / "js" / "ops.js").read_text(encoding="utf-8")
    assert '["ib", API.instaban]' in ops and 'view: "instawaff"' in ops and 'view: "instaban"' not in ops


def test_activity_cleanup_in_the_interface():
    """Activity Log has a Clean up dialog whose copy goes to the Recycle Bin."""
    ops = (FRONT / "js" / "ops.js").read_text(encoding="utf-8")
    assert "API.auditPurge(mode, 30, keep.checked)" in ops and "Keep a copy in the Recycle Bin" in ops


def test_wordpress_toolkit_can_uninstall_a_site():
    ops = (FRONT / "js" / "ops.js").read_text(encoding="utf-8")
    assert 'btn("Uninstall", () => uninstallWp(d)' in ops and "API.appRemove2(d.path, db.checked, false)" in ops
    assert "Also delete its database and database user" in ops


def test_nginx_waf_card_says_when_nothing_is_protecting():
    js = (FRONT / "js" / "nginx.js").read_text(encoding="utf-8")
    assert "API.nginxWaf()" in js and "API.nginxWafInstall()" in js and "API.nginxWafMode(m)" in js
    assert "so don't assume these sites are protected" in js and "nothing is checking requests" in js


def test_caddy_page_is_wired_and_never_builds_html():
    js = (FRONT / "js" / "caddy.js").read_text(encoding="utf-8")
    assert '{ label: "Caddy Websites", icon: "globe", view: "caddy" }' in (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    assert (FRONT / "index.html").read_text(encoding="utf-8").index("/js/caddy.js") < (FRONT / "index.html").read_text(encoding="utf-8").index("/js/app.js")
    assert "Nothing is checking requests to these sites" in js
    for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "html:"):
        assert unsafe not in js, unsafe


def test_nginx_page_is_wired_and_never_builds_html():
    js = (FRONT / "js" / "nginx.js").read_text(encoding="utf-8")
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    html = (FRONT / "index.html").read_text(encoding="utf-8")
    assert html.index("/js/nginx.js") < html.index("/js/app.js")
    assert '{ label: "Nginx Websites", icon: "globe", view: "nginx" }' in app_js and 'nginx: "Nginx Websites"' in app_js
    for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "html:"):
        assert unsafe not in js, unsafe




def test_postgres_command_uses_localhost_unless_remote_access_is_on():
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    start = app_js.index("const pgConnect =")
    line = app_js[start:app_js.index("\n", start)]
    assert line.index("psql -h localhost") < line.index("Allow connections from other computers") < line.index("psql -h ${location.hostname}")
    assert app_js.count("psql -h ") == 2


def test_settings_form_can_show_fields_only_for_certain_values():
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    form = app_js[app_js.index("function settingsForm("):]
    assert 'f.type === "note"' in form and "conditional.push" in form and 'addEventListener("change", showHide)' in form


def test_domains_is_one_page_for_every_web_server():
    """Domains must not insist on Apache. Websites on Apache, Nginx and Caddy are rows of one list, each marked with
    its server (A, N, C), and a server with no web server at all is offered all three."""
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    needs = app_js[app_js.index("const VIEW_NEEDS = {"):app_js.index("const SOFT_WHY")]
    assert "vhosts:" not in needs
    hub = app_js[app_js.index("async function viewDomains(root)"):app_js.index("function viewApacheDomains(root, ext)")]
    for s in ("API.nginxStatus()", "API.caddyStatus()", 'API.requires(["apache"])', "viewApacheDomains(body, ext)", "noApache: !have.apache",
              "webServerPick(ap, again, !!lt)", "Pick a web server for your domains", "API.sysappInstall(s.id, sw, port)", 'API.sysappControl(s.id, "start", swap)',
              'wsMark("lighttpd")', "installed outside this panel"):
        assert s in hub, s
    # no block of its own per server under the list, and no "Apache, Websites on Apache" heading
    assert "embedded: true" not in hub and "ws-head" not in app_js and "Websites on ${" not in app_js
    lst = app_js[app_js.index("function viewApacheDomains(root, ext)"):app_js.index("function createDomainModal(")]
    for s in ("function otherRows(q)", "wsMark(id)", 'wsMark("apache"), " ", s.server_name', "[...rows, ...more]", "function drawServers()", "function newDomain()",
              "tools.siteForm(s, load)", "tools.deleteDialog(s, load)", "API.nginxSiteEnable", "API.caddySiteEnable",
              # http://<this server>/<name> works without Apache too
              "function folderSectionOther(q)", "API.webFolders()", "API.webFolderCreate(", "API.webFolderRemove("):
        assert s in lst, s
    # No block about the servers above the list: a gear next to "Create a New Domain" leads to System Applications.
    assert 'navigate("sysapps") }, icon("packages", 18))' in lst and "ws-bar" not in app_js and "ws-switch" not in app_js and "sysappSwitch" not in app_js
    assert "const stoppedPill = (id) =>" in lst and "apacheDown()" in lst and lst.count('stoppedPill("apache")') == 3      # websites and folder sites
    # access can be switched off and on again, per website and per folder site, and "Show nothing by IP" has a way back
    for s in ('API.siteToggle(s.system ? s.conf : s.server_name, "enabled", !s.enabled)', "API.folderSiteEnabled(f.name, f.enabled === false)", "access off"):
        assert s in lst, s
    assert "API.sitesBareOpen()" in app_js and "Turn access by IP on" in app_js
    assert "nginxTools: { siteForm, certDialog, wordpressDialog, logsDialog, deleteDialog, wafDialog }" in (FRONT / "js" / "nginx.js").read_text(encoding="utf-8")
    assert "caddyTools: { siteForm, logsDialog, deleteDialog }" in (FRONT / "js" / "caddy.js").read_text(encoding="utf-8")
    for f in ("nginx.js", "caddy.js"):
        assert 'display:flex;gap:8px;align-items:center' not in (FRONT / "js" / f).read_text(encoding="utf-8")   # the tick boxes sat far from their text


def test_apache_tools_do_not_push_apache_onto_an_nginx_server():
    """A page built for Apache, opened on a server whose websites run on Nginx or Caddy, says where the same job is
    done there. Offering "Install Apache" would land it on a port that is taken."""
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    gate = app_js[app_js.index("async function requireGate("):app_js.index("const APACHE_TOOL_ELSEWHERE")]
    assert 'st.web_servers) || []).filter((w) => w.id !== "apache")' in gate
    assert "wantsApache && others.length ? apacheToolCard(view, others) : requireCard(" in gate
    card = app_js[app_js.index("const APACHE_TOOL_ELSEWHERE"):app_js.index("function requireCard(")]
    # Statistics are not on the list: they read Nginx and Caddy logs too, so the page opens.
    assert 'spec.anyWeb && others.some((w) => w.id === "nginx" || w.id === "caddy")) return render(root);' in gate
    assert 'visitors: { need: ["apache"], anyWeb: true }' in app_js and "visitors:" not in card
    for view in ("revproxy", "redirects", "ssl", "autossl", "instawaff", "modsec", "appstore", "app", "wordpress", "phpver"):
        assert re.search(rf"\b{view}:", card), view
    assert "works with Apache" in card and 'navigate("vhosts")' in card and 'navigate("sysapps")' in card and "requireInstall" not in card


def test_auromail_opens_on_the_mailboxes_and_moves_around_in_place():
    """AuroMail starts with the list of mailboxes, a click opens one, and folders switch without a reload."""
    js = (FRONT / "js" / "auromail.js").read_text(encoding="utf-8")
    assert 'if (!address || address === "boxes") return viewHome(root);' in js and "chatHome" not in js
    assert "aum-switch" not in js and '" All mailboxes"' in js                       # no drop-down of mailboxes
    assert "history.pushState(" in js and "host.replaceChildren(next)" in js         # the next screen is swapped in, nothing blanks out
    assert 'returnTo = [address, "with", contact]' in js                             # back from a message returns to its conversation
    assert '(state.auroStatus || "all")' in js and '"waiting") : "all"' not in js
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    assert "tab-aurora" not in app_js and "tab-aurora" not in css                    # a tab like the others
    assert ".da-form .em-rcard { align-items: flex-start; }" in css and 'class: "da-form"' in (FRONT / "js" / "mail.js").read_text(encoding="utf-8")


def test_applications_overview_numbers_show_the_list_and_a_missing_app_can_be_removed():
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    hub = app_js[app_js.index("function viewAppHub(root)"):app_js.index("function viewAppPageRoute(root)")]
    # "4 web apps" used to open the App Installer: it shows those four in the list on this page
    assert "const showInstalled = (kind, view) =>" in hub and "(n ? showInstalled(kind, view) : navigate(view))" in hub
    # an app whose folder is gone had no way off the list
    assert "x.missing ? el(\"button\", { class: \"btn btn-sm btn-danger\"" in hub and "API.appRemove2(x.path, db.checked, false)" in hub


def test_a_new_domain_goes_on_the_running_web_server_without_asking():
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    nd = app_js[app_js.index("    function newDomain() {"):app_js.index("    // Folder sites on a server without Apache:")]
    assert "on which web server?" not in app_js and "ws-pick" not in app_js
    assert "up.find((p) => p[3]) || up[0]" in nd and 'navigate("sysapps")' in nd


def test_access_by_ip_is_a_quiet_line_with_a_gear():
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    note = app_js[app_js.index("  function bareNote(parent, bare, reload) {"):app_js.index("  // Web servers can run side by side")]
    assert 'class: "dm-note dm-ipnote"' in note and "API.sitesBareOpen()" in note and "API.sitesBareClose()" in note
    assert 'gearBtn("Access by IP address", dialog)' in note and "parent.append(node)" in note      # a gear, at the bottom
    assert "Turn access by IP back on" not in app_js and 'gearBtn("Lighttpd settings"' in app_js


def test_a_folder_site_goes_on_the_running_server_and_keeps_its_mark():
    """Apache installed but stopped, Caddy running: "New folder site" makes it on Caddy, and it is listed with a C."""
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    assert 'const newFolderSite = () => (folderServer() === "apache" ? createDomainModal("folder") : otherFolderCreate());' in app_js
    sec = app_js[app_js.index("    function folderSection(q) {"):app_js.index("    let folders = { sites: [] }")]
    assert "onclick: newFolderSite" in sec and "...theirs.map((f) => otherFolderRow(f, f.server, 4))," in sec and "f.owned" in sec
    row = app_js[app_js.index("    const otherFolderRow = (f, srv, cols) =>"):app_js.index("    function folderSectionOther(q) {")]
    assert "shadowBtn(`folder:${f.name}`)" in row and "disabled: true" in row            # shadow copies; the file list switch is Apache's


def test_a_new_website_on_nginx_or_caddy_can_be_a_folder_on_the_ip_address():
    """ "I cannot create ip/website1": the form only took a domain name."""
    for name in ("nginx.js", "caddy.js"):
        js = (FRONT / "js" / name).read_text(encoding="utf-8")
        form = js[js.index("  function siteForm(site, after) {"):]
        assert "API.webFolderCreate(lname.value.trim())" in form and "if (local && !editing)" in form and "editing ? null : kind" in form
        # the domain typed into "Other names" by mistake is taken as the name
        assert "if (!editing && !name.value.trim() && others.length) { name.value = others.shift();" in form


def test_about_page_has_a_support_panel_under_the_two_cards():
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    assert 'class: "card about-support"' in app_js and '[icon("coffee", 17), el("span", { text: "Buy me a coffee" })]' in app_js
    assert "[server, backCard()]), support])" in app_js and "about-coffee" not in app_js        # one panel, not a line of text
    assert ".about-support { grid-column: 1 / -1;" in css and ".about-support-btn { width: 100%; }" in css      # full width; button stacks on a phone
    # .btn:hover repaints the background, so the button says its own colours for hover too
    assert ".about-support-btn, .about-support-btn:hover { background: linear-gradient(180deg, #fcd34d, #f59e0b) !important; color: #2a1a02 !important; }" in css


def test_global_security_cards_and_strip():
    ops = (FRONT / "js" / "ops.js").read_text(encoding="utf-8")
    app_js = (FRONT / "js" / "app.js").read_text(encoding="utf-8")
    css = (FRONT / "css" / "style.css").read_text(encoding="utf-8")
    # a card: the title on one line, then the state bottom left and a gear bottom right (no "Open" text)
    assert 'el("div", { class: "gs-foot" }, [slot, el("span", { class: "gs-gear", title: "Open" }, icon("gear", 16))])' in ops
    assert "gs-open" not in ops and ".gs-grid > .gs-card { margin: 0; }" in css
    # every card icon exists, a missing one draws as a dot
    start = ops.index("const TOOLS = [", ops.index("async function viewGlobalSecurity"))
    for name in re.findall(r'view: "\w+", icon: "(\w+)"', ops[start:ops.index("];", start)]):
        assert re.search(rf"^\s+{name}: '", app_js, re.M), name
    # the strip: a ring with the count and one chip per core protection
    assert 'class: "card gs-hero"' in ops and 'class: "gs-chips"' in ops and "gs-ring-fg" in ops and ".gs-chip.off" in css


def test_a_request_in_the_ip_dialog_opens_whole():
    """The request column is cut to fit: a click shows the whole request, who asked and where from."""
    js = (Path(__file__).resolve().parent.parent / "frontend" / "js" / "extras.js").read_text(encoding="utf-8")
    part = js[js.index("const openReq"):js.index("// actions", js.index("const openReq"))]
    assert "mx-req-open" in part and "openReq(ev.currentTarget, r)" in part
    assert 'part("Request", line)' in part and 'part("Identifies as", r.ua)' in part and "Copy request" in part
    css = (Path(__file__).resolve().parent.parent / "frontend" / "css" / "style.css").read_text(encoding="utf-8")
    rule = css[css.index(".mx-req-val {"):]
    assert "overflow-wrap: anywhere" in rule[:rule.index("}")]
