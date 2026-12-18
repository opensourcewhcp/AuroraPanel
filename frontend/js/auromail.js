/* AuroraPanel, AuroMail: read, write and answer the mail of this server's own mailboxes.
   Loaded before app.js; app.js calls window.AuroraAuroMail(ui) once with its helpers.
   Everything a message says is put on the page as text. An HTML message is cleaned on the server and then
   shown in a sandboxed frame that cannot run scripts or load anything from outside the message. */
window.AuroraAuroMail = (ui) => {
  "use strict";
  const { el, icon, btn, pill, toast, API, navigate, state, openModal, closeModal, copyText, genPassword } = ui;

  const FOLDERS = [["inbox", "Inbox", "inbox"], ["drafts", "Drafts", "mime"], ["sent", "Sent", "send"], ["spam", "Spam", "spam"], ["trash", "Trash", "trash"]];
  const STATUS = [["waiting", "Waiting for an answer"], ["answered", "Answered"], ["closed", "Closed"], ["all", "All"]];
  const STATUS_PILL = { waiting: ["waiting for an answer", "warn"], answered: ["answered", "good"], closed: ["closed", "dim"] };
  const MODES = [["chat", "Conversations"], ["list", "All emails"]];
  const QUOTAS = [[250, "250 MB"], [1024, "1 GB"], [5120, "5 GB"], [0, "Unlimited"]];

  const hue = (s) => { let h = 0; for (const c of String(s)) h = (h * 31 + c.charCodeAt(0)) % 360; return h; };
  const avatar = (who, big) => el("span", { class: `em-av aum-av${big ? " big" : ""}`, style: `--h:${hue(who || "?")}`, text: (String(who || "?").trim()[0] || "?").toUpperCase() });
  const VIEW = "auromail", TITLE = "AuroMail";
  const open = (...parts) => navigate(VIEW, { arg: parts.filter(Boolean).join(":") || undefined });
  const count = (n) => `${n} message${n === 1 ? "" : "s"}`;
  const when = (ts) => {
    const d = new Date(ts * 1000), now = new Date();
    if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
    return d.toLocaleDateString(undefined, d.getFullYear() === now.getFullYear() ? { month: "short", day: "numeric" } : { year: "numeric", month: "short", day: "numeric" });
  };
  const crumbs = (...items) => el("div", { class: "aum-crumbs" }, items.flatMap((it, i) => {
    const last = i === items.length - 1;
    const node = last ? el("span", { class: "aum-crumb on", text: it[0] }) : el("a", { class: "aum-crumb", href: "#", text: it[0], onclick: (e) => { e.preventDefault(); it[1](); } });
    return i ? [el("span", { class: "aum-sep", text: "/" }), node] : [node];
  }));
  const addrText = (address) => { const [u, d] = String(address).split("@"); return el("span", { class: "aum-addr" }, [el("b", { text: u }), el("span", { text: "@" + (d || "") })]); };
  const fail = (root, e) => { root.innerHTML = ""; root.append(el("div", { class: "card aum-msg" }, [icon("error", 20), el("span", { text: e.message })])); };
  // A question asked inside the page, with one clear button.
  function ask(title, text, label, run) {
    const go = el("button", { class: "btn btn-danger", onclick: async () => {
      go.disabled = true;
      try { await run(); closeModal(); } catch (e) { toast(e.message, "bad"); go.disabled = false; }
    } }, [icon("trash", 14), el("span", { text: label })]);
    openModal(title, el("p", { class: "muted", text }), [go]);
  }

  // ------------------------------------------------------------------ every mailbox
  async function viewHome(root) {
    let d;
    try { d = await API.auroMail(); } catch (e) { return fail(root, e); }
    root.innerHTML = "";
    const tile = (n, label) => el("div", { class: "aum-stat" }, [el("b", { text: String(n) }), el("span", { text: label })]);
    if (d.mailboxes.length) root.append(crumbs([TITLE, () => open()], ["Mailboxes"]));
    root.append(el("div", { class: "em-head" }, [
      el("div", { class: "em-head-txt" }, [el("h2", { text: "Mailboxes" }), el("p", { class: "muted", text: "Read, write and answer the mail of every mailbox on this server. No mailbox password needed." })]),
      el("div", { class: "aum-stats" }, [tile(d.mailboxes.length, "Mailboxes"), tile(d.messages, "Messages")]),
    ]));
    if (!d.ready) {
      root.append(el("div", { class: "card em-empty" }, [el("span", { class: "em-empty-ico" }, icon("mail", 26)), el("b", { text: "The mail server isn't set up yet" }),
        el("p", { class: "muted", text: "Install it under Email, then come back here to read and write mail." }), btn("Open Email", () => navigate("email"), "btn-primary")]));
      return;
    }

    // ---- new mailbox
    const name = el("input", { type: "text", placeholder: "name", autocomplete: "off", spellcheck: "false" });
    const dom = d.domains.length ? el("select", {}, d.domains.map((x) => el("option", { value: x, text: "@" + x })))
      : el("input", { type: "text", placeholder: "example.com", autocomplete: "off", spellcheck: "false" });
    const pass = el("input", { type: "text", placeholder: "Blank = made for you", autocomplete: "off", spellcheck: "false" });
    const quota = el("select", {}, QUOTAS.map(([v, l]) => el("option", { value: String(v), text: l })));
    quota.value = "1024";
    const create = el("button", { class: "btn btn-primary", text: "Create mailbox", onclick: async () => {
      const address = `${name.value.trim().toLowerCase()}@${dom.value.trim().toLowerCase().replace(/^@/, "")}`;
      if (!name.value.trim() || address.endsWith("@")) return toast("Enter a name and a domain for the mailbox", "bad");
      const made = !pass.value;
      const password = pass.value || genPassword();
      create.disabled = true;
      try {
        const r = await API.mailAccountCreate({ address, password, quota_mb: +quota.value });
        if (made) {
          openModal(`${r.address} is ready`, el("div", { class: "em-form" }, [
            el("p", { class: "muted", text: "This is its password for mail apps and webmail. It is shown only now, so keep it somewhere safe." }),
            el("code", { class: "aum-pass", text: password })]), [btn("Copy", async () => toast(await copyText(password) ? "Password copied" : "Copy failed", "good"), "btn-primary")]);
        } else toast(`${r.address} created`, "good");
        viewHome(root);
      } catch (e) { toast(e.message, "bad"); create.disabled = false; }
    } });
    const lab = (text, node) => el("label", { class: "aum-field" }, [el("span", { text }), node]);
    root.append(el("div", { class: "card aum-new" }, [
      el("h3", { text: "New mailbox" }),
      el("div", { class: "aum-new-row" }, [lab("Address", el("div", { class: "aum-addrin" }, [name, dom])), lab("Password", pass), lab("Quota", quota), create]),
      el("p", { class: "dm-hint", text: "Leave the password blank and a strong one is made for you and shown once." }),
    ]));

    // ---- the mailboxes
    const list = el("div", { class: "card aum-boxes" }, [el("h4", { class: "aum-cap", text: "Mailboxes" })]);
    if (!d.mailboxes.length) list.append(el("p", { class: "muted aum-none", text: "No mailboxes yet. Create the first one above." }));
    d.mailboxes.forEach((b) => list.append(el("div", { class: "aum-box" }, [
      avatar(b.address),
      el("a", { class: "aum-box-name", href: "#", onclick: (e) => { e.preventDefault(); open(b.address); } }, addrText(b.address)),
      b.unread ? pill(`${b.unread} unread`, "warn") : el("span", {}),
      el("span", { class: "muted aum-box-n", text: count(b.messages) }),
      btn("Open", () => open(b.address), "btn-sm"),
      btn("Write", () => open(b.address, "write"), "btn-sm"),
      btn("Delete", () => ask(`Delete ${b.address}?`,
        `${b.address} stops receiving mail and can no longer sign in. Its ${count(b.messages)} in the inbox and its other folders are moved to the server's trash folder.`,
        " Delete mailbox", async () => { await API.mailAccountDelete(b.address, true); toast(`${b.address} deleted`, "good"); viewHome(root); }), "btn-sm btn-danger"),
    ])));
    root.append(list);
  }

  // ------------------------------------------------------------------ one mailbox: its head and folder tabs
  function boxChrome(head, tabs, address, folder, c, reload, boxes) {
    head.innerHTML = ""; tabs.innerHTML = "";
    let name = el("h2", { text: address });
    if (boxes && boxes.length > 1) {
      name = el("select", { class: "aum-switch", onchange: (e) => { remember(e.target.value); open(e.target.value); } },
        boxes.map((b) => el("option", { value: b.address, text: b.address + (b.unread ? ` (${b.unread})` : "") })));
      name.value = address;
    }
    head.append(el("div", { class: "aum-boxhead" }, [
      avatar(address, true),
      el("div", { class: "aum-boxhead-t" }, [name, el("span", { class: "muted", text: count(c.folders.inbox) + (c.unread ? ` · ${c.unread} unread` : "") })]),
      el("span", { class: "grow" }),
      el("button", { class: "btn btn-ghost", onclick: () => open("boxes") }, [icon("users", 14), el("span", { text: " Mailboxes" })]),
      el("button", { class: "btn", onclick: async () => { await reload(); toast("Checked for new mail", "good"); } }, [icon("refresh", 14), el("span", { text: " Check for new mail" })]),
      el("button", { class: "btn btn-primary", onclick: () => open(address, "write") }, [icon("send", 14), el("span", { text: " New message" })]),
    ]));
    FOLDERS.forEach(([key, label, ico]) => tabs.append(el("button", { class: `aum-tab${key === folder ? " on" : ""}`, onclick: () => open(address, key === "inbox" ? "" : key) },
      [icon(ico, 14), el("span", { text: label }), el("i", { text: String(c.folders[key] || 0) })])));
  }

  // ------------------------------------------------------------------ the Inbox as conversations
  // People on the left, the mail with one of them on the right, oldest first, with an answer box under it.
  // A message is shown as its plain words (textContent); its HTML only ever opens in the locked frame.
  // The Inbox two ways: by person (conversations) or one row per email. The choice is kept on this device.
  const inboxMode = (set) => {
    try { if (set) localStorage.setItem("ap.auromail.inbox", set); return localStorage.getItem("ap.auromail.inbox") === "list" ? "list" : "chat"; } catch (e) { return set || "chat"; }
  };
  const modeSwitch = (address, mode) => el("div", { class: "cw-seg cw-seg-sm aum-mode" }, MODES.map(([key, label]) =>
    el("button", { type: "button", class: key === mode ? "active" : "", text: label, onclick: () => { inboxMode(key); open(address); } })));
  const remember = (address) => { try { localStorage.setItem("ap.auromail.box", address); } catch (e) {} };
  // AuroMail opens on the mail, not on a list of mailboxes: it shows the mailbox
  // used last, and the switcher in the head changes to another one.
  async function chatHome(root) {
    let d;
    try { d = await API.auroMail(); } catch (e) { return fail(root, e); }
    if (!d.ready || !d.mailboxes.length) return viewHome(root);
    let saved = "";
    try { saved = localStorage.getItem("ap.auromail.box") || ""; } catch (e) {}
    const box = d.mailboxes.find((b) => b.address === saved) || d.mailboxes.slice().sort((a, b) => b.unread - a.unread || b.messages - a.messages)[0];
    return inboxMode() === "list" ? viewBox(root, box.address, "inbox", d.mailboxes) : viewChat(root, box.address, "", d.mailboxes);
  }
  async function viewChat(root, address, contact, boxes) {
    const view = { status: state.auroStatus || "all", q: "", data: null, thread: null, boxes: boxes || null };
    remember(address);
    const head = el("div"), tabs = el("div", { class: "aum-tabs" });
    const search = el("input", { type: "search", class: "aum-search", placeholder: "Search people…", oninput: (e) => { view.q = e.target.value.toLowerCase(); drawPeople(); } });
    const chips = el("div", { class: "aum-chips" }), list = el("div", { class: "aum-people" });
    const pane = el("div", { class: "aum-pane" });
    root.innerHTML = "";
    root.append(head, tabs, modeSwitch(address, "chat"),
      el("div", { class: `card aum-chat${contact ? " has-contact" : ""}` }, [el("div", { class: "aum-side-l" }, [search, chips, list]), pane]));

    function drawPeople() {
      const d = view.data;
      chips.innerHTML = ""; list.innerHTML = "";
      STATUS.forEach(([key, label]) => chips.append(el("button", { class: `aum-chip${key === view.status ? " on" : ""}`,
        onclick: () => { view.status = state.auroStatus = key; drawPeople(); } }, [el("span", { text: label }), el("i", { text: String(d.chips[key] || 0) })])));
      const rows = d.people.filter((x) => (view.status === "all" || x.status === view.status)
        && (!view.q || `${x.name} ${x.contact} ${x.subject}`.toLowerCase().includes(view.q)));
      if (!rows.length) {
        list.append(el("p", { class: "muted aum-none", text: !d.people.length ? "No conversations yet." : "Nobody here. Every conversation is under All." }));
        return;
      }
      rows.forEach((x) => list.append(el("a", { class: `aum-person${x.contact === contact ? " on" : ""}${x.unread ? " unread" : ""}`, href: "#",
        onclick: (e) => { e.preventDefault(); open(address, "with", x.contact); } }, [
        avatar(x.name),
        el("span", { class: "aum-person-t" }, [
          el("span", { class: "aum-person-n" }, [el("b", { text: x.name }), x.unread ? el("i", { class: "aum-dot", title: `${x.unread} unread` }) : null].filter(Boolean)),
          el("span", { class: "muted", text: x.subject }),
          el("span", { class: "aum-person-s" }, [x.last_out ? el("span", { class: "aum-you", text: "You:" }) : null, el("span", { text: x.snippet })].filter(Boolean)),
        ]),
        el("span", { class: "aum-person-w" }, [el("span", { class: "muted", text: when(x.ts) }), x.status === "waiting" ? el("i", { class: "aum-wait", title: "waiting for an answer" }) : null].filter(Boolean)),
      ])));
    }

    function drawThread() {
      const t = view.thread;
      pane.innerHTML = "";
      if (!t) {
        pane.append(el("div", { class: "em-empty aum-pick" }, [el("span", { class: "em-empty-ico" }, icon("inbox", 26)),
          el("p", { class: "muted", text: "Pick someone on the left to read the conversation." })]));
        return;
      }
      const incoming = t.messages.filter((m) => !m.out);
      const lastIn = incoming[incoming.length - 1];
      const last = t.messages[t.messages.length - 1];
      const st = STATUS_PILL[t.status];
      const act = async (fn, text) => { try { await fn(); toast(text, "good"); await load(); } catch (e) { toast(e.message, "bad"); } };
      const acts = [];
      if (incoming.length) acts.push(t.status === "closed" ? btn("Reopen", () => act(() => API.auroClosed(address, incoming.map((m) => m.id), false), "Reopened"), "btn-sm")
        : btn("Close", () => act(() => API.auroClosed(address, incoming.map((m) => m.id), true), "Closed, nothing more to do"), "btn-sm"));
      pane.append(el("div", { class: "aum-thead" }, [
        el("a", { class: "aum-back", href: "#", onclick: (e) => { e.preventDefault(); open(address); } }, [el("span", { html: "&larr;" })]),
        el("div", { class: "aum-thead-t" }, [el("span", { class: "aum-cap", text: "Conversation with" }),
          el("h3", {}, [el("span", { text: t.name }), st ? pill(st[0], st[1]) : null].filter(Boolean)),
          t.name !== t.contact ? el("span", { class: "muted", text: t.contact }) : null].filter(Boolean)),
        el("div", { class: "aum-thead-a" }, acts),
      ]));
      const scroll = el("div", { class: "aum-thread" });
      let day = "", subject = "";
      t.messages.forEach((m) => {
        const d = new Date(m.ts * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
        if (d !== day) { day = d; scroll.append(el("div", { class: "aum-day" }, el("span", { text: d }))); }
        const meta = [el("span", { text: new Date(m.ts * 1000).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" }) })];
        if (m.attachments) meta.push(el("span", { text: `${m.attachments} attachment${m.attachments === 1 ? "" : "s"}` }));
        meta.push(el("a", { href: "#", text: m.more ? "Open full message" : "Open", onclick: (e) => { e.preventDefault(); open(address, m.folder, m.id); } }));
        meta.push(el("a", { href: "#", text: "Trash", onclick: (e) => { e.preventDefault(); act(() => API.auroMove(address, m.folder, [m.id], "trash"), "Moved to the Trash"); } }));
        scroll.append(el("div", { class: `aum-msgrow${m.out ? " out" : ""}` }, [
          m.out ? null : avatar(t.name),
          el("div", { class: `aum-bubble${m.out ? " out" : ""}${m.unread ? " unread" : ""}` }, [
            m.subject !== subject ? el("b", { class: "aum-bsub", text: m.subject }) : null,
            el("div", { class: "aum-btext", text: m.text || (m.more ? "This message has no plain text. Open it to read it." : "") }),
            el("div", { class: "aum-bmeta" }, meta),
          ].filter(Boolean)),
        ].filter(Boolean)));
        subject = m.subject;
      });
      pane.append(scroll);
      // the answer box: answers their latest message, or writes them a new one when all mail so far was ours
      const body = el("textarea", { class: "aum-answer", rows: "3", placeholder: "Write an answer…" });
      const send = el("button", { class: "btn btn-primary", onclick: async () => {
        if (!body.value.trim()) return body.focus();
        send.disabled = true;
        try {
          const ref = lastIn || last;
          const subj = /^re\s*:/i.test(ref.subject) || !lastIn ? ref.subject : `Re: ${ref.subject}`;
          await API.auroSend({ address, to: t.contact, cc: "", subject: subj, body: body.value, draft_id: null,
            reply_folder: lastIn ? "inbox" : "", reply_id: lastIn ? lastIn.id : "" });
          toast(`Sent to ${t.contact}`, "good");
          await load();
        } catch (e) { toast(e.message, "bad"); send.disabled = false; }
      } }, [icon("send", 14), el("span", { text: " Send" })]);
      if (t.contact.includes("@")) pane.append(el("div", { class: "aum-composer" }, [avatar(address), body, send]));
      scroll.scrollTop = scroll.scrollHeight;
    }

    async function load() {
      try {
        view.thread = contact ? await API.auroThread(address, contact) : null;   // first: opening it marks its mail as read
        view.data = await API.auroPeople(address);
        if (!view.boxes) view.boxes = (await API.auroMail().catch(() => ({ mailboxes: [] }))).mailboxes;
      } catch (e) { return fail(pane, e); }
      boxChrome(head, tabs, address, "inbox", view.data.counts, load, view.boxes);
      drawPeople(); drawThread();
    }
    state.refreshHandler = () => load();
    await load();
  }

  // ------------------------------------------------------------------ one mailbox, one folder
  async function viewBox(root, address, folder, boxes) {
    const view = { status: folder === "inbox" ? (state.auroStatus || "waiting") : "all", rows: [], total: 0, counts: null };
    const head = el("div"), tabs = el("div", { class: "aum-tabs" }), chips = el("div", { class: "aum-chips" }), tools = el("div", { class: "aum-tools" });
    const list = el("div", { class: "card aum-list" }, el("div", { class: "loading", text: "Loading…" }));
    root.innerHTML = "";
    remember(address);
    root.append(...[head, tabs, folder === "inbox" ? modeSwitch(address, "list") : null, chips, tools, list].filter(Boolean));
    if (!boxes) boxes = (await API.auroMail().catch(() => ({ mailboxes: [] }))).mailboxes;

    const act = async (fn, done) => {
      try { const r = await fn(); if (done) toast(done, "good"); if (r && r.counts) view.counts = r.counts; await load(); } catch (e) { toast(e.message, "bad"); }
    };
    function drawChrome() {
      const c = view.counts;
      chips.innerHTML = ""; tools.innerHTML = "";
      boxChrome(head, tabs, address, folder, c, load, boxes);
      if (folder === "inbox") STATUS.forEach(([key, label]) => chips.append(el("button", { class: `aum-chip${key === view.status ? " on" : ""}`,
        onclick: () => { view.status = state.auroStatus = key; load(); } }, [el("span", { text: label }), el("i", { text: String(key === "all" ? c.folders.inbox : c.status[key]) })])));
      if (folder === "trash" && c.folders.trash) tools.append(btn("Empty the Trash", () => ask("Empty the Trash?", `${count(c.folders.trash)} in the Trash of ${address} will be deleted for good.`,
        " Delete for good", async () => { await API.auroDelete(address, "trash", [], true); toast("Trash emptied", "good"); load(); }), "btn-sm btn-danger"));
      if (folder === "spam" && c.folders.spam) tools.append(btn("Delete all spam", () => ask("Delete all spam?", `${count(c.folders.spam)} in Spam of ${address} will be deleted for good.`,
        " Delete for good", async () => { await API.auroDelete(address, "spam", [], true); toast("Spam deleted", "good"); load(); }), "btn-sm btn-danger"));
    }
    function row(m) {
      const sent = folder === "sent" || folder === "drafts";
      const who = sent ? (m.to || "no recipient yet") : m.from;
      const go = () => open(address, folder, m.id);
      const acts = [];
      const mv = (to, done) => act(() => API.auroMove(address, folder, [m.id], to), done);
      const del = () => ask("Delete this message for good?", `“${m.subject}” will be deleted and cannot be brought back.`, " Delete for good",
        async () => { await API.auroDelete(address, folder, [m.id], false); toast("Message deleted", "good"); load(); });
      if (folder === "inbox" || folder === "sent") acts.push(btn("Trash", () => mv("trash", "Moved to the Trash"), "btn-sm"));
      if (folder === "trash") acts.push(btn("Restore", () => mv("inbox", "Moved back to the Inbox"), "btn-sm"), btn("Delete", del, "btn-sm btn-danger"));
      if (folder === "spam") acts.push(btn("Not spam", () => mv("inbox", "Moved to the Inbox"), "btn-sm"), btn("Delete", del, "btn-sm btn-danger"));
      if (folder === "drafts") acts.push(btn("Delete", del, "btn-sm btn-danger"));
      const st = STATUS_PILL[m.status];
      return el("div", { class: `aum-row${m.unread && !sent ? " unread" : ""}${m.status === "waiting" ? " waiting" : ""}` }, [
        el("a", { class: "aum-row-main", href: "#", onclick: (e) => { e.preventDefault(); go(); } }, [
          avatar(who),
          el("span", { class: "aum-from" }, [el("b", { text: who }), sent ? el("span", {}) : el("span", { class: "muted", text: m.from_addr })]),
          el("span", { class: "aum-subj" }, [el("b", { text: m.subject }), el("span", { class: "muted", text: m.snippet })]),
        ]),
        el("span", { class: "aum-side" }, [el("span", { class: "muted aum-when", text: when(m.ts) }), st ? pill(st[0], st[1]) : el("span", {}),
          el("span", { class: "aum-acts" }, acts)]),
      ]);
    }
    function drawList() {
      list.innerHTML = "";
      if (!view.rows.length) {
        const empty = folder === "inbox" && view.status !== "all" ? "Nothing here. Every message is under All." : "This folder is empty.";
        list.append(el("div", { class: "em-empty" }, [el("span", { class: "em-empty-ico" }, icon("inbox", 26)), el("p", { class: "muted", text: empty })]));
        return;
      }
      view.rows.forEach((m) => list.append(row(m)));
      if (view.rows.length < view.total) list.append(el("div", { class: "aum-more" }, btn("Show more", () => load(view.rows.length), "btn-ghost")));
    }
    async function load(offset = 0) {
      let r;
      try { r = await API.auroList(address, folder, view.status, offset); } catch (e) { return fail(list, e); }
      view.rows = offset ? view.rows.concat(r.messages) : r.messages;
      view.total = r.total; view.counts = r.counts;
      drawChrome(); drawList();
    }
    state.refreshHandler = () => load();
    await load();
  }

  // ------------------------------------------------------------------ one message
  // The frame has no permission to run scripts, submit forms or be the panel's origin. Its own policy lets
  // it show only pictures that came inside the message. Links open in a new tab without a referrer.
  function frame(html) {
    const f = document.createElement("iframe");
    f.className = "aum-frame";
    f.setAttribute("sandbox", "allow-popups allow-popups-to-escape-sandbox");
    f.setAttribute("referrerpolicy", "no-referrer");
    f.setAttribute("title", "Message");
    f.srcdoc = ["<!doctype html><html><head><meta charset=\"utf-8\">",
      "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'\">",
      "<meta name=\"referrer\" content=\"no-referrer\">",
      "<style>", "html,body{margin:0}body{padding:18px;font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;color:#1f2328;background:#fff;overflow-wrap:anywhere}img{max-width:100%;height:auto}table{max-width:100%}a{color:#0b57d0}", "</style>",
      "</head><body>", html, "</body></html>"].join("");
    return f;
  }
  async function viewMessage(root, address, folder, id) {
    let m;
    try { m = await API.auroMessage(address, folder, id); } catch (e) { return fail(root, e); }
    const back = () => open(address, folder === "inbox" ? "" : folder);
    const done = async (fn, text) => { try { await fn(); toast(text, "good"); back(); } catch (e) { toast(e.message, "bad"); } };
    const line = (k, v) => (v ? el("div", { class: "aum-kv" }, [el("span", { class: "muted", text: k }), el("span", { text: v })]) : null);
    const acts = [el("button", { class: "btn btn-primary", onclick: () => compose(root, address, { to: m.reply.to, subject: m.reply.subject, body: m.reply.body, reply_folder: folder, reply_id: m.id }, back) },
      [icon("reply", 14), el("span", { text: " Reply" })])];
    if (folder === "inbox") {
      acts.push(m.status === "closed" ? btn("Reopen", () => done(() => API.auroClosed(address, [m.id], false), "Reopened"))
        : btn("Close", () => done(() => API.auroClosed(address, [m.id], true), "Closed, nothing more to do")));
      acts.push(btn("Spam", () => done(() => API.auroMove(address, folder, [m.id], "spam"), "Moved to Spam")));
    }
    if (folder === "spam" || folder === "trash") acts.push(btn(folder === "spam" ? "Not spam" : "Restore", () => done(() => API.auroMove(address, folder, [m.id], "inbox"), "Moved to the Inbox")));
    if (folder !== "trash") acts.push(btn("Trash", () => done(() => API.auroMove(address, folder, [m.id], "trash"), "Moved to the Trash")));
    const st = STATUS_PILL[m.status];
    root.innerHTML = "";
    root.append(crumbs([TITLE, () => open()], [address, back], [m.subject]));
    root.append(el("div", { class: "card aum-mhead" }, [
      avatar(m.from_name || m.from, true),
      el("div", { class: "aum-mhead-t" }, [el("h3", {}, [el("span", { text: m.subject }), st ? pill(st[0], st[1]) : null].filter(Boolean)),
        line("From", m.from), line("To", m.to), line("Cc", m.cc), line("Date", m.date)].filter(Boolean)),
      el("div", { class: "aum-mhead-a" }, acts),
    ]));
    if (m.attachments.length) root.append(el("div", { class: "aum-files" }, m.attachments.map((a) => el("a", { class: "aum-file", download: a.name,
      href: `/api/auromail/attachment?address=${encodeURIComponent(address)}&folder=${encodeURIComponent(folder)}&id=${encodeURIComponent(m.id)}&n=${a.n}` },
    [icon("mime", 14), el("span", { text: a.name }), el("i", { text: ui.fmtBytes(a.size) })]))));
    if (m.html) {
      root.append(frame(m.html), el("p", { class: "dm-hint", text: "This message is shown in a locked frame: scripts never run, and pictures from the internet are not loaded." }));
    } else root.append(el("pre", { class: "card aum-text", text: m.text || "" }));
  }

  // ------------------------------------------------------------------ writing
  function compose(root, address, init, back) {
    const to = el("input", { type: "text", placeholder: "name@example.com", autocomplete: "off", spellcheck: "false" });
    const cc = el("input", { type: "text", placeholder: "Optional", autocomplete: "off", spellcheck: "false" });
    const subject = el("input", { type: "text", autocomplete: "off" });
    const body = el("textarea", { class: "aum-body", rows: "16" });
    to.value = init.to || ""; cc.value = init.cc || ""; subject.value = init.subject || ""; body.value = init.body || "";
    let draft = init.draft_id || null;
    const data = () => ({ address, to: to.value, cc: cc.value, subject: subject.value, body: body.value, draft_id: draft,
      reply_folder: init.reply_folder || "", reply_id: init.reply_id || "" });
    const send = el("button", { class: "btn btn-primary", onclick: async () => {
      send.disabled = true;
      try { const r = await API.auroSend(data()); toast(`Sent to ${r.to.join(", ")}`, "good"); back(); }
      catch (e) { toast(e.message, "bad"); send.disabled = false; }
    } }, [icon("send", 14), el("span", { text: " Send" })]);
    const save = btn("Save as draft", async () => {
      try { const r = await API.auroDraft(data()); draft = r.id; toast("Saved in Drafts", "good"); } catch (e) { toast(e.message, "bad"); }
    });
    const lab = (text, node) => el("label", { class: "aum-field" }, [el("span", { text }), node]);
    root.innerHTML = "";
    root.append(crumbs([TITLE, () => open()], [address, () => open(address)], [init.reply_id ? "Reply" : "New message"]));
    root.append(el("div", { class: "card aum-write" }, [
      el("div", { class: "aum-kv" }, [el("span", { class: "muted", text: "From" }), el("b", { text: address })]),
      lab("To", to), lab("Cc", cc), lab("Subject", subject), body,
      el("div", { class: "aum-write-a" }, [send, save, btn("Cancel", back, "btn-ghost")]),
    ]));
    (init.to ? body : to).focus();
    if (init.reply_id) body.setSelectionRange(0, 0);
  }
  async function viewDraft(root, address, id) {
    let m;
    try { m = await API.auroMessage(address, "drafts", id); } catch (e) { return fail(root, e); }
    compose(root, address, { to: m.to, cc: m.cc, subject: m.subject === "(no subject)" ? "" : m.subject, body: m.text, draft_id: m.id }, () => open(address, "drafts"));
  }

  // "#/auromail" (the mailbox used last), "#/auromail/boxes" (all mailboxes), "#/auromail/<address>" (conversations),
  // "#/auromail/<address>:with:<person>",
  // "#/auromail/<address>:<folder>", "#/auromail/<address>:<folder>:<message>"
  function view(root) {
    const [address, folder, id] = String(state.viewArg || "").split(":");
    root.append(el("div", { class: "loading", text: "Loading…" }));
    if (address === "boxes") return viewHome(root);
    if (!address) return chatHome(root);
    if (folder === "write") return compose(root, address, {}, () => open(address));
    if (folder === "with") return viewChat(root, address, String(state.viewArg).split(":").slice(2).join(":"));
    if (!folder) return inboxMode() === "list" ? viewBox(root, address, "inbox") : viewChat(root, address, "");
    const f = FOLDERS.some((x) => x[0] === folder) ? folder : "inbox";
    if (id && f === "drafts") return viewDraft(root, address, id);
    if (id) return viewMessage(root, address, f, id);
    return viewBox(root, address, f);
  }
  return { auromail: view };
};
