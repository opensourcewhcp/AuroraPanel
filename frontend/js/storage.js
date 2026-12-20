/* AuroraPanel, storage: the drive tiles shared by File Manager, Disk Usage and Backups,
   the Disk Usage page and the Disk Manager.
   Loaded before app.js; app.js calls window.AuroraStorage(ui) once with its helpers.
   Everything here is built with el() and textContent, never from HTML strings. */
window.AuroraStorage = (ui) => {
  "use strict";
  const { el, icon, btn, pill, sw, toast, API, navigate, state, openModal, closeModal, fmtBytes } = ui;

  const clear = (n) => { n.replaceChildren(); return n; };
  const KIND_ICON = { system: "server", boot: "chip", drive: "hdd", removable: "usb", network: "network", linked: "link" };
  const KIND_NOTE = { system: "This server runs from it", boot: "Start-up files", drive: "Drive", removable: "Removable drive", network: "Network share", linked: "Linked folder" };
  const FS_NAMES = { vfat: "FAT32", exfat: "exFAT", ntfs: "NTFS", ntfs3: "NTFS", fuseblk: "NTFS", ext4: "ext4", ext3: "ext3", ext2: "ext2", xfs: "XFS", btrfs: "Btrfs", swap: "Swap", nfs: "NFS", nfs4: "NFS", cifs: "SMB" };
  const fsName = (t) => FS_NAMES[t] || t || "";
  const fsTone = (t) => (/^ext|xfs|btrfs/.test(t) ? "lin" : /ntfs|fuseblk/.test(t) ? "win" : /fat/.test(t) ? "fat" : t === "swap" ? "swp" : t ? "oth" : "raw");
  const level = (pct) => (pct >= 92 ? "bad" : pct >= 80 ? "warn" : "");
  const under = (path, mp) => mp === "/" || path === mp || path.startsWith(mp + "/");

  // The mount a path lives on: the longest mount point that is a prefix of it.
  function mountFor(mounts, path) {
    let best = null;
    (mounts || []).forEach((m) => { if (path && under(path, m.mountpoint) && (!best || m.mountpoint.length > best.mountpoint.length)) best = m; });
    return best;
  }

  // ======================================================================
  //  Drive tiles
  // ======================================================================
  // tiles({ onPick(mount), compact }) -> { node, load(), setActive(path), mounts() }
  function tiles(opts = {}) {
    const node = el("div", { class: `st-tiles ${opts.compact ? "compact" : ""}` }, el("div", { class: "st-skel" }));
    let list = [], active = "";
    function draw() {
      clear(node);
      if (!list.length) { node.append(el("p", { class: "muted", text: "No drives found." })); return; }
      const cur = mountFor(list, active);
      list.forEach((m) => {
        const pct = Math.round(m.percent || 0);
        const linked = m.kind === "linked";
        const t = el("button", { type: "button", class: `st-tile ${cur && cur.mountpoint === m.mountpoint ? "active" : ""}`, title: linked ? `${m.mountpoint} shows the folder ${m.linked_from}, it shares that drive's space` : `Open ${m.mountpoint}`,
          onclick: () => opts.onPick && opts.onPick(m) }, [
          el("span", { class: `st-ico k-${m.kind}` }, icon(KIND_ICON[m.kind] || "hdd", opts.compact ? 17 : 20)),
          el("span", { class: "st-main" }, [
            el("span", { class: "st-top" }, [el("b", { class: "st-name", text: m.name }), el("span", { class: "st-fs", text: linked ? "linked" : fsName(m.fstype) })]),
            el("span", { class: "st-path", raw: true, text: m.mountpoint }),
            el("span", { class: `st-bar ${level(pct)}` }, el("span", { style: `width:${Math.max(2, pct)}%` })),
            el("span", { class: "st-nums" }, [
              el("span", { text: linked ? "Linked folder" : `${fmtBytes(m.used)} of ${fmtBytes(m.total)}` }),
              el("b", { text: `${fmtBytes(m.free)} free` })]),
          ]),
        ]);
        node.append(t);
      });
    }
    async function load() {
      try { list = (await API.disks()).disks || []; }
      catch (e) { clear(node).append(el("p", { class: "muted", text: e.message })); return list; }
      draw();
      return list;
    }
    return { node, load, mounts: () => list, setActive(path) { active = path || ""; if (list.length) draw(); } };
  }

  // ======================================================================
  //  Folder picker (Backups): pick a drive, then walk into the folder you want
  // ======================================================================
  // folderPicker({ start, onChange(path) }) -> { node, path(), open(path) }
  function folderPicker(opts = {}) {
    let cur = "";
    const crumbs = el("div", { class: "st-crumbs" });
    const listBox = el("div", { class: "st-folders" });
    const t = tiles({ compact: true, onPick: (m) => open(m.mountpoint) });
    const browser = el("div", { class: "st-browser", hidden: true }, [crumbs, listBox]);
    const node = el("div", { class: "st-picker" }, [t.node, browser]);

    function drawCrumbs(path) {
      clear(crumbs);
      const m = mountFor(t.mounts(), path);
      const base = m ? m.mountpoint : "/";
      crumbs.append(el("button", { type: "button", class: "st-crumb root", onclick: () => open(base) }, [icon(KIND_ICON[m && m.kind] || "hdd", 14), el("span", { text: m ? m.name : "/" })]));
      const rest = path === base ? [] : path.slice(base === "/" ? 1 : base.length + 1).split("/").filter(Boolean);
      rest.forEach((seg, i) => {
        const full = (base === "/" ? "" : base) + "/" + rest.slice(0, i + 1).join("/");
        crumbs.append(el("span", { class: "st-sep" }, icon("chevron", 12)),
          el("button", { type: "button", class: `st-crumb ${i === rest.length - 1 ? "here" : ""}`, text: seg, onclick: () => open(full) }));
      });
    }
    async function open(path) {
      browser.hidden = false;
      let d;
      try { d = await API.filesList(path); }
      catch (e) { toast(e.message, "bad"); return; }
      cur = d.cwd;
      t.setActive(cur);
      drawCrumbs(cur);
      clear(listBox);
      const dirs = d.entries.filter((x) => x.is_dir && !x.is_hidden);
      if (!dirs.length) listBox.append(el("span", { class: "st-none muted", text: "No folders inside. This folder itself is selected." }));
      dirs.forEach((x) => listBox.append(el("button", { type: "button", class: "st-folder", title: `Open ${x.path}`, onclick: () => open(x.path) }, [icon("folder", 15), el("span", { raw: true, text: x.name })])));
      if (opts.onChange) opts.onChange(cur, mountFor(t.mounts(), cur));
    }
    t.load().then(() => { if (opts.start) open(opts.start); });
    return { node, path: () => cur, open, mounts: () => t.mounts() };
  }

  // ======================================================================
  //  Disk Usage
  // ======================================================================
  const du = { path: "" };
  function viewDiskUsage(root) {
    let alive = true, timer = null, token = 0;
    (state.cleanups = state.cleanups || []).push(() => { alive = false; clearTimeout(timer); });
    const t = tiles({ onPick: (m) => go(m.mountpoint) });
    const crumbs = el("div", { class: "st-crumbs" });
    const meta = el("span", { class: "du-meta muted" });
    const rescan = btn("Measure again", () => go(du.path, true), "btn-ghost");
    const openFm = btn("Open in File Manager", () => navigate("files", { arg: du.path }), "btn-ghost");
    const prog = el("div", { class: "du-prog", hidden: true }, [el("span", { class: "bk-spin" }), el("span", { class: "du-prog-t" }), el("div", { class: "st-bar" }, el("span"))]);
    const body = el("div", { class: "du-rows" });
    const foot = el("p", { class: "dm-hint du-foot" });
    const card = el("div", { class: "card du-card" }, [el("div", { class: "du-head" }, [crumbs, el("span", { class: "du-grow" }), meta, rescan, openFm]), prog, body, foot]);
    root.append(el("p", { class: "st-lead muted", text: "Pick a drive to see which folders fill it. Click a folder to look inside." }), t.node, card);

    function drawCrumbs(path) {
      clear(crumbs);
      const m = mountFor(t.mounts(), path);
      const base = m ? m.mountpoint : "/";
      crumbs.append(el("button", { type: "button", class: "st-crumb root", onclick: () => go(base) }, [icon(KIND_ICON[m && m.kind] || "hdd", 14), el("span", { text: m ? m.name : "/" })]));
      const rest = path === base ? [] : path.slice(base === "/" ? 1 : base.length + 1).split("/").filter(Boolean);
      rest.forEach((seg, i) => {
        const full = (base === "/" ? "" : base) + "/" + rest.slice(0, i + 1).join("/");
        crumbs.append(el("span", { class: "st-sep" }, icon("chevron", 12)),
          el("button", { type: "button", class: `st-crumb ${i === rest.length - 1 ? "here" : ""}`, text: seg, onclick: () => go(full) }));
      });
    }
    function draw(d) {
      const total = d.entries.length, left = d.pending;
      prog.hidden = d.done;
      if (!d.done) {
        prog.querySelector(".du-prog-t").textContent = `Measuring, ${total - left} of ${total} done`;
        prog.querySelector(".st-bar span").style.width = `${total ? Math.round((total - left) / total * 100) : 0}%`;
      }
      meta.textContent = d.done ? `${fmtBytes(d.total)} here · measured ${d.age < 60 ? "just now" : `${Math.round(d.age / 60)} min ago`}` : `${fmtBytes(d.total)} so far`;
      rescan.disabled = !d.done;
      clear(body);
      const max = Math.max(1, ...d.entries.map((e) => e.size));
      const whole = Math.max(1, d.total);
      // Other drives mounted inside this folder: they have their own tile, so they are a link here, not a size.
      const drives = (d.elsewhere || []).map((p) => t.mounts().find((m) => m.mountpoint === p)).filter(Boolean);
      drives.forEach((m) => body.append(el("button", { type: "button", class: "du-row other", onclick: () => go(m.mountpoint) }, [
        el("span", { class: "du-ico" }, icon(KIND_ICON[m.kind] || "hdd", 16)), el("span", { class: "du-name", text: m.mountpoint.split("/").pop() || m.mountpoint }),
        el("span", { class: "du-size muted", text: "another drive" }), el("span", { class: "du-barcell muted", text: `${m.name}, open it` }), el("span", { class: "du-pct" }, icon("chevron", 13))])));
      if (!d.entries.length && !drives.length) { body.append(el("p", { class: "empty", text: "This folder is empty." })); }
      d.entries.forEach((e) => {
        const row = el(e.is_dir ? "button" : "div", { class: `du-row ${e.is_dir ? "dir" : ""}`, type: e.is_dir ? "button" : null, onclick: e.is_dir ? () => go(e.path) : null }, [
          el("span", { class: "du-ico" }, icon(e.is_dir ? "folder" : "mime", 16)),
          el("span", { class: "du-name", raw: true, text: e.name }),
          e.pending ? el("span", { class: "du-size muted" }, [el("span", { class: "bk-spin" })]) : el("span", { class: "du-size", text: fmtBytes(e.size) }),
          el("span", { class: "du-barcell" }, el("span", { class: "st-bar" }, el("span", { style: `width:${e.pending ? 0 : Math.max(e.size ? 1 : 0, e.size / max * 100).toFixed(1)}%` }))),
          el("span", { class: "du-pct muted", text: e.pending || e.size / whole < 0.0005 ? "" : `${(e.size / whole * 100).toFixed(e.size / whole >= 0.1 ? 0 : 1)}%` }),
        ]);
        body.append(row);
      });
      const hiddenN = (d.elsewhere || []).length - drives.length;
      foot.textContent = hiddenN > 0 ? `${hiddenN} system folder${hiddenN === 1 ? "" : "s"} (like /proc and /sys) live in memory, take no disk space and are left out.` : "";
      foot.hidden = !foot.textContent;
    }
    async function go(path, refresh) {
      const mine = ++token;
      clearTimeout(timer);
      du.path = path;
      t.setActive(path);
      drawCrumbs(path);
      if (refresh || !body.children.length) { clear(body).append(el("div", { class: "loading", text: "Measuring…" })); }
      const tick = async (fresh) => {
        if (!alive || mine !== token) return;
        let d;
        try { d = await API.diskScan(path, fresh); }
        catch (e) { if (mine !== token) return; prog.hidden = true; clear(body).append(el("p", { class: "empty", text: e.message })); return; }
        if (!alive || mine !== token) return;
        du.path = d.path;
        draw(d);
        if (!d.done) timer = setTimeout(() => tick(false), 900);
      };
      await tick(!!refresh);
    }
    state.refreshHandler = () => { t.load(); go(du.path, true); };
    t.load().then((list) => {
      const arg = typeof state.viewArg === "string" && state.viewArg.startsWith("/") ? state.viewArg : "";
      go(arg || du.path || (list[0] && list[0].mountpoint) || "/");
    });
  }

  // ======================================================================
  //  Disk Manager
  // ======================================================================
  const BUS = { usb: "USB", nvme: "NVMe", sata: "SATA", ata: "SATA", mmc: "SD card", scsi: "SCSI", sas: "SAS", virtio: "Virtual" };
  const RESERVED = { "Microsoft reserved": "Kept by Windows, leave it as it is", "BIOS boot": "Used to start a computer from this drive", "EFI System": "Used to start a computer from this drive" };
  const BUS_NAME = { usb: "USB drive", nvme: "NVMe drive", mmc: "SD card" };
  const LOCK_TEXT = { system: "In use by the system", member: "Part of LVM, RAID or encryption", reserved: "Needed to start the server" };

  function viewDisks(root) {
    let data = null, alive = true;
    (state.cleanups = state.cleanups || []).push(() => { alive = false; });
    const body = el("div", { class: "dsk" }, el("div", { class: "loading", text: "Looking at the drives…" }));
    const find = el("button", { class: "btn btn-sm dsk-hbtn", title: "Look for drives again: one that was ejected and powered down, or one just plugged in that did not show up", onclick: async () => {
      find.disabled = true; findT.textContent = "Looking…";
      try {
        const r = await API.storageRescan();
        toast(r.found.length ? `Found ${r.found.join(", ")}` : "No new drives. One that was unplugged has to be plugged in again.", r.found.length ? "good" : "bad");
      } catch (e) { toast(e.message, "bad"); }
      find.disabled = false; findT.textContent = "Find drives";
      reload();
    } }, [icon("refresh", 14)]);
    const findT = el("span", { text: "Find drives" });
    find.append(findT);
    root.append(el("div", { class: "dsk-top" }, [el("p", { class: "st-lead muted", text: "Every drive in this server and how it is divided. Mount a drive to use it, or format, split and erase drives that are not running the system." }), find]), body);

    const reload = async () => {
      try { data = await API.storageDisks(); }
      catch (e) { clear(body).append(el("p", { class: "empty", text: e.message })); return; }
      if (alive) draw();
    };
    state.refreshHandler = reload;

    // ---- small pieces for the dialogs ----
    const note = (text, kind) => el("div", { class: `dm-note ${kind || "warn"}` }, [icon(kind === "good" ? "check" : "warning", 16), el("span", { text })]);
    const field = (label, input, hint) => el("label", { class: "net-field" }, [el("span", { text: label }), input, hint ? el("small", { class: "dm-hint", text: hint }) : null]);
    function typeToConfirm(name, go) {
      const input = el("input", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: name, oninput: () => { go.disabled = input.value.trim() !== name; } });
      go.disabled = true;
      return { input, node: field(`Type ${name} to confirm`, input) };
    }
    function fsChoice(value, onChange, withNone) {
      const box = el("div", { class: "dsk-fs" });
      const options = [...(withNone ? [{ id: "", label: "No filesystem", desc: "Leave it unformatted for now.", available: true }] : []), ...data.filesystems.filter((f) => f.id !== "swap" || withNone === "swap")];
      const draw = () => {
        clear(box);
        options.forEach((f) => {
          const b = el("button", { type: "button", class: `dsk-fs-opt ${f.id === value ? "on" : ""}`, onclick: () => { value = f.id; draw(); onChange(f.id); } }, [
            el("b", { text: f.label }), el("span", { text: f.available ? f.desc : `Needs the ${f.package} package. Install it from Packages.` })]);
          if (!f.available) b.disabled = true;
          box.append(b);
        });
      };
      draw();
      return box;
    }
    // Run an action: a plain answer reloads the page, a job shows its progress in the dialog first.
    async function run(fn, okText, goBtn) {
      if (goBtn) goBtn.disabled = true;
      let r;
      try { r = await fn(); }
      catch (e) { toast(e.message, "bad"); if (goBtn) goBtn.disabled = false; return; }
      if (r && r.job) return watch(r.job);
      closeModal();
      toast(okText, "good");
      reload();
    }
    function watch(jobId) {
      const stage = el("b", { text: "Starting…" });
      const bar = el("div", { class: "ax-bar indet" }, el("span"));
      const log = el("pre", { class: "log dsk-log" });
      const box = el("div", { class: "dsk-job" }, [el("div", { class: "ax-stage" }, [el("span", { class: "bk-spin" }), stage]), bar, el("details", { class: "jp-details" }, [el("summary", { text: "Details" }), log])]);
      openModal("Working on the drive", box, []);
      const tick = async () => {
        let j;
        try { j = await API.job(jobId); } catch (e) { toast(e.message, "bad"); return; }
        log.textContent = j.output || "";
        if (j.status === "running") {
          stage.textContent = j.stage || "Working…";
          bar.classList.toggle("indet", j.progress == null);
          if (j.progress != null) bar.firstChild.style.width = `${Math.max(2, j.progress)}%`;
          setTimeout(tick, 1000);
          return;
        }
        const ok = j.status === "done";
        bar.classList.remove("indet"); bar.firstChild.style.width = "100%";
        box.classList.add(ok ? "ok" : "bad");
        clear(box.querySelector(".ax-stage")).append(el("span", { class: `bk-badge ${ok ? "good" : "bad"}`, text: ok ? "✓" : "!" }),
          el("b", { text: ok ? "Finished" : (j.output || "").split("\n").filter(Boolean).pop() || "It did not work" }));
        if (!ok) box.querySelector("details").open = true;
        reload();
      };
      tick();
    }

    // ---- dialogs ----
    function askMount(p) {
      const where = el("input", { type: "text", class: "cw-mono", spellcheck: "false", placeholder: `/mnt/${(p.label || p.name).replace(/[^A-Za-z0-9._-]+/g, "-")}` });
      let atStart = true;
      const go = el("button", { class: "btn btn-primary", text: "Mount", onclick: () => run(() => API.storageMount(p.path, where.value.trim(), atStart), `${p.name} is mounted`, go) });
      openModal(`Mount ${p.name}`, el("div", { class: "dsk-form" }, [
        el("p", { class: "muted", text: "Mounting connects the drive to a folder. Its files then show up in that folder, in the File Manager and everywhere else." }),
        field("Folder to mount it on", where, "Leave empty and the panel picks the folder shown. It is created if it is missing."),
        el("div", { class: "dsk-switch" }, [sw(atStart, (v) => { atStart = v; }), el("div", {}, [el("b", { text: "Mount it every time the server starts" }), el("span", { class: "muted", text: "If the drive is unplugged the server still starts normally." })])]),
      ]), [go]);
    }
    function askFormat(d, p) {
      let fs = "ext4";
      const name = el("input", { type: "text", maxlength: 32, placeholder: "Name, optional", value: p.label || "" });
      const go = el("button", { class: "btn btn-danger", text: `Format ${p.name}`, onclick: () => run(() => API.storageFormat(p.path, fs, name.value.trim(), conf.input.value.trim()), "Formatted", go) });
      const conf = typeToConfirm(p.name, go);
      openModal(`Format ${p.name}`, el("div", { class: "dsk-form" }, [
        note(`Everything on ${p.name} (${fmtBytes(p.size)}${p.label ? `, "${p.label}"` : ""}) is erased for good.`),
        el("div", { class: "net-field" }, [el("span", { text: "Format as" }), fsChoice(fs, (v) => { fs = v; })]),
        field("Name", name, "Shown next to the drive, here and on other computers."),
        conf.node,
      ]), [go]);
    }
    function askDelete(p) {
      const go = el("button", { class: "btn btn-danger", text: `Delete ${p.name}`, onclick: () => run(() => API.storagePartDelete(p.path, conf.input.value.trim()), `${p.name} is deleted`, go) });
      const conf = typeToConfirm(p.name, go);
      openModal(`Delete ${p.name}`, el("div", { class: "dsk-form" }, [
        note(`The partition and everything on it (${fmtBytes(p.size)}${p.label ? `, "${p.label}"` : ""}) is removed. Its space becomes free space on the drive.`), conf.node]), [go]);
    }
    function askLabel(p) {
      const name = el("input", { type: "text", maxlength: 32, value: p.label || "" });
      const go = el("button", { class: "btn btn-primary", text: "Save name", onclick: () => run(() => API.storageLabel(p.path, name.value.trim()), "Renamed", go) });
      openModal(`Name of ${p.name}`, el("div", { class: "dsk-form" }, [field("Name", name, "Only the name changes, the files stay as they are.")]), [go]);
    }
    function askCheck(p) {
      const pick = (ico, title, text, repair) => {
        const b = el("button", { type: "button", class: "dsk-act", onclick: () => run(() => API.storageCheck(p.path, repair), "", b) }, [
          el("span", { class: "dsk-act-ico" }, icon(ico, 18)), el("span", { class: "dsk-act-t" }, [el("b", { text: title }), el("span", { text })])]);
        return b;
      };
      openModal(`Scan ${p.name}`, el("div", { class: "dsk-form" }, [
        el("p", { class: "muted", text: "Use this when files are missing or unreadable, after a power cut, or when the drive was pulled out without ejecting. Your files are not erased. A big drive can take a while." }),
        el("div", { class: "dsk-acts two" }, [
          pick("search", "Scan only", "Read the drive and report problems. Nothing is changed.", false),
          pick("firstaid", "Scan and repair", "Report problems and fix what can be fixed.", true)]),
      ]), []);
    }
    function askGrow(d, p, gap) {
      const go = el("button", { class: "btn btn-primary", text: `Grow by ${fmtBytes(gap.size)}`, onclick: () => run(() => API.storageGrow(p.path), `${p.name} is bigger now`, go) });
      openModal(`Grow ${p.name}`, el("div", { class: "dsk-form" }, [
        el("p", { class: "muted", text: `${p.name} takes over the ${fmtBytes(gap.size)} of free space right behind it and becomes ${fmtBytes(p.size + gap.size)}. Nothing on it is erased, and it can stay in use meanwhile.` })]), [go]);
    }
    function askNewPart(d, gap) {
      let fs = "ext4";
      const gb = gap.size / 1073741824;
      const small = gb < 1;
      const unit = small ? 1048576 : 1073741824;
      const maxU = Math.floor(gap.size / unit * 10) / 10;
      const size = el("input", { type: "number", min: small ? 8 : 0.1, max: maxU, step: small ? 1 : 0.1, value: maxU });
      const slider = el("input", { type: "range", min: 1, max: 100, value: 100, class: "dsk-range", oninput: () => { size.value = Math.max(small ? 8 : 0.1, Math.round(maxU * slider.value) / 100).toFixed(small ? 0 : 1); } });
      size.addEventListener("input", () => { slider.value = Math.max(1, Math.min(100, Math.round((+size.value || 0) / maxU * 100))); });
      const name = el("input", { type: "text", maxlength: 32, placeholder: "Name, optional" });
      const go = el("button", { class: "btn btn-primary", text: "Create partition", onclick: () => {
        const want = +size.value >= maxU ? gap.size : Math.round((+size.value || 0) * unit);
        if (!(want > 0) || want > gap.size) { toast(`Pick a size up to ${maxU} ${small ? "MB" : "GB"}`, "bad"); return; }
        run(() => API.storagePartCreate(d.path, gap.start, want, fs, name.value.trim()), "Partition created", go);
      } });
      openModal(`New partition on ${d.name}`, el("div", { class: "dsk-form" }, [
        el("p", { class: "muted", text: `Uses free space on ${d.model} (${fmtBytes(gap.size)} available). Nothing that is already on the drive is touched.` }),
        el("div", { class: "net-field" }, [el("span", { text: `Size, ${small ? "MB" : "GB"}` }), el("div", { class: "dsk-size" }, [slider, size])]),
        el("div", { class: "net-field" }, [el("span", { text: "Format as" }), fsChoice(fs, (v) => { fs = v; }, "swap")]),
        field("Name", name),
      ]), [go]);
    }
    function askErase(d) {
      let fs = "ext4", table = "gpt";
      const name = el("input", { type: "text", maxlength: 32, placeholder: "Name, optional" });
      const tsel = el("select", { onchange: () => { table = tsel.value; } }, [el("option", { value: "gpt", text: "GPT, the modern standard (recommended)" }), el("option", { value: "dos", text: "MBR, for old computers and some cameras (up to 2 TB)" })]);
      const go = el("button", { class: "btn btn-danger", text: `Erase ${d.name}`, onclick: () => run(() => API.storageErase(d.path, table, fs, name.value.trim(), conf.input.value.trim()), "Erased", go) });
      const conf = typeToConfirm(d.name, go);
      const n = d.partitions.length;
      openModal(`Erase ${d.model}`, el("div", { class: "dsk-form" }, [
        note(`Everything on this drive (${fmtBytes(d.size)}${n ? `, ${n} partition${n === 1 ? "" : "s"}` : ""}) is erased for good. It starts over as one empty drive.`),
        el("div", { class: "net-field" }, [el("span", { text: "Then format it as" }), fsChoice(fs, (v) => { fs = v; }, true)]),
        field("Name", name),
        field("Partition table", tsel),
        conf.node,
      ]), [go]);
    }
    // Everything you can do with one partition, each with a line that says what it does.
    function actions(d, p) {
      const gap = d.free.find((g) => g.start - (p.start + p.size) >= 0 && g.start - (p.start + p.size) < 2097152);
      const mounted = p.mountpoints.length > 0;
      const locked = p.locked;
      const acts = [];
      const add = (ico, title, text, fn, cls, off) => acts.push({ ico, title, text, fn, cls: cls || "", off: !!off });
      if (mounted) add("folder", "Browse files", `Open ${p.mountpoints[0]} in the File Manager.`, () => { closeModal(); navigate("files", { arg: p.mountpoints[0] }); });
      if (mounted) add("gauge", "See what fills it", "Open it in Disk Usage.", () => { closeModal(); navigate("disk", { arg: p.mountpoints[0] }); });
      if (!locked && !p.swap_on) {
        if (mounted) add("eject", "Unmount", "Disconnect it from its folder. The files stay on the drive.", () => run(() => API.storageUnmount(p.path), `${p.name} is unmounted`));
        else if (p.fstype && p.fstype !== "swap") add("plug", "Mount", "Connect it to a folder so its files can be used.", () => askMount(p), "go");
        if (mounted && p.at_start !== "manual") add("clock", p.at_start ? "Stop mounting at start" : "Mount at every start",
          p.at_start ? "The server no longer mounts it by itself after a restart." : "The server mounts it by itself after every restart.",
          () => run(() => API.storageAtStart(p.path, !p.at_start), "Saved"));
        if (p.fstype) add("tag", "Change the name", "Give it a name that is easy to recognise.", () => askLabel(p));
        if (p.fstype && p.fstype !== "swap") add("firstaid", "Scan and repair", mounted ? "Unmount it first, a drive in use can't be scanned." : "Scan the drive for damaged files and folders and fix them. Nothing is erased.", () => askCheck(p), "", mounted);
      }
      if (gap && p.number && locked !== "member" && locked !== "reserved" && !p.swap_on && (!p.fstype || p.growable))
        add("grow", "Grow", `Take over the ${fmtBytes(gap.size)} of free space behind it. Nothing is erased.`, () => askGrow(d, p, gap));
      if (!locked && !p.swap_on) {
        add("eraser", "Format", "Erase it and give it a new, empty filesystem.", () => askFormat(d, p), "danger");
        if (p.number) add("trash", "Delete", "Remove the partition and turn it into free space.", () => askDelete(p), "danger");
      }
      return acts;
    }
    function manage(d, p) {
      const mounted = p.mountpoints.length > 0;
      const locked = p.locked;
      const acts = actions(d, p).map((a) => {
        const b = el("button", { type: "button", class: `dsk-act ${a.cls}`, onclick: a.fn }, [
          el("span", { class: "dsk-act-ico" }, icon(a.ico, 18)), el("span", { class: "dsk-act-t" }, [el("b", { text: a.title }), el("span", { text: a.text })])]);
        if (a.off) b.disabled = true;
        return b;
      });
      const facts = [["Device", p.path], ["Size", fmtBytes(p.size)], ["Filesystem", fsName(p.fstype) || "none"], ["Name", p.label || "none"],
        ["Mounted at", mounted ? p.mountpoints.join(", ") : p.swap_on ? "in use as swap" : "not mounted"], ["UUID", p.uuid || "none"]];
      openModal(`${p.name}${p.label ? ` · ${p.label}` : ""}`, el("div", { class: "dsk-manage" }, [
        el("div", { class: "dsk-facts" }, facts.map(([k, v]) => el("div", {}, [el("span", { text: k }), el("b", { text: v })]))),
        locked || p.swap_on ? note(p.swap_on ? "This is swap space in use, so it can't be changed here." : `${LOCK_TEXT[locked]}, so it can't be unmounted, formatted or deleted here.`) : null,
        !data.can_manage ? note("The panel can only look here: it is not running as root, or sfdisk and wipefs are missing.") : null,
        el("div", { class: "dsk-acts" }, acts),
      ]), []);
    }

    // ---- the page ----
    function partRow(d, p) {
      const mounted = p.mountpoints.length > 0;
      const pct = Math.round(p.percent || 0);
      const reserved = !p.fstype && RESERVED[p.parttype];
      const quick = (reserved || !data.can_manage ? actions(d, p).filter((a) => a.ico === "folder" || a.ico === "gauge") : actions(d, p)).map((a) => {
        const b = el("button", { type: "button", class: `dsk-ib ${a.cls}`, title: `${a.title}. ${a.text}`, "aria-label": a.title,
          onclick: (e) => { e.stopPropagation(); a.fn(); }, onkeydown: (e) => e.stopPropagation() }, icon(a.ico, 16));
        if (a.off) b.disabled = true;
        return b;
      });
      return el("div", { class: "dsk-row", role: "button", tabindex: "0",
        onclick: () => manage(d, p), onkeydown: (e) => { if (e.key === "Enter") manage(d, p); } }, [
        el("span", { class: `dsk-dot t-${fsTone(p.fstype)}` }),
        el("span", { class: "dsk-c-name" }, [el("b", { text: p.label || (p.swap_on || p.fstype === "swap" ? "Swap" : p.parttype && !p.fstype ? p.parttype : p.name) }), el("code", { raw: true, text: p.path })]),
        el("span", { class: "dsk-c-fs" }, p.fstype ? el("span", { class: `dsk-chip t-${fsTone(p.fstype)}`, text: fsName(p.fstype) }) : el("span", { class: "muted", text: "unformatted" })),
        el("span", { class: "dsk-c-size", text: fmtBytes(p.size) }),
        el("span", { class: "dsk-c-use" }, mounted
          ? [el("code", { class: "dsk-mp", raw: true, text: p.mountpoints[0] }), p.used != null ? el("span", { class: "dsk-use" }, [el("span", { class: `st-bar ${level(pct)}` }, el("span", { style: `width:${Math.max(2, pct)}%` })), el("span", { class: "muted", text: `${fmtBytes(p.free)} free` })]) : null]
          : el("span", { class: "muted", text: p.swap_on ? "in use as swap" : p.locked ? LOCK_TEXT[p.locked] : !p.fstype && RESERVED[p.parttype] ? RESERVED[p.parttype] : "not mounted" })),
        el("span", { class: "dsk-c-act" }, [p.locked === "system" ? el("span", { class: "dsk-lock", title: LOCK_TEXT.system }, icon("lock", 14)) : null, ...quick,
          el("button", { type: "button", class: "dsk-ib", title: "Details", "aria-label": "Details", onclick: (e) => { e.stopPropagation(); manage(d, p); } }, icon("info", 16))].filter(Boolean)),
      ]);
    }
    function freeRow(d, g) {
      return el("div", { class: "dsk-row free" }, [
        el("span", { class: "dsk-dot t-free" }),
        el("span", { class: "dsk-c-name" }, [el("b", { text: "Free space" }), el("code", { text: "not used by any partition" })]),
        el("span", { class: "dsk-c-fs" }), el("span", { class: "dsk-c-size", text: fmtBytes(g.size) }), el("span", { class: "dsk-c-use" }),
        el("span", { class: "dsk-c-act" }, data.can_manage && !d.readonly && !d.primary_full ? btn("New partition", () => askNewPart(d, g), "btn-primary") : null),
      ]);
    }
    function diskCard(d) {
      const vols = d.whole ? [d.whole] : d.partitions;
      const items = [...vols.map((p) => ({ start: p.start, size: p.size, p })), ...d.free.map((g) => ({ start: g.start, size: g.size, g }))].sort((a, b) => a.start - b.start);
      const map = el("div", { class: "dsk-map" }, items.map((it) => {
        const w = Math.max(1.2, it.size / d.size * 100);
        return it.p
          ? el("button", { type: "button", class: `dsk-seg t-${fsTone(it.p.fstype)}`, style: `flex:${w} 1 0`, title: `${it.p.path} · ${fmtBytes(it.p.size)}`, onclick: () => manage(d, it.p) }, [el("b", { text: it.p.label || it.p.name }), el("span", { text: fmtBytes(it.p.size) })])
          : el("span", { class: "dsk-seg t-free", style: `flex:${w} 1 0`, title: `Free space · ${fmtBytes(it.size)}` }, [el("b", { text: "Free" }), el("span", { text: fmtBytes(it.size) })]);
      }));
      const health = el("span", { class: "dsk-health" });
      if (data.smart) API.storageHealth(d.name).then((h) => {
        if (!h.known) return;
        health.append(pill(h.passed ? "Healthy" : "Failing", h.passed ? "good" : "bad"));
        if (h.temperature) health.append(pill(`${h.temperature} °C`, h.temperature >= 55 ? "warn" : "dim"));
      }).catch(() => {});
      const can = data.can_manage && !d.system && !d.readonly;
      const name = d.model === "Disk" ? BUS_NAME[d.bus] || "Disk" : d.model;
      const sub = [d.path, fmtBytes(d.size), BUS_NAME[d.bus] === name ? "" : BUS[d.bus] || "", d.pttype === "gpt" ? "GPT" : d.pttype === "dos" ? "MBR" : "", d.rotational ? "hard disk" : ""].filter(Boolean).join(" · ");
      return el("div", { class: `card dsk-disk ${d.system ? "system" : ""}` }, [
        el("div", { class: "dsk-head" }, [
          el("span", { class: "dsk-ico" }, icon(d.bus === "usb" ? "usb" : d.bus === "mmc" ? "sdcard" : "hdd", 22)),
          el("div", { class: "dsk-title" }, [el("b", { text: name }), el("span", { class: "muted", text: sub })]),
          el("div", { class: "dsk-pills" }, [d.system ? pill("System disk", "warn") : null, d.removable && !d.system ? pill("Removable", "dim") : null, d.readonly ? pill("Read-only", "dim") : null, health]),
          el("span", { class: "du-grow" }),
          can && d.removable ? el("button", { class: "btn btn-sm btn-ghost dsk-hbtn", title: "Unmount everything on it, so it is safe to unplug. It stays listed here until you pull it out.", onclick: () => run(() => API.storageEject(d.path), `${name} is unmounted and safe to unplug`) }, [icon("eject", 14), el("span", { text: "Eject" })]) : null,
          can ? el("button", { class: "btn btn-sm btn-danger dsk-hbtn", title: "Erase the whole drive and start over", onclick: () => askErase(d) }, [icon("eraser", 14), el("span", { text: "Erase disk" })]) : null,
        ]),
        items.length ? map : null,
        d.blank ? el("div", { class: "dsk-blank" }, [el("span", { class: "muted", text: "This drive is empty: it has no partitions yet." }), can ? btn("Set it up", () => askErase(d), "btn-primary") : null]) : null,
        el("div", { class: "dsk-rows" }, items.map((it) => (it.p ? partRow(d, it.p) : freeRow(d, it.g)))),
        d.system ? el("p", { class: "dm-hint dsk-sysnote", text: "The server runs from this disk, so its partitions are protected here." }) : null,
      ]);
    }
    function draw() {
      clear(body);
      if (!data.available) { body.append(el("p", { class: "empty", text: "Drives can't be read on this system." })); return; }
      if (!data.disks.length) { body.append(el("p", { class: "empty", text: "No drives are visible here. Inside a container the drives belong to the host." })); return; }
      if (!data.can_manage) body.append(note("The panel can only look here: it is not running as root, or sfdisk and wipefs are missing."));
      data.disks.forEach((d) => body.append(diskCard(d)));
    }
    reload();
  }

  // ======================================================================
  //  File Manager windows: 2, 3 or 4 side by side, drag files from one to another
  // ======================================================================
  const DRAG = "application/x-aurora-files", DRAG_SRC = "application/x-aurora-src";
  const join = (dir, name) => (dir === "/" ? "" : dir) + "/" + name;
  const isOurs = (ev) => [...((ev.dataTransfer && ev.dataTransfer.types) || [])].includes(DRAG);

  // Move (or with copy, copy) names from the folder src into the folder dest. done() runs after every change,
  // so every window can show the result. Items that already exist there are asked about in the page.
  async function transfer(src, names, dest, copy, done) {
    names = names.filter((n) => join(src, n) !== dest);
    if (!names.length || src === dest) return;
    const call = copy ? API.filesCopy : API.filesMove;
    const count = (r) => (r.moved || r.copied || []).length;
    const say = (n) => { if (n) toast(`${copy ? "Copied" : "Moved"} ${n} item${n > 1 ? "s" : ""} to ${dest}`, "good"); };
    let r;
    try { r = await call(src, names, dest, false); }
    catch (e) { toast(e.message, "bad"); if (done) done(); return; }
    say(count(r));
    if (done) done();
    const clash = r.clashed || [];
    if (!clash.length) return;
    const go = el("button", { class: "btn btn-danger", text: "Replace them", onclick: async () => {
      go.disabled = true;
      try { say(count(await call(src, clash, dest, true))); } catch (e) { toast(e.message, "bad"); }
      closeModal();
      if (done) done();
    } });
    openModal(`${clash.length} item${clash.length > 1 ? "s" : ""} already there`, el("div", { class: "dsk-form" }, [
      el("p", { class: "muted", text: `${dest} already has ${clash.length > 1 ? "items with these names" : "an item with this name"}. Replace what is there, or close this to keep both sides as they are.` }),
      el("div", { class: "fp-clash" }, clash.slice(0, 12).map((n) => el("code", { raw: true, text: n }))),
      clash.length > 12 ? el("span", { class: "muted", text: `and ${clash.length - 12} more` }) : null,
    ]), [go]);
  }

  // Make node a place to drop dragged files: dest() is the folder they go to. Ctrl while dropping copies.
  function dropInto(node, dest, done) {
    node.addEventListener("dragover", (ev) => { if (!isOurs(ev) || dest() == null) return; ev.preventDefault(); ev.stopPropagation(); ev.dataTransfer.dropEffect = ev.ctrlKey ? "copy" : "move"; node.classList.add("fm-drop-on"); });
    node.addEventListener("dragleave", () => node.classList.remove("fm-drop-on"));
    node.addEventListener("drop", (ev) => {
      if (!isOurs(ev) || dest() == null) return;
      ev.preventDefault(); ev.stopPropagation(); node.classList.remove("fm-drop-on");
      let names = [];
      try { names = JSON.parse(ev.dataTransfer.getData(DRAG) || "[]"); } catch (e) { return; }
      const src = ev.dataTransfer.getData(DRAG_SRC);
      if (src) transfer(src, names, dest(), ev.ctrlKey, done);
    });
  }

  // One extra file window. filePane({ start, mounts(), openFile(entry), onClose(), onChange(path), refreshAll() })
  function filePane(opts) {
    let cwd = "", parent = null, entries = [], sel = new Set(), anchor = null;
    const drive = el("select", { class: "fp-drive", title: "Jump to a drive", onchange: () => { if (drive.value) open(drive.value); } });
    const crumbs = el("div", { class: "st-crumbs fp-crumbs" });
    const up = el("button", { type: "button", class: "btn btn-sm btn-ghost fp-ib", title: "Up one folder", onclick: () => { if (parent != null) open(parent); } }, icon("chevron", 14));
    const list = el("div", { class: "fp-list" });
    const foot = el("div", { class: "fp-foot muted" });
    const node = el("div", { class: "fm-pane fp" }, [
      el("div", { class: "fp-head" }, [up, drive, el("span", { class: "du-grow" }),
        el("button", { type: "button", class: "btn btn-sm btn-ghost fp-ib", title: "Reload", onclick: () => open(cwd) }, icon("refresh", 13)),
        el("button", { type: "button", class: "btn btn-sm btn-ghost fp-ib", title: "Close this window", text: "✕", onclick: () => opts.onClose && opts.onClose() })]),
      crumbs, list, foot]);
    dropInto(up, () => parent, () => opts.refreshAll());
    dropInto(list, () => cwd || null, () => opts.refreshAll());

    function drawDrives() {
      const ms = (opts.mounts && opts.mounts()) || [];
      drive.hidden = !ms.length;
      const cur = mountFor(ms, cwd);
      clear(drive);
      ms.forEach((m) => { const o = el("option", { value: m.mountpoint, raw: true, text: m.name }); if (cur && cur.mountpoint === m.mountpoint) o.selected = true; drive.append(o); });
    }
    function drawCrumbs() {
      clear(crumbs);
      const parts = cwd.split("/").filter(Boolean);
      crumbs.append(el("button", { type: "button", class: "st-crumb root", text: "/", onclick: () => open("/") }));
      parts.forEach((seg, i) => {
        const full = "/" + parts.slice(0, i + 1).join("/");
        crumbs.append(el("span", { class: "st-sep" }, icon("chevron", 11)), el("button", { type: "button", class: `st-crumb ${i === parts.length - 1 ? "here" : ""}`, raw: true, text: seg, title: full, onclick: () => open(full) }));
      });
      crumbs.scrollLeft = crumbs.scrollWidth;
    }
    function mark() {
      list.querySelectorAll(".fp-row").forEach((r) => r.classList.toggle("sel", sel.has(r.dataset.name)));
      const n = sel.size;
      foot.textContent = n ? `${n} selected · drag to another window to move, hold Ctrl to copy` : `${entries.length} item${entries.length === 1 ? "" : "s"}`;
    }
    function pick(name, ev) {
      const order = entries.map((e) => e.name);
      if (ev.shiftKey && anchor) {
        const a = order.indexOf(anchor), b = order.indexOf(name);
        if (!(ev.ctrlKey || ev.metaKey)) sel = new Set();
        order.slice(Math.min(a, b), Math.max(a, b) + 1).forEach((n) => sel.add(n));
      } else if (ev.ctrlKey || ev.metaKey) { sel.has(name) ? sel.delete(name) : sel.add(name); anchor = name; }
      else { sel = new Set([name]); anchor = name; }
      mark();
    }
    function draw() {
      clear(list);
      if (!entries.length) list.append(el("p", { class: "fp-empty muted", text: "Empty folder. Drop files here." }));
      entries.forEach((e) => {
        const kind = fileKind(e);
        const row = el("div", { class: `fp-row ${e.is_dir ? "dir" : ""}`, draggable: "true", "data-name": e.name,
          onclick: (ev) => pick(e.name, ev),
          ondblclick: () => (e.is_dir ? open(e.path) : opts.openFile && opts.openFile(e)),
          ondragstart: (ev) => {
            if (!sel.has(e.name)) { sel = new Set([e.name]); anchor = e.name; mark(); }
            ev.dataTransfer.setData(DRAG, JSON.stringify([...sel]));
            ev.dataTransfer.setData(DRAG_SRC, cwd);
            ev.dataTransfer.effectAllowed = "copyMove";
          } }, [
          el("span", { class: "fp-ico" }, icon(kind, 15)),
          el("span", { class: "fp-name", raw: true, text: e.name, title: e.is_dir ? "Open this folder" : "Open", onclick: (ev) => { if (ev.ctrlKey || ev.metaKey || ev.shiftKey) return; ev.stopPropagation(); e.is_dir ? open(e.path) : opts.openFile && opts.openFile(e); } }),
          el("span", { class: "fp-size muted", text: e.is_dir ? "" : fmtBytes(e.size) }),
        ]);
        if (e.is_dir) dropInto(row, () => e.path, () => opts.refreshAll());
        list.append(row);
      });
      mark();
    }
    const fileKind = (e) => (e.is_dir ? "folder" : /\.(mp4|m4v|webm|ogv|mov|mkv|mp3|m4a|aac|wav|ogg|oga|opus|flac)$/i.test(e.name) ? "play" : /\.(png|jpe?g|gif|webp|avif|bmp|ico|svg)$/i.test(e.name) ? "image" : /\.zip$/i.test(e.name) ? "backup" : "mime");
    async function open(path, quiet) {
      let d;
      try { d = await API.filesList(path); }
      catch (e) { if (!quiet) toast(e.message, "bad"); if (!cwd && path) return open("", true); return; }
      const moved = d.cwd !== cwd;
      cwd = d.cwd; parent = d.parent;
      entries = d.entries.filter((x) => opts.showHidden && opts.showHidden() ? true : !x.is_hidden);
      if (moved) { sel = new Set(); anchor = null; list.scrollTop = 0; }
      else sel = new Set([...sel].filter((n) => entries.some((x) => x.name === n)));
      up.disabled = parent == null;
      drawDrives(); drawCrumbs(); draw();
      if (moved && opts.onChange) opts.onChange(cwd);
    }
    open(opts.start || "", true);
    return { node, path: () => cwd, refresh: () => open(cwd, true), open, drawDrives };
  }

  return { tiles, folderPicker, mountFor, viewDiskUsage, viewDisks, filePane, transfer, DRAG_SRC };
};
