"use strict";
/* 总管: the page. It holds no data. With the user's GitHub key it reads the private repo dispatch-data and
   decrypts what the Mac wrote there; what the user says goes back the same way. See dispatcher.py. */
(() => {
  const OWNER = "TimHuang1025", REPO = "dispatch-data";
  const SUFFIX = new URLSearchParams(location.search).get("branches") === "test" ? "-test" : "";
  const API = `https://api.github.com/repos/${OWNER}/${REPO}`;
  const LS_TOKEN = "ds.token" + SUFFIX, LS_OUT = "ds.outbox" + SUFFIX, LS_MODEL = "ds.model" + SUFFIX, LS_READ = "ds.read" + SUFFIX, LS_EFFORT = "ds.effort" + SUFFIX, LS_DRAFT = "ds.drafts" + SUFFIX, UI = 5;
  const TOKEN_URL = "https://github.com/settings/personal-access-tokens/new?" + new URLSearchParams({
    name: "总管", description: "总管网页：只读写 dispatch-data", expires_in: "none", contents: "write" });

  const $ = s => document.querySelector(s);
  const te = new TextEncoder(), td = new TextDecoder();
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const fail = (kind, message) => Object.assign(new Error(message), { kind });
  const hex = u8 => [...u8].map(b => b.toString(16).padStart(2, "0")).join("");
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  let token = localStorage.getItem(LS_TOKEN), key = null, keyId = null, params = null, etag = null, ref = null;
  let state = null, blobs = {}, icons = {}, kit = [], started = false;
  let model = localStorage.getItem(LS_MODEL) || "";
  let outbox = [];                          // written here, not yet seen by the Mac; kept with its attachments in the browser's own store

  /* ------------------------------------------------ storage, bytes, crypto (same format as dispatcher.py) */
  const db = new Promise((ok, no) => {
    const r = indexedDB.open("dispatch", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("kv");
    r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
  });
  const kv = async (mode, fn) => { const t = (await db).transaction("kv", mode), q = fn(t.objectStore("kv")); return new Promise((ok, no) => { t.oncomplete = () => ok(q.result); t.onerror = () => no(t.error); }); };
  const load = k => kv("readonly", s => s.get(k + SUFFIX)), store = (k, v) => kv("readwrite", s => s.put(v, k + SUFFIX));
  const enc64 = u8 => { let s = ""; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); };
  const dec64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const pipe = async (u8, stream) => new Uint8Array(await new Response(new Blob([u8]).stream().pipeThrough(stream)).arrayBuffer());
  async function derive(password) {
    const base = await crypto.subtle.importKey("raw", te.encode(password), "PBKDF2", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: dec64(params.salt), iterations: params.iter }, base, 256));
  }
  async function lock(name, plain) {
    const iv = crypto.getRandomValues(new Uint8Array(12)), ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode("ds1:" + name) }, key, plain));
    const out = new Uint8Array(13 + ct.length); out[0] = 1; out.set(iv, 1); out.set(ct, 13);
    return out;
  }
  const seal = async (name, obj) => lock(name, await pipe(te.encode(JSON.stringify(obj)), new CompressionStream("gzip")));
  const open = async (name, u8) => new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: u8.subarray(1, 13), additionalData: te.encode("ds1:" + name) }, key, u8.subarray(13)));
  const unseal = async (name, u8) => JSON.parse(td.decode(await pipe(await open(name, u8), new DecompressionStream("gzip"))));

  /* ------------------------------------------------ GitHub */
  async function gh(path, { method = "GET", body, accept = "application/vnd.github+json", tag } = {}) {
    const headers = { Authorization: `Bearer ${token}`, Accept: accept };
    if (tag) headers["If-None-Match"] = tag;
    let r;
    try { r = await fetch(API + path, { method, headers, cache: "no-store", body: body && JSON.stringify(body) }); }
    catch { throw fail("offline", "连不上 GitHub，检查一下网络"); }
    if (r.status === 401) throw fail("token", "这把钥匙无效或已经过期，换一把");
    if (r.status === 403) throw fail(r.headers.get("X-RateLimit-Remaining") === "0" ? "busy" : "token", r.headers.get("X-RateLimit-Remaining") === "0" ? "GitHub 暂时限制了请求，过几分钟会自己恢复" : "这把钥匙没有读写 dispatch-data 的权限");
    return r;
  }
  async function pull() {
    const r = await gh(`/git/ref/heads/state${SUFFIX}`, { tag: etag });
    if (r.status === 304) return false;
    if (r.status === 404) throw (await gh("")).ok ? fail("missing", "Mac 还没有准备好，确认它开着") : fail("token", "这把钥匙看不到 dispatch-data：建钥匙时要在 Repository access 里选它");
    if (!r.ok) throw fail("busy", `GitHub 出错（${r.status}）`);
    const sha = (await r.json()).object.sha, tag = r.headers.get("ETag");
    if (sha !== ref) {
      const files = (await (await gh(`/git/trees/${sha}`)).json()).tree || [];
      for (const f of files) {
        if (blobs[f.path]?.sha === f.sha) continue;
        if (f.path.startsWith("img-")) { blobs[f.path] = { sha: f.sha }; continue; }      // fetched when it is shown
        const b = await gh(`/git/blobs/${f.sha}`, { accept: "application/vnd.github.raw" });
        if (!b.ok) throw fail("busy", `GitHub 出错（${b.status}）`);
        const data = new Uint8Array(await b.arrayBuffer());
        if (f.path === "crypto.json") {
          params = JSON.parse(td.decode(data));
          if (key && params.key_id !== keyId) throw fail("rekey", "密码重设过了，输入新密码");
        }
        if (f.path === "state.bin" && key) { state = await unseal("state", data); store("state", state); }
        if (f.path === "icons.bin" && key) { icons = await unseal("icons", data); store("icons", icons); }
        if (f.path === "crypto.json" || key) blobs[f.path] = { sha: f.sha };
      }
    }
    ref = key ? sha : null; etag = key ? tag : null;
    return true;
  }
  const pictures = new Map();
  function picture(id) {
    if (!pictures.has(id)) pictures.set(id, (async () => {
      const b = blobs[id + ".bin"]; if (!b) throw fail("missing", "这张图已经不在了");
      const r = await gh(`/git/blobs/${b.sha}`, { accept: "application/vnd.github.raw" });
      return URL.createObjectURL(new Blob([await open(id, new Uint8Array(await r.arrayBuffer()))], { type: "image/jpeg" }));
    })().catch(e => { pictures.delete(id); throw e; }));
    return pictures.get(id);
  }
  async function put(name, bytes) {
    for (let i = 0; i < 6; i++) {
      const r = await gh(`/contents/${name}`, { method: "PUT", body: { message: name.slice(0, 4), branch: "inbox" + SUFFIX, content: enc64(bytes) } });
      if (r.ok || r.status === 422) return;          // 422: an earlier try did arrive
      if (r.status !== 409 && r.status < 500) throw fail("busy", `GitHub 出错（${r.status}）`);
      await sleep(400 * (i + 1) + Math.random() * 400);
    }
    throw fail("busy", "GitHub 忙，稍后再试");
  }
  const PART = 4e6, MOST = 1e8;
  async function upload(m) {              // attachments first, sealed piece by piece; a second try goes on where the first one stopped
    const all = m.files.reduce((n, f) => n + f.size, 0) || 1; let done = 0;
    for (const f of m.files) {
      for (let i = 0; i < f.parts; i++) {
        const piece = new Uint8Array(await f.file.slice(i * PART, (i + 1) * PART).arrayBuffer());
        if (i >= f.sent) { await put(`file-${f.id}-${i}.bin`, await lock(`file/${f.id}/${i}`, piece)); f.sent = i + 1; }
        done += piece.length; m.up = Math.floor(100 * done / all); drawPanel();
      }
    }
  }
  async function send(op, rest) {
    const id = rest.id || hex(crypto.getRandomValues(new Uint8Array(16)));
    await put(`req-${id}.bin`, await seal("req/" + id, { ...rest, id, ts: Date.now(), op }));
    return id;
  }

  /* ------------------------------------------------ first time on a device */
  function gate(build) {
    const g = $("#gate"), form = el("form"), err = el("p", "err");
    $("#app").hidden = true; g.hidden = false; started = false;
    const submit = build(form, err);
    form.append(err);
    form.onsubmit = async e => {
      e.preventDefault();
      const b = form.querySelector("button"); b.disabled = true; err.textContent = "";
      try { await submit(); } catch (x) { err.textContent = x.message; b.disabled = false; }
    };
    g.replaceChildren(form);
    form.querySelector("input")?.focus();
  }
  function field(form, label, attrs) { const i = Object.assign(el("input"), attrs); i.setAttribute("aria-label", label); i.placeholder = label; form.append(i); return i; }
  function askToken(message) {
    gate((form, err) => {
      form.append(el("h1", "", "总管"));
      const ol = el("ol"), li = el("li"), a = el("a", "", "打开 GitHub 建一把钥匙");
      a.href = TOKEN_URL; a.target = "_blank"; a.rel = "noopener";
      li.append(a, "（名称和权限已经填好）");
      ol.append(li, el("li", "", "Repository access 选 Only select repositories，再选 dispatch-data"), el("li", "", "点最下面的 Generate token，复制下来贴到这里"));
      form.append(ol);
      const i = field(form, "贴上钥匙", { type: "password", autocomplete: "off", required: true });
      form.append(el("button", "", "继续")); err.textContent = message || "";
      return async () => { token = i.value.trim(); etag = ref = null; blobs = {}; await pull(); localStorage.setItem(LS_TOKEN, token); askPassword(); };
    });
  }
  function askPassword(message) {
    const first = !params.paired;
    gate((form, err) => {
      form.append(el("h1", "", first ? "设一个密码" : "输入密码"), el("p", "", first ? "对话和任务都用它加密，GitHub 上看不到内容。其他设备输入同一个密码就能用。" : "跟第一台设备设的一样。"));
      const i = field(form, "密码（至少 8 位）", { type: "password", minLength: 8, required: true, autocomplete: first ? "new-password" : "current-password" });
      const again = first && field(form, "再输入一次", { type: "password", required: true, autocomplete: "new-password" });
      form.append(el("button", "", first ? "开始用" : "打开")); err.textContent = message || "";
      return async () => {
        if (first && i.value !== again.value) throw new Error("两次输入的不一样");
        const raw = await derive(i.value), id = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", raw)).slice(0, 8));
        if (first) {
          const pub = await crypto.subtle.importKey("spki", dec64(params.pub), { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
          await put(`pair-${hex(crypto.getRandomValues(new Uint8Array(8)))}.bin`, new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pub, te.encode(JSON.stringify({ key: enc64(raw) })))));
          err.textContent = "正在等 Mac 回应…";
          for (let n = 0; !params.paired; n++) { if (n > 40) throw new Error("Mac 没有回应，确认它开着，再试一次"); await sleep(1500); await pull(); }
        }
        if (id !== params.key_id) throw new Error("密码不对");
        key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]); keyId = id;
        await store("key", { key, keyId });
        etag = ref = null; blobs = {}; await pull(); start();
      };
    });
  }

  /* ------------------------------------------------ words */
  const ago = t => { const m = Math.round((Date.now() - t) / 60000); return m < 1 ? "刚刚" : m < 60 ? `${m} 分钟前` : m < 1440 ? `${Math.floor(m / 60)} 小时前` : `${Math.floor(m / 1440)} 天前`; };
  const span = ms => { const m = Math.max(0, Math.round(ms / 60000)); return m < 1 ? "1 分钟" : m < 60 ? `${m} 分钟` : `${Math.floor(m / 60)} 小时 ${m % 60} 分`; };
  const day = t => { const d = new Date(t); return `${d.getMonth() + 1}月${d.getDate()}日 ${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`; };
  const isLive = t => t.state === "running" || t.state === "queued";
  const isNeed = t => !t.accepted && t.state === "done";
  const isFail = t => !t.accepted && t.state === "failed";
  const tagOf = t => t.accepted ? ["ok", "没问题了"] : t.state === "queued" ? ["run", "马上开始"] : t.state === "running" ? ["run", "在做"]
    : t.state === "failed" ? ["fail", "没做成"] : t.state === "stopped" ? ["off", "已停止"] : t.ask ? ["wait", "要你定"] : ["wait", "等你测"];
  const nameOf = m => state.models[m] || m || "模型未知";
  const who = x => nameOf(x.model) + (x.effort ? ` ${x.effort}` : "");
  const game = k => state.games.find(g => g.key === k) || { key: null, name: "其他" };
  const act = (text, fn, cls) => { const b = el("button", cls, text); b.type = "button"; b.onclick = fn; return b; };
  const tag = ([tone, text]) => el("span", "tag " + tone, text);
  const link = (href, cls, text) => { const a = el("a", cls, text); a.href = href; if (/^https/.test(href)) { a.target = "_blank"; a.rel = "noopener"; } return a; };
  const add = (n, ...kids) => { n.append(...kids.filter(k => k != null && k !== false)); return n; };
  function icon(g, small) {
    const cls = "icon" + (small ? " s" : "");
    if (!icons[g.key]) return el("span", cls, g.name[0]);
    const i = el("img", cls); i.src = "data:image/png;base64," + icons[g.key]; i.alt = ""; return i;
  }
  function bar(x) {
    if (x.steps?.length) { const b = el("div", "bar"); for (const s of x.steps) b.append(el("i", s.s === "todo" ? "" : s.s)); return b; }
    if (x.guess != null) { const b = el("div", "bar guess"), i = el("i"); i.style.width = x.guess + "%"; b.append(i); return b; }
    return add(el("div", "bar plan"), el("i"));
  }
  function pct(value, guess) { const n = el("span", "pct"); if (value == null) return el("span", "tag run", "拆步骤"); if (guess) n.append(el("small", "", "约")); n.append(value + "%"); return n; }

  /* ------------------------------------------------ the board: what runs, what waits for the user, how much quota is left */
  const mineOf = k => {
    const tasks = state.tasks.filter(t => t.project === k).sort((a, b) => b.updated - a.updated), convs = state.convs.filter(c => (c.project ?? null) === k);
    return { live: [...tasks.filter(isLive), ...convs.filter(c => c.busy)], need: [...tasks.filter(isNeed), ...convs.filter(c => c.waiting && !c.busy)], fail: tasks.filter(isFail),
      idle: convs.filter(c => !c.busy && !c.waiting), old: tasks.filter(t => !isLive(t) && !isNeed(t) && !isFail(t)) };
  };
  function meter(name, q) {
    const used = q.resets < Date.now() ? 0 : q.used, n = el("div", "meter" + (used >= 80 ? " high" : "")), i = el("i"); i.style.width = Math.min(100, used) + "%";
    return add(n, add(el("p"), el("span", "", name), el("b", "", used + "%")), add(el("div"), i));
  }
  function drawBoard() {
    const groups = [...state.games, ...(state.convs.some(c => !c.project) ? [{ key: null, name: "其他" }] : [])].map(g => ({ g, ...mineOf(g.key) }));
    const count = k => groups.reduce((n, x) => n + x[k].length, 0), sum = [];
    for (const [k, text] of [["need", " 个等你"], ["fail", " 个没做成"], ["live", " 个在跑"]]) if (count(k)) sum.push(el("span", k, count(k) + text));
    $("#sum").replaceChildren(...sum.length ? sum : ["都停着"]);
    document.title = count("need") ? `（${count("need")}）总管` : "总管";

    // One card for each project. What needs the user or runs comes first; each card goes into the shortest column.
    const hot = x => x.live.length + x.need.length + x.fail.length > 0, all = x => [...x.need, ...x.fail, ...x.live, ...x.idle, ...x.old.slice(0, opened.has("old" + x.g.key) ? 99 : 1)];
    const list = groups.filter(x => all(x).length).sort((a, b) => hot(b) - hot(a)), tall = x => 64 + all(x).reduce((h, i) => h + (isQuiet(i) ? 50 : 100), 0), room = $("#board");
    const most = Math.max(1, Math.floor(room.clientWidth / 290)), need = list.reduce((h, x) => h + tall(x), 0) > room.clientHeight * 2 ? 3 : 2;       // two calm columns; a third only when it saves scrolling
    const cols = Array.from({ length: Math.min(most, need) }, () => ({ n: el("div", "col"), h: 0 }));
    for (const x of list) {
      const card = el("section", "card" + (hot(x) ? "" : " calm")), to = cols.reduce((a, b) => b.h < a.h ? b : a);
      const name = add(el("h2"), x.g.branch ? act(x.g.name, () => toProject(x.g.key)) : x.g.name), more = x.old.length - 1, k = "old" + x.g.key;
      add(card, add(el("div", "ghead"), icon(x.g), name), ...all(x).map(row), more > 0 && act(opened.has(k) ? "收起" : `还有 ${more} 个做过的`, () => { opened.has(k) ? opened.delete(k) : opened.add(k); drawBoard(); }, "more"));
      to.n.append(card); to.h += tall(x);
    }
    $("#games").replaceChildren(...cols.map(c => c.n));
    $("#idle").replaceChildren(...groups.filter(x => !hot(x) && x.g.branch).map(x => add(act("", () => toProject(x.g.key), all(x).length ? "small" : ""), icon(x.g, true), x.g.name)), act("＋ 新项目", newGame), ...canPush ? [act("做完提醒我", subscribe)] : []);
    $("#quota").replaceChildren(...state.quota.map(q => add(meter(`${q.who} ${q.span}`, q), el("small", "num", q.resets > Date.now() ? `${day(q.resets)} 重置` : ""))));
    const chat = state.messages[state.messages.length - 1];
    $("#unread").hidden = !chat || chat.who === "me" || chat.id <= (localStorage.getItem(LS_READ) || "");
  }
  const firstLine = text => (text || "").trim().split(/\n|(?<=[。！？])/)[0].replace(/[*`#]/g, "").slice(0, 120);
  const isTask = x => !!x.rounds, isOn = x => isTask(x) ? x.state === "running" : x.busy;
  const isQuiet = x => isTask(x) ? !isLive(x) && !isNeed(x) && !isFail(x) : !x.busy && !x.waiting;
  // One conversation: its name, how far it is, what it is doing now.
  function row(x) {
    const task = isTask(x), on = isOn(x), quiet = isQuiet(x), n = el("div", "row" + (quiet ? " quiet" : "") + (view().id === x.id ? " on" : ""));
    const now = task ? (on ? x.steps?.find(s => s.s === "doing")?.t || x.activity || "刚开始" : x.state === "queued" ? "马上开始" : firstLine(x.rounds[x.rounds.length - 1]?.report)) : x.about || x.now || "";
    const time = on && task ? `已做 ${span(Date.now() - x.started)}` : ago(task ? x.updated : x.at || Date.now());
    const val = on ? (task || x.pct != null ? pct(x.pct, !task) : tag(["run", "在做"])) : quiet ? el("span", "time num", time) : tag(task ? tagOf(x) : ["wait", "在问你"]);
    add(n, add(el("h3"), link(`#${task ? "task" : "conv"}/${x.id}`, "", task ? x.title : x.name)), val, on && bar(task ? x : { guess: x.pct ?? undefined }), el("p", "now", now));
    if (!quiet) n.append(task && isNeed(x) && !x.ask ? act("没问题", e => accept(x, e.target), "pass") : el("span", "time num", time));
    return n;
  }
  async function accept(t, b) {
    b.disabled = true;
    try { await send("accept", { task: t.id }); t.accepted = Date.now(); draw(); } catch (e) { b.disabled = false; notice(e.message); }
  }

  /* ------------------------------------------------ the conversation: the manager, a task, or one that is open on the Mac */
  const view = () => { const [k, id] = location.hash.slice(1).split("/"); return { k: k || "chat", id }; };
  const wide = () => matchMedia("(min-width: 1000px)").matches;
  let shown = "", drawn = "";
  function drawPanel() {
    const v = view(), body = $("#pbody"), id = v.k + "/" + (v.id || ""), fresh = id !== shown, atEnd = body.scrollHeight - body.scrollTop - body.clientHeight < 90;
    const t = v.k === "task" && state.tasks.find(x => x.id === v.id), c = v.k === "conv" && state.convs.find(x => x.id === v.id);
    const g = game((t || c)?.project ?? null);
    $("#phead").replaceChildren(...head(v, t, c, g));
    const now = JSON.stringify([id, t, c, v.k === "chat" && [state.messages, state.thinking], outbox.map(m => [m.id, m.failed, m.sent, m.up])]);
    if (now !== drawn) {                                    // untouched while nothing changed: no flicker, folded things stay as they are
      body.replaceChildren(...t ? taskView(t) : c ? [add(el("section", "round"), ...convView(c, g))] : v.k === "chat" ? [add(el("section", "round"), ...chatView())] : [el("p", "hint", "这个已经不在了，可能对话在电脑上关掉了。")]);
      drawn = now;
      if (fresh) { shown = id; body.scrollTop = v.k === "chat" || c ? 1e9 : 0; if (t) $(".round:last-of-type")?.scrollIntoView({ block: "start" }); }
      else if (atEnd) body.scrollTop = 1e9;
    }
    $("#composer").classList.toggle("away", !(t || v.k === "chat" || (c && g.branch)));
    aimAt(t ? { op: "reply", id: t.id, t } : c && g.branch ? { op: "adopt", id: c.id, c } : { op: "say", id: "" });
    if (v.k === "chat" && state.messages.length && (location.hash || wide())) localStorage.setItem(LS_READ, state.messages[state.messages.length - 1].id);
  }
  function head(v, t, c, g) {
    const back = link("#", "back"); back.setAttribute("aria-label", "回到总管");
    back.onclick = e => { if (hops && !wide()) { e.preventDefault(); history.back(); } };
    back.innerHTML = '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 5l-7 7 7 7"/></svg><span>总管</span>';
    if (v.k === "chat") return wide() ? [] : [back];
    const x = t || c, name = t ? t.title : c ? c.name : "";
    const sub = t ? [g.name, who(t), t.state === "running" ? `已做 ${span(Date.now() - t.started)}` : ago(t.updated), t.branch !== g.branch && `推到 ${t.branch}`]
      : c ? [g.name, nameOf(c.model), c.at && ago(c.at)] : [];
    const right = el("div", "acts");
    if (x && isOn(x) && (t || c.pct != null)) right.append(pct(x.pct, !t)); else if (x && !isQuiet(x)) right.append(tag(t ? tagOf(t) : ["wait", "在问你"]));
    if (t && isNeed(t) && !t.ask) right.append(act("没问题", e => accept(t, e.target), "btn main"));
    if (t && isLive(t)) right.append(stopButton(t));
    if (t && (t.state === "failed" || t.state === "stopped")) right.append(act("接着做", () => say({ op: "reply", task: t.id, text: "接着做完。" }), "btn"));
    const line = x && isOn(x) && el("div", "edge"); if (line) { const i = el("i"); i.style.width = (x.pct ?? 0) + "%"; line.append(i); }
    return [back, add(el("div", "who"), el("h2", "", name), el("p", "num", sub.filter(Boolean).join(" · "))), right, line].filter(Boolean);
  }

  /* ------------------------------------------------ where the user writes */
  const drafts = JSON.parse(localStorage.getItem(LS_DRAFT) || "{}"), pick = { project: "", model: "", effort: "" };
  let aim = null;
  function aimAt(next) {
    const same = aim && aim.op === next.op && aim.id === next.id, { t, c } = next; aim = next;
    if (!same) {
      $("#text").value = drafts[next.op + next.id] || ""; kit = []; drawKit(); closePop(); grow();
      if (t) choose({ model: t.model, effort: t.effort || "" });
      else if (c) choose({ model: state.models[c.model] ? c.model : state.default, effort: "" });
      else choose({ model: state.models[model] ? model : state.default, effort: localStorage.getItem(LS_EFFORT) || "" });
      if (wide()) $("#text").focus({ preventScroll: true });
    }
    $("#text").placeholder = t ? (isLive(t) ? "补充一句，这一轮做完接着做" : t.ask ? "你的决定" : "测完哪里不对，或者还要加什么") : c ? "带着它的记忆接着做，要做什么" : "要做什么";
  }
  function keepDraft() { const k = aim.op + aim.id, v = $("#text").value; if (v) drafts[k] = v; else delete drafts[k]; localStorage.setItem(LS_DRAFT, JSON.stringify(drafts)); }
  function toProject(k) { location.hash = wide() ? "" : "#chat"; setTimeout(() => { choose({ project: k }); $("#text").focus(); }); }
  function newGame() { location.hash = wide() ? "" : "#chat"; setTimeout(() => { $("#text").value = "开个新项目，叫"; grow(); $("#text").focus(); }); }
  const levels = () => state.efforts[pick.model] || [];
  function choose(part) {
    Object.assign(pick, part); if (!levels().includes(pick.effort)) pick.effort = "";
    const p = $("#bproject"), g = game(pick.project); p.hidden = aim.op !== "say" || !pick.project;       // only there once a project's name was clicked
    if (!p.hidden) { p.replaceChildren(icon(g, true), g.name, el("i", "", "×")); p.setAttribute("aria-label", `只对${g.name}说，点一下取消`); }
    $("#bmodel").firstElementChild.textContent = nameOf(pick.model) + (levels().length ? ` · ${pick.effort || "默认 effort"}` : "");
  }
  // A small window over the box: every version and its effort levels at once.
  function closePop() { $("#pop").hidden = true; $("#bmodel").setAttribute("aria-expanded", false); }
  function drawPop() {
    const cell = (on, part, text) => { const b = act(text, () => { choose(part); drawPop(); if (wide()) $("#text").focus(); }, "cell"); b.setAttribute("aria-pressed", on); return b; }, fams = el("div", "fams");
    for (const [name, ids] of state.families) if (name !== "GPT" || !aim.c) fams.append(add(el("div"), el("h4", "", name), ...ids.map(k => cell(pick.model === k, { model: k }, state.models[k]))));
    const seg = add(el("div", "seg"), ...["", ...levels()].map(k => cell(pick.effort === k, { effort: k }, k || (levels().length ? "默认" : "这个版本不分 effort"))));
    $("#pop").replaceChildren(fams, el("h4", "", "effort"), seg); $("#pop").hidden = false; $("#bmodel").setAttribute("aria-expanded", true);
  }
  const pending = (k, id) => outbox.filter(m => m.op === k && (m.task || m.conversation || "") === id).map(m => bubble(m, m.failed ? "没送出去，点这里再发" : m.sent ? "已送出，等 Mac 接收" : m.files?.length ? `正在上传 ${m.up || 0}%` : "正在发送"));
  const size = n => n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + " MB" : Math.max(1, Math.round(n / 1e3)) + " KB";
  const paper = f => add(el("span", "paper" + (f.lost ? " lost" : "")), el("b", "", f.name), el("small", "num", f.lost ? "没有传到" : size(f.size)));
  const opened = new Set();
  function bubble(m, waiting) {
    const n = el("div", "said"), t = m.about && state.tasks.find(x => x.id === m.about), ref = t ? `${game(t.project).name} · ${t.title}` : m.n ? "" : [m.project && game(m.project).name, m.model && nameOf(m.model), m.effort].filter(Boolean).join(" · ");
    if (ref) n.append(el("span", "ref", ref));
    if (m.text) {
      const p = el("p", "", m.text), k = m.text.slice(0, 80) + m.text.length, long = m.text.length > 330 || m.text.split("\n").length > 9;
      n.append(p);
      if (long) { const b = act("", e => { e.stopPropagation(); opened.has(k) ? opened.delete(k) : opened.add(k); set(); }, "more"), set = () => { p.classList.toggle("clamp", !opened.has(k)); b.textContent = opened.has(k) ? "收起" : "全部显示"; }; set(); n.append(b); }
    }
    const pics = (m.thumbs || []).filter(s => /^data:image\//.test(s));
    if (pics.length) { const d = el("div", "pics"); for (const s of pics) { const i = el("img"); i.src = s; i.alt = "截图"; d.append(i); } n.append(d); }
    if (m.files?.length) n.append(add(el("div", "papers"), ...m.files.map(paper)));
    if (waiting) n.append(el("span", "state num", waiting));
    if (m.failed) { n.style.cursor = "pointer"; n.onclick = () => deliver(m); }
    return n;
  }
  // The workers write light markdown: lists, bold, code, links. Built as nodes, never as HTML.
  function rich(text) {
    const box = el("div", "rich"), fill = (n, s) => {
      for (const p of s.split(/(\*\*[^*]+\*\*|`[^`]+`|https?:\/\/[^\s）)」，。；]+)/)) if (p) n.append(/^\*\*.+\*\*$/.test(p) ? el("b", "", p.slice(2, -2)) : /^`.+`$/.test(p) ? el("code", "", p.slice(1, -1)) : /^https?:/.test(p) ? link(p, "url", p) : p);
      return n; };
    for (const line of (text || "").split("\n")) {
      const li = line.match(/^(\s*)([-*•]|\d+[.、)])\s*(.+)/), h = line.match(/^#{1,5}\s+(.+)/);
      if (!line.trim()) box.lastElementChild?.classList.add("gap");
      else if (h) box.append(fill(el("h4"), h[1]));
      else if (li && !/^\d+\.\d/.test(line.trim())) box.append(add(el("p", "li" + (li[1].length > 1 ? " in" : "")), el("span", "num", /\d/.test(li[2]) ? li[2] : "•"), fill(el("span"), li[3])));
      else box.append(fill(el("p"), line));
    }
    return box;
  }
  function fold(k, title, ...inside) { const d = add(el("details", "fold"), add(el("summary", "num"), ...[title].flat()), ...inside); d.open = opened.has(k); d.ontoggle = () => { d.open ? opened.add(k) : opened.delete(k); }; return d; }
  function stopButton(t) {
    const b = act("停止", async () => {
      if (!b.dataset.sure) { b.dataset.sure = 1; b.textContent = "再点一次就停止"; setTimeout(() => { delete b.dataset.sure; b.textContent = "停止"; }, 4000); return; }
      b.disabled = true; b.textContent = "正在停止";
      try { await send("stop", { task: t.id }); } catch (e) { notice(e.message); }
    }, "btn stop");
    return b;
  }
  function taskView(t) {           // oldest first, like any conversation: the newest sits right above the box
    const out = t.rounds.map((r, i) => {
      const last = i === t.rounds.length - 1, n = el("section", "round");
      n.append(el("p", "when num", [t.rounds.length > 1 && `第 ${r.n} 轮`, day(r.started), (t.rounds.length > 1 || r.model !== t.model) && who(r)].filter(Boolean).join(" · ")));
      if (r.text || r.thumbs?.length || r.files?.length) n.append(bubble(r));
      if (r.brief) n.append(fold(t.id + r.n + "b", "总管写的任务说明", el("p", "quote", r.brief)));
      if (last && t.state === "running") {
        const ol = el("ol", "steps"); for (const s of t.steps || [{ s: "doing", t: "看项目、拆步骤" }]) ol.append(add(el("li", s.s), el("span", "", s.t), s.s === "doing" && t.activity && el("small", "dots", t.activity)));
        n.append(ol);
      }
      if (r.report) n.append(rich(r.report));
      if (r.shots?.length) n.append(gallery(r.shots));
      if (r.warn) n.append(el("p", "warn", r.warn));
      if (r.pushed) n.append(add(el("p", "facts num"), link(r.pushed.url, "push", `已推到 ${r.pushed.branch} · ${r.pushed.sha.slice(0, 7)}`), el("span", "", `用了 ${span(r.ended - r.started)}`)));
      if (r.stats) { const ul = el("ul"); for (const c of r.stats.commits) ul.append(el("li", "", c)); n.append(fold(t.id + r.n + "d", [`改了 ${r.stats.files} 个文件 `, el("span", "plus", `+${r.stats.add} `), el("span", "minus", `−${r.stats.del}`)], ul)); }
      return n;
    });
    if (t.waiting.length) out.push(add(el("section", "next"), el("p", "when", "这一轮做完接着做"), ...t.waiting.map(w => bubble({ text: w, n: 1 }))));
    const mine = pending("reply", t.id); return mine.length ? [...out, add(el("section", "next"), ...mine)] : out;
  }
  function convView(c, g) {
    const out = [];
    if (c.windows > 1) out.push(el("p", "warn", `同一个对话在电脑上开了 ${c.windows} 个窗口，关掉一个比较好。`));
    if (c.said) out.push(bubble({ text: c.said, n: 1 }));
    if (c.about) out.push(rich(c.about));
    if (c.now) out.push(el("p", "when", c.busy ? "刚才这一步" : "停下来之前"), rich(c.now));
    if (!g.branch) out.push(el("p", "hint", "这个项目只能看，不能从这里派活。"));
    else if (c.busy) out.push(el("p", "hint", "它还在忙。从这里说话会另开一份接着做，那一份不知道它之后做的事。"));
    return [...out, ...pending("adopt", c.id)];
  }
  function chatView() {
    const out = []; let before = 0;
    const box = { append: (...n) => out.push(...n) };
    for (const m of state.messages) {
      if (m.t && m.t - before > 1800000) out.push(el("p", "when num", day(m.t)));
      before = m.t || before;
      if (m.who === "me") box.append(bubble(m));
      else if (m.who === "boss") box.append(rich(m.text));
      else {
        const t = state.tasks.find(x => x.id === m.task), n = link(`#task/${m.task}`, "note");
        const kind = { ask: ["wait", "要你定"], done: ["ok", "做完了"], failed: ["fail", "没做成"], stopped: ["off", "已停止"] }[m.result] || ["off", ""];
        n.append(add(el("div", "l1"), el("span", "", t ? `${game(t.project).name} · ${t.title}` : "任务"), tag(kind)), el("p", "", m.text)); box.append(n);
      }
    }
    box.append(...pending("say", ""));
    if (state.thinking) box.append(el("p", "hint dots", "总管在安排"));
    if (!out.length) {
      const e = el("div", "empty"), eg = text => act(text, () => { $("#text").value = text; grow(); $("#text").focus(); });
      e.append(el("p", "", "跟总管说要做什么，它会派下去。比如："), eg("用 Opus 给挖穿地球加自动存档"), eg("现在都做到哪了？"), eg("开个新项目，叫"));
      box.append(e);
    }
    return out;
  }
  function drawKit() {
    $("#kit").hidden = !kit.length;
    $("#kit").replaceChildren(...kit.map((k, i) => { const x = act("×", () => { kit.splice(i, 1); drawKit(); }), d = el("div"); x.setAttribute("aria-label", "去掉 " + (k.name || "截图"));
      if (k.thumb) { const img = el("img"); img.src = k.thumb; img.alt = k.name || "截图"; d.append(img); } else d.append(paper(k));
      return add(d, x); }));
    ready();
  }
  const ready = () => $("#send").classList.toggle("off", !$("#text").value.trim() && !(kit.length && aim?.op !== "adopt"));
  function draw() {
    if (!state || !started || !(state.ui >= UI)) return;
    if (state.ui > UI && !sessionStorage.getItem("ds.reloaded" + state.ui)) { sessionStorage.setItem("ds.reloaded" + state.ui, 1); location.reload(); return; }
    outbox = outbox.filter(m => !state.seen.includes(m.id)); saveOut();
    if (document.querySelector("[data-sure]")) return;           // a stop button waits for its second tap
    drawBoard();
    const picked = getSelection();                                // copying from a report: leave it alone
    if (picked.isCollapsed || !$("#pbody").contains(picked.anchorNode)) drawPanel();
  }
  let hops = 0;
  function route() {
    const h = location.hash.slice(1), deep = /^(task|conv)/.test(h);
    $("#app").dataset.view = h ? "panel" : "board"; $("#app").classList.toggle("deep", deep);
    closePop(); if (state && started) { drawPanel(); drawBoard(); }
  }
  function notice(text) { const n = $("#notice"); n.textContent = text; n.hidden = !text; }

  /* ------------------------------------------------ sending */
  const saveOut = () => store("outbox", outbox).catch(() => {});
  async function shrink(file, max, quality) {
    const url = URL.createObjectURL(file), img = new Image();
    try {
      img.src = url; await img.decode();
      const k = Math.min(1, max / Math.max(img.naturalWidth, img.naturalHeight)), c = document.createElement("canvas");
      c.width = Math.round(img.naturalWidth * k); c.height = Math.round(img.naturalHeight * k);
      c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
      return c.toDataURL("image/jpeg", quality);
    } finally { URL.revokeObjectURL(url); }
  }
  async function addFiles(files, pasted) {       // a pasted picture is a screenshot; a picked or dropped one goes over as the original file
    for (const f of files) {
      const pic = f.type.startsWith("image/"), name = f.name || "附件";
      try {
        const thumb = pic ? await shrink(f, 240, .7).catch(() => null) : null;
        if (pic && thumb && (pasted || !matchMedia("(pointer: fine)").matches)) {
          if (kit.filter(k => k.full).length < 8) kit.push({ full: await shrink(f, 1920, .86), thumb }); else notice("一次最多 8 张截图，多的分开发");
          continue;
        }
        if (!f.size) throw 0;
        await f.slice(0, 1).arrayBuffer();                              // a folder cannot be read
        if (kit.filter(k => k.file).length >= 20 || kit.reduce((n, k) => n + (k.size || 0), 0) + f.size > MOST) { notice(`附件一次最多 20 个、合起来 100 MB，「${name}」没加上`); continue; }
        kit.push({ file: f, name, size: f.size, thumb }); notice("");
      } catch { notice(`「${name}」读不了。空文件不行，文件夹要先压成 zip`); }
    }
    drawKit(); if (wide()) $("#text").focus();
  }
  const newId = () => hex(crypto.getRandomValues(new Uint8Array(16)));
  function say(m) {
    m = { id: newId(), t: Date.now(), ...m };
    outbox.push(m); saveOut(); drawPanel(); $("#pbody").scrollTop = 1e9; deliver(m);
  }
  const going = new Set();
  async function deliver(m) {
    if (going.has(m.id)) return;
    going.add(m.id); m.failed = false; drawPanel();
    const { op, failed, thumbs, t, sent, up, files, ...rest } = m;
    try {
      if (files?.length) await upload(m);
      await send(op, { ...rest, files: (files || []).map(({ id, name, size, parts }) => ({ id, name, size, parts })) });
      m.sent = true; saveOut(); drawPanel(); notice(""); tick(true);
    } catch (e) { m.failed = true; saveOut(); drawPanel(); if (e.kind === "token") askToken(e.message); else notice(e.message); }
    finally { going.delete(m.id); }
  }
  function submit() {
    const text = $("#text").value.trim(), { op, id } = aim, { project, ...picked } = pick;
    if (!text && (!kit.length || op === "adopt")) return;
    const shots = kit.filter(k => k.full), m = { op, text, ...picked, thumbs: kit.filter(k => k.thumb).map(k => k.thumb), images: shots.map(({ full, thumb }) => ({ full, thumb })),
      files: kit.filter(k => k.file).map(k => ({ id: newId(), name: k.name, size: k.size, parts: Math.ceil(k.size / PART), sent: 0, file: k.file })) };
    if (op === "reply") m.task = id;
    else if (op === "adopt") m.conversation = id;
    else { m.project = project || null; model = pick.model; localStorage.setItem(LS_MODEL, model); localStorage.setItem(LS_EFFORT, pick.effort); }
    kit = []; $("#text").value = ""; keepDraft(); drawKit(); closePop(); grow();
    if (op === "say") { choose({ project: "" }); if (view().k !== "chat") location.hash = wide() ? "" : "#chat"; }
    say(m);
  }
  function grow() { const t = $("#text"); t.style.height = "auto"; t.style.height = t.scrollHeight + "px"; ready(); }

  /* ------------------------------------------------ notifications */
  let canPush = false, pushOn = false;
  async function checkPush() {
    if (!("PushManager" in window) || !("serviceWorker" in navigator)) return;
    const reg = await navigator.serviceWorker.ready;
    pushOn = !!(await reg.pushManager.getSubscription()); canPush = !pushOn && Notification.permission !== "denied";
  }
  async function subscribe() {
    try {
      if (await Notification.requestPermission() !== "granted") { notice("手机没有允许通知，要到系统设置里打开"); return; }
      const k = state.vapid.replace(/-/g, "+").replace(/_/g, "/"), reg = await navigator.serviceWorker.ready;
      const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: dec64(k + "=".repeat((4 - k.length % 4) % 4)) });
      await send("push", { sub: sub.toJSON() }); await checkPush(); drawBoard();
    } catch (e) { notice(e.message || "通知没开成"); }
  }

  /* ------------------------------------------------ the loop */
  let timer, running = false, looked = 0;
  async function tick(soon) {
    clearTimeout(timer);
    if (!running && document.visibilityState === "visible" && started) {
      running = true;
      try {
        if (Date.now() - looked > 600000) { looked = Date.now(); send("look", {}).catch(() => { looked = 0; }); }      // the Mac refreshes while someone watches
        if (await pull()) draw();
        if (!started) return;
        const off = Date.now() - state.at > 150000 && Date.now() - looked > 45000, stuck = outbox.some(m => m.failed || (m.sent && Date.now() - m.t > 90000));
        notice(off ? `Mac 没回应，最后一次是${ago(state.at)}。你说的话会留着，它开机联网后照做` : stuck ? "有话还没送到 Mac，网可能慢，它会接着送" : "");
      } catch (e) {
        if (e.kind === "token") return askToken(e.message);
        if (e.kind === "rekey") { key = null; return askPassword(e.message); }
        notice(e.message);
      } finally { running = false; }
    }
    timer = setTimeout(tick, soon || outbox.length || state?.thinking ? 1500 : 4000);
  }
  function start() {
    $("#gate").hidden = true; $("#app").hidden = false; started = true;
    route(); draw(); for (const m of outbox) if (!m.sent) deliver(m);          // the page was closed while it was on its way
    checkPush().then(drawBoard); tick(true);
  }

  window.addEventListener("hashchange", () => { hops++; route(); });
  $("#composer").onsubmit = e => { e.preventDefault(); submit(); };
  $("#text").oninput = () => { grow(); keepDraft(); closePop(); };
  $("#bproject").onclick = () => { choose({ project: "" }); $("#text").focus(); };
  $("#bmodel").onclick = () => $("#pop").hidden ? drawPop() : closePop();
  document.addEventListener("pointerdown", e => { if (!e.target.closest("#pop, #bmodel")) closePop(); });
  $("#text").onkeydown = e => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing && e.keyCode !== 229 && matchMedia("(pointer: fine)").matches) { e.preventDefault(); submit(); } };
  document.addEventListener("paste", e => { const f = [...(e.clipboardData?.files || [])]; if (f.length && started) { e.preventDefault(); addFiles(f, true); } });
  document.addEventListener("keydown", e => {        // on the computer: just type; Esc goes back to the manager
    if (e.key === "Escape" && !$("#pop").hidden) return closePop();
    if (!wide() || !started || $("#viewer").open) return;
    if (e.key === "Escape" && location.hash) { location.hash = ""; return; }
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey && document.activeElement === document.body) $("#text").focus();
  });
  $("#file").onchange = e => { addFiles([...e.target.files]); e.target.value = ""; };
  let drag = 0;
  const dropping = on => $("#composer").classList.toggle("drop", on);
  document.addEventListener("dragover", e => { e.preventDefault(); dropping(true); clearTimeout(drag); drag = setTimeout(() => dropping(false), 160); });
  document.addEventListener("drop", e => { e.preventDefault(); dropping(false); if (started && !$("#composer").classList.contains("away")) addFiles([...e.dataTransfer.files]); });
  let sized = 0;
  addEventListener("resize", () => { clearTimeout(sized); sized = setTimeout(() => { if (started) { route(); grow(); } }, 120); });
  $("#viewer").onclick = () => $("#viewer").close();
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") tick(true); });
  setInterval(() => { if (document.visibilityState === "visible") draw(); }, 30000);
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});

  (async () => {
    try {
      const saved = await load("key").catch(() => null);
      outbox = await load("outbox").catch(() => null) || JSON.parse(localStorage.getItem(LS_OUT) || "[]").map(m => ({ ...m, failed: true })); localStorage.removeItem(LS_OUT);
      if (!token) return askToken();
      if (saved) {
        ({ key, keyId } = saved); state = await load("state").catch(() => null); icons = await load("icons").catch(() => null) || {};
        if (state?.ui === UI) start(); else state = null;
      }
      await pull();
      if (!key) return askPassword();
      if (!(state?.ui >= UI)) throw fail("older", "Mac 上的程序正在更新，好了会自动打开");
      if (!started) start(); else draw();
    } catch (e) {
      if (e.kind === "token") askToken(e.message);
      else if (e.kind === "rekey") { key = null; askPassword(e.message); }
      else if (started) notice(e.message);
      else { $("#gate").replaceChildren(el("p", "", e.message), act("再试一次", () => location.reload())); if (e.kind === "older") setTimeout(() => location.reload(), 8000); }
    }
  })();
})();
