"use strict";
/* 总管: the page. It holds no data. With the user's GitHub key it reads the private repo dispatch-data and
   decrypts what the Mac wrote there; what the user says goes back the same way. See dispatcher.py. */
(() => {
  const OWNER = "TimHuang1025", REPO = "dispatch-data";
  const SUFFIX = new URLSearchParams(location.search).get("branches") === "test" ? "-test" : "";
  const API = `https://api.github.com/repos/${OWNER}/${REPO}`;
  const LS_TOKEN = "ds.token" + SUFFIX, LS_OUT = "ds.outbox" + SUFFIX, LS_MODEL = "ds.model" + SUFFIX, LS_READ = "ds.read" + SUFFIX, LS_EFFORT = "ds.effort" + SUFFIX, LS_DRAFT = "ds.drafts" + SUFFIX, UI = 4;
  const TOKEN_URL = "https://github.com/settings/personal-access-tokens/new?" + new URLSearchParams({
    name: "总管", description: "总管网页：只读写 dispatch-data", expires_in: "none", contents: "write" });

  const $ = s => document.querySelector(s);
  const te = new TextEncoder(), td = new TextDecoder();
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const fail = (kind, message) => Object.assign(new Error(message), { kind });
  const hex = u8 => [...u8].map(b => b.toString(16).padStart(2, "0")).join("");
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  let token = localStorage.getItem(LS_TOKEN), key = null, keyId = null, params = null, etag = null, ref = null;
  let state = null, blobs = {}, icons = {}, shots = [], started = false;
  let model = localStorage.getItem(LS_MODEL) || "";
  let outbox = JSON.parse(localStorage.getItem(LS_OUT) || "[]");   // sent, not yet seen by the Mac (text only)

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
  async function seal(name, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12)), plain = await pipe(te.encode(JSON.stringify(obj)), new CompressionStream("gzip"));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode("ds1:" + name) }, key, plain));
    const out = new Uint8Array(13 + ct.length); out[0] = 1; out.set(iv, 1); out.set(ct, 13);
    return out;
  }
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
  function drawBoard() {
    const groups = [...state.games, ...(state.convs.some(c => !c.project) ? [{ key: null, name: "其他" }] : [])].map(g => ({ g, ...mineOf(g.key) }));
    const count = k => groups.reduce((n, x) => n + x[k].length, 0), sum = [];
    for (const [k, text, tone] of [["live", " 个在跑", "run"], ["need", " 个等你", "wait"], ["fail", " 个没做成", "fail"]]) if (count(k)) sum.push(add(el("span", tone), el("b", "", count(k)), text));
    $("#sum").replaceChildren(...sum.length ? sum : ["现在没有在跑的"]);

    // Every project is here, always: those with something going on first, else in their own order.
    const heat = x => x.live.length + x.need.length + x.fail.length > 0;
    groups.sort((a, b) => heat(b) - heat(a));
    $("#games").replaceChildren(...groups.map(x => {
      const { g } = x, r = g.repo, n = el("section", "game" + (heat(x) ? "" : " none")), rows = el("div", "lane");
      const sub = r ? `${ago(r.at)}推送` : g.key ? "只看，不派活" : "没归到项目";
      rows.append(...[...x.live, ...x.need, ...x.fail, ...x.idle].map(i => row(i)));
      if (!rows.childNodes.length) rows.append(el("p", "last", r ? `${ago(r.at)}推送：${r.subject}` : "没有开着的对话"));
      return add(n, add(link(`#game/${g.key ?? "other"}`, "ghead"), icon(g), add(el("div"), el("h2", "", g.name), el("p", "", sub))), rows);
    }));
    $("#idle").replaceChildren(...groups.filter(x => !heat(x)).map(x => add(link(`#game/${x.g.key ?? "other"}`), icon(x.g, true), x.g.name)), act("＋ 新项目", newGame));

    $("#quota").replaceChildren(...state.quota.map(q => add(meter(`${q.who} ${q.span}`, q), el("small", "num", q.resets > Date.now() ? `${day(q.resets).replace("月", "/").replace("日", "")} 重置` : ""))));
    const old = Date.now() - state.at > 150000, m = $("#mac"), off = old && looked && Date.now() - looked > 45000;
    m.classList.toggle("off", !!off); m.classList.toggle("old", old);
    m.replaceChildren(el("i"), off ? `Mac 没回应（${ago(state.at)}）` : old ? "正在更新" : "Mac 在线", el("span", "num", !old && state.mac?.cpu != null ? `处理器 ${state.mac.cpu}%` : ""));
    const chat = state.messages[state.messages.length - 1];
    $("#unread").hidden = !chat || chat.who === "me" || chat.id <= (localStorage.getItem(LS_READ) || "");
  }
  function meter(name, q) {
    const over = q.resets < Date.now(), used = over ? 0 : q.used, n = el("div", "meter" + (used >= 80 ? " high" : "")), i = el("i"); i.style.width = Math.min(100, used) + "%";
    return add(n, add(el("p"), el("span", "", name), el("b", "", over ? "已重置" : used + "%")), add(el("div"), i));
  }
  const firstLine = text => (text || "").trim().split(/\n|(?<=[。！？])/)[0].slice(0, 90);
  // One conversation = one line. The phone shows name, bar and %; the computer shows every column; `more` is for a project's own page.
  function row(x, more) {
    const task = !!x.rounds, running = task ? x.state === "running" : x.busy, quiet = !running && (task ? !isLive(x) && !isNeed(x) && !isFail(x) : !x.waiting);
    const n = el("div", "row" + (quiet ? " quiet" : "") + (view().id === x.id ? " on" : "")), name = add(el("h3"), link(`#${task ? "task" : "conv"}/${x.id}`, "", task ? x.title : x.name));
    const now = task ? (running ? x.steps?.find(s => s.s === "doing")?.t || x.activity || "刚开始" : x.state === "queued" ? "" : firstLine(x.rounds[x.rounds.length - 1]?.report)) : x.about || x.now || "";
    const val = add(el("span", "val"), running ? (task || x.pct != null ? pct(x.pct, !task) : tag(["run", "在做"])) : tag(task ? tagOf(x) : x.waiting ? ["wait", "在问你"] : ["off", "停着"]));
    if (task && isNeed(x) && !x.ask && !more) val.append(act("没问题", e => accept(x, e.target), "pass"));
    const when = running && task ? span(Date.now() - x.started) : task ? ago(x.updated) : x.at ? ago(x.at) : "";
    const what = el("span", "now", now); what.title = now;
    add(n, name, what, running && bar(task ? x : { guess: x.pct ?? undefined }), val, el("span", "who", task ? who(x) : nameOf(x.model)), el("span", "time num", when));
    if (more) n.append(el("p", "meta num", [task ? who(x) : `电脑上开的 · ${nameOf(x.model)}`, task && x.pushed && `已推到 ${x.pushed.branch}`, when].filter(Boolean).join(" · ")));
    return n;
  }
  async function accept(t, b) {
    b.disabled = true;
    try { await send("accept", { task: t.id }); t.accepted = Date.now(); draw(); } catch (e) { b.disabled = false; notice(e.message); }
  }

  /* ------------------------------------------------ the panel */
  const view = () => { const [k, id] = location.hash.slice(1).split("/"); return { k: k || "chat", id }; };
  let shown = "";
  function drawPanel() {
    const v = view(), body = $("#pbody"), id = v.k + "/" + (v.id || ""), fresh = id !== shown, atEnd = body.scrollHeight - body.scrollTop - body.clientHeight < 90;
    const t = v.k === "task" && state.tasks.find(x => x.id === v.id), c = v.k === "conv" && state.convs.find(x => x.id === v.id);
    const own = v.k === "game" && (state.games.find(x => x.key === v.id) || game(null)), g = own || game((t || c)?.project ?? null), title = own ? "" : t || c ? g.name : v.k === "status" ? "额度和这台 Mac" : "总管";
    const back = link("#", "back"); back.setAttribute("aria-label", "返回");
    back.onclick = e => { if (hops && !wide()) { e.preventDefault(); history.back(); } };
    back.innerHTML = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 5l-7 7 7 7"/></svg>';
    $("#phead").replaceChildren(...[back, (t || c) && icon(g, true), el("h2", "", title)].filter(Boolean));
    if (t) body.replaceChildren(...taskView(t));
    else if (c) body.replaceChildren(...convView(c, g));
    else if (own) body.replaceChildren(...gameView(own));
    else if (v.k === "status") body.replaceChildren(...statusView());
    else if (v.k === "chat") body.replaceChildren(chatView());
    else body.replaceChildren(el("p", "hint", "这个已经不在了，可能对话在电脑上关掉了。"));
    if (fresh) { shown = id; body.scrollTop = v.k === "chat" ? 1e9 : 0; }
    else if (v.k === "chat" && atEnd) body.scrollTop = 1e9;
    $("#composer").classList.toggle("away", !(t || v.k === "chat" || (c && g.branch)));      // the phone only shows it where it makes sense; the computer always
    aimAt(t ? { op: "reply", id: t.id, t } : c && g.branch ? { op: "adopt", id: c.id, c } : { op: "say", id: "" }, fresh && own && own.branch ? own.key : null);
    if (v.k === "chat" && state.messages.length && (location.hash || wide())) localStorage.setItem(LS_READ, state.messages[state.messages.length - 1].id);
  }

  /* ------------------------------------------------ the one place to write: it talks to the manager, or to the line that was clicked */
  const wide = () => matchMedia("(min-width: 1000px)").matches;
  const drafts = JSON.parse(localStorage.getItem(LS_DRAFT) || "{}");
  let aim = null;
  function aimAt(next, project) {
    const same = aim && aim.op === next.op && aim.id === next.id; aim = next;
    if (!same) {
      $("#text").value = drafts[next.op + next.id] || ""; shots = []; options(next.t, next.c); grow();
      if (wide()) $("#text").focus({ preventScroll: true });
    }
    if (project != null && next.op === "say") choose("project", project);
    $("#text").placeholder = next.t ? (isLive(next.t) ? "补充一句，这一轮做完接着做" : next.t.ask ? "你的决定" : "测完哪里不对，或者还要加什么") : next.c ? "接着这个对话，要做什么" : wide() ? "要做什么？截图可以直接贴进来" : "要做什么";
  }
  function keepDraft() { const k = aim.op + aim.id, v = $("#text").value; if (v) drafts[k] = v; else delete drafts[k]; localStorage.setItem(LS_DRAFT, JSON.stringify(drafts)); }
  function choose(id, value) { $("#" + id).value = value; if (id === "model") efforts($("#effort").value); fit($("#" + id)); choices(); }
  function newGame() { if (location.hash !== "#chat") location.hash = wide() ? "" : "#chat"; setTimeout(() => { $("#text").value = "开个新项目，叫"; grow(); $("#text").focus(); }); }
  function choices() {            // the same three selects, laid out as buttons for the computer
    const chip = (id, value, ...inside) => { const b = add(act("", () => { choose(id, value); $("#text").focus(); }), ...inside); b.setAttribute("aria-pressed", $("#" + id).value === value); return b; };
    const { t, c } = aim, line = $("#aim");
    if (t || c) line.replaceChildren(icon(game((t || c).project ?? null), true), el("b", "", t ? `回「${t.title}」` : `接着「${c.name}」做`), act("改跟总管说", () => { location.hash = ""; }, "off"));
    else line.replaceChildren(...[...$("#project").options].map(o => o.value ? chip("project", o.value, icon(game(o.value), true), o.textContent) : chip("project", "", "自动认项目")), act("＋ 新项目", newGame, "off"));
    const all = [...$("#model").options].map(o => o.value), quick = state.families.map(([, ids]) => ids[0]).filter(k => all.includes(k)), now = $("#model").value;
    const rest = el("select", quick.includes(now) ? "" : "on"); rest.setAttribute("aria-label", "其他版本");
    rest.append(option("", "其他版本"), ...[...$("#model").children].map(g => { const n = g.cloneNode(true); for (const o of [...n.children]) if (quick.includes(o.value)) o.remove(); return n; }).filter(g => g.children.length));
    rest.value = quick.includes(now) ? "" : now; rest.onchange = () => { if (rest.value) choose("model", rest.value); };
    $("#cmodel").replaceChildren(...quick.map(k => chip("model", k, state.models[k])), rest); fit(rest);
    $("#ceffort").replaceChildren(...[...$("#effort").options].map(o => chip("effort", o.value, o.value || $("#effort").options.length > 1 ? o.textContent : "这个版本不分 effort")));
  }
  const option = (value, text) => { const o = el("option", "", text); o.value = value; return o; };
  function fill(s, nodes, value) { s.replaceChildren(...nodes); s.value = value; fit(s); }
  const pen = document.createElement("canvas").getContext("2d");
  function fit(s) {       // a select is as wide as its longest choice; make it as wide as the chosen one
    const css = getComputedStyle(s); pen.font = `${css.fontWeight} ${css.fontSize} ${css.fontFamily}`;
    s.style.width = Math.ceil(pen.measureText(s.selectedOptions[0]?.textContent || "").width) + 4 + "px";
  }
  function efforts(value) {       // only the levels this version really has
    const list = state.efforts[$("#model").value] || [];
    fill($("#effort"), [option("", list.length ? "默认" : "不分档"), ...list.map(k => option(k, k))], list.includes(value) ? value : "");
  }
  function options(t, c) {
    const models = gpt => state.families.filter(([n]) => gpt || n !== "GPT").map(([n, ids]) => { const g = el("optgroup"); g.label = n; g.append(...ids.map(k => option(k, state.models[k]))); return g; });
    $("#wproject").hidden = !!(t || c);
    fill($("#project"), [option("", "自动认"), ...state.games.filter(g => g.branch).map(g => option(g.key, g.name))], "");
    if (t) fill($("#model"), models(true), t.model);
    else if (c) fill($("#model"), models(false), state.models[c.model] ? c.model : state.default);
    else fill($("#model"), models(true), state.models[model] ? model : state.default);
    efforts(t ? t.effort : c ? "" : localStorage.getItem(LS_EFFORT));
    choices(); drawShots();
  }
  const pending = (k, id) => outbox.filter(m => m.op === k && (m.task || m.conversation) === id).map(m => bubble(m, m.failed ? "没送出去，点这里再发" : "已送出，等 Mac 接收"));
  function bubble(m, waiting) {
    const n = el("div", "said"), t = m.about && state.tasks.find(x => x.id === m.about), ref = t ? `${game(t.project).name} · ${t.title}` : m.ended || m.n ? "" : [m.project && game(m.project).name, m.model && nameOf(m.model), m.effort].filter(Boolean).join(" · ");
    add(n, ref && el("span", "ref", ref), m.text || "");
    const pics = (m.thumbs || []).filter(s => /^data:image\//.test(s));
    if (pics.length) { const d = el("div", "pics"); for (const s of pics) { const i = el("img"); i.src = s; i.alt = "截图"; d.append(i); } n.append(d); }
    if (waiting) n.append(el("span", "state", waiting));
    if (m.failed) { n.style.cursor = "pointer"; n.onclick = () => deliver(m); }
    return n;
  }
  function stopButton(t) {
    const b = act("停止", async () => {
      if (!b.dataset.sure) { b.dataset.sure = 1; b.textContent = "再点一次就停止"; setTimeout(() => { delete b.dataset.sure; b.textContent = "停止"; }, 4000); return; }
      b.disabled = true; b.textContent = "正在停止";
      try { await send("stop", { task: t.id }); } catch (e) { notice(e.message); }
    }, "btn stop");
    return b;
  }
  function taskView(t) {
    const out = [el("h2", "title", t.title), add(el("p", "line"), tag(tagOf(t)), who(t), el("span", "num", t.state === "running" ? `已做 ${span(Date.now() - t.started)}` : ago(t.updated)), el("span", "", `推到 ${t.branch}`))];
    if (t.state === "running") {
      const done = (t.steps || []).filter(s => s.s === "done").length;
      out.push(add(el("div", "big"), t.pct != null && el("b", "", t.pct + "%"), el("span", "", t.steps ? `${done} / ${t.steps.length} 步` : "正在看项目、拆步骤")), bar(t));
      if (t.steps) { const ol = el("ol", "steps"); for (const s of t.steps) ol.append(el("li", s.s, s.t)); out.push(ol); }
      if (t.activity) out.push(el("p", "live dots", t.activity));
      for (const w of t.waiting) out.push(el("h3", "", "这一轮做完接着做"), el("p", "quote", w));
    }
    const acts = el("div", "acts");
    if (isNeed(t) && !t.ask) acts.append(act("测过了，没问题", e => accept(t, e.target), "btn main"));
    if (isLive(t)) acts.append(stopButton(t));
    if (t.state === "failed" || t.state === "stopped") acts.append(act("接着做", () => say({ op: "reply", task: t.id, text: "接着做完。" }), "btn"));
    if (acts.childNodes.length) out.push(acts);
    out.push(...pending("reply", t.id));
    for (const r of [...t.rounds].reverse()) {
      const n = el("section", "round");
      n.append(add(el("p", "n num"), el("span", "", `第 ${r.n} 轮 · ${who(r)}`), el("span", "", r.ended ? `${day(r.ended)}，用了 ${span(r.ended - r.started)}` : "进行中")));
      if (r.text || r.thumbs?.length) n.append(bubble(r));
      if (r.report) n.append(el("p", "report", r.report));
      if (r.shots?.length) n.append(gallery(r.shots));
      if (r.warn) n.append(el("p", "warn", r.warn));
      if (r.pushed) n.append(add(el("p", "line"), link(r.pushed.url, "push", `已推到 ${r.pushed.branch} · ${r.pushed.sha.slice(0, 7)}`)));
      if (r.stats) {
        const d = el("details", "diff"), ul = el("ul");
        for (const c of r.stats.commits) ul.append(el("li", "", c));
        d.append(add(el("summary", "num"), `改了 ${r.stats.files} 个文件 `, el("span", "plus", `+${r.stats.add} `), el("span", "minus", `−${r.stats.del}`)), ul); n.append(d);
      }
      if (r.brief) n.append(add(el("details", "diff"), el("summary", "", "总管写的任务说明"), el("p", "quote", r.brief)));
      out.push(n);
    }
    return out;
  }
  function gallery(list) {
    const box = el("div", "gallery");
    for (const s of list) {
      const i = el("img"), b = act("", () => { const v = $("#viewer"); v.firstElementChild.src = i.src; v.showModal(); }); i.alt = s.name;
      b.append(i, el("span", "", s.name)); box.append(b);
      picture(s.id).then(u => { i.src = u; }).catch(() => { b.lastChild.textContent = "图没读到"; });
    }
    return box;
  }
  function convView(c, g) {
    const out = [el("h2", "title", c.name), add(el("p", "line"), tag(c.busy ? ["run", "在做"] : c.waiting ? ["wait", "在问你"] : ["off", "停着"]), nameOf(c.model), c.at && el("span", "num", ago(c.at)))];
    if (c.busy) out.push(add(el("div", "big"), c.pct != null && el("b", "", `${c.pct}%`), el("span", "", c.pct == null ? "正在估进度" : "估计的，这个对话没有步骤记录")), bar({ guess: c.pct ?? undefined }));
    if (c.about) out.push(el("h3", "", "在做什么"), el("p", "", c.about));
    if (c.now) out.push(el("h3", "", c.busy ? "刚才这一步" : "停下来之前"), el("p", "live", c.now));
    if (c.said) out.push(el("h3", "", "你最后说的"), el("p", "quote", c.said));
    if (c.windows > 1) out.push(el("p", "warn", `同一个对话在电脑上开了 ${c.windows} 个窗口，关掉一个比较好。`));
    out.push(...pending("adopt", c.id));
    out.push(el("p", "hint", g.branch ? "在下面说一句，就会带着它的记忆另开一份接着做，做完推到 GitHub。电脑上原来那个不受影响。" : "这个项目只能看，不能从这里派活。"));
    if (c.busy && g.branch) out.push(el("p", "hint", "它现在还在忙，接过来的那份不知道它之后做的事。"));
    return out;
  }
  function statusView() {
    const m = state.mac || {}, out = [el("p", "line num", `${ago(state.at)}更新`)];
    if (state.quota.length) out.push(el("h3", "", "额度"), ...state.quota.map(q => add(meter(`${q.who} ${q.span}`, q), el("p", "hint num", q.resets < Date.now() ? "" : `${day(q.resets)} 重置，${ago(q.at)}读到的`))));
    const load = (name, v) => meter(name, { used: v, resets: Infinity });
    if (m.cpu != null) out.push(el("h3", "", "电脑"), load("处理器", m.cpu), m.mem != null ? load("内存", m.mem) : "", el("p", "hint", `硬盘还剩 ${m.disk} GB`));
    const b = act("做完提醒我", subscribe, "btn"); b.hidden = !canPush;
    out.push(el("h3", "", "手机通知"), canPush ? b : el("p", "hint", pushOn ? "已经开了，做完、没做成、要你定的时候会提醒。" : "iPhone 要先添加到主屏幕，再从图标打开，才能开通知。"));
    return out;
  }
  function gameView(g) {
    const x = mineOf(g.key), r = g.repo, out = [add(el("div", "ghead lead"), icon(g), el("h2", "title", g.name))];
    if (g.branch) out.push(el("p", "line", [r?.version && `v${r.version}`, `推到 ${g.branch}`].filter(Boolean).join(" · ")));
    if (r) out.push(el("p", "hint", `${ago(r.at)}推送：${r.subject}`));
    out.push(g.branch ? add(el("div", "acts"), act("派活", () => { if (!wide()) location.hash = "#chat"; setTimeout(() => { choose("project", g.key); $("#text").focus(); }); }, "btn")) : el("p", "hint", g.key ? "这个项目只能看，不能从这里派活。" : "没归到项目的对话。"));
    for (const [k, text] of [["live", "在跑"], ["need", "等你"], ["fail", "没做成"], ["idle", "停着的对话"], ["old", "做过的"]]) if (x[k].length) out.push(el("h3", "", text), add(el("div", "rows"), ...x[k].map(i => row(i, true))));
    return out;
  }
  function chatView() {
    const box = el("div", "chat");
    for (const m of state.messages) {
      if (m.who === "me") box.append(bubble(m));
      else if (m.who === "boss") box.append(el("p", "boss", m.text));
      else {
        const t = state.tasks.find(x => x.id === m.task), n = link(`#task/${m.task}`, "note");
        const kind = { ask: ["wait", "要你定"], done: ["ok", "做完了"], failed: ["fail", "没做成"], stopped: ["off", "已停止"] }[m.result] || ["off", ""];
        n.append(add(el("div", "l1"), el("span", "", t ? `${game(t.project).name} · ${t.title}` : "任务"), tag(kind)), el("p", "", m.text)); box.append(n);
      }
    }
    box.append(...outbox.filter(m => m.op === "say").map(m => bubble(m, m.failed ? "没送出去，点这里再发" : "已送出，等 Mac 接收")));
    if (state.thinking) box.append(el("p", "boss dots", "总管在安排"));
    if (!box.childNodes.length) {
      const e = el("div", "empty"), eg = text => act(text, () => { $("#text").value = text; grow(); $("#text").focus(); });
      e.append(el("p", "", "跟总管说要做什么，它会派下去。比如："), eg("用 Opus 给挖穿地球加自动存档"), eg("现在都做到哪了？"), eg("开个新项目，叫"));
      box.append(e);
    }
    return box;
  }
  function drawShots() {
    $("#shots").hidden = !shots.length;
    $("#shots").replaceChildren(...shots.map((s, i) => { const d = el("div"), img = el("img"), x = act("×", () => { shots.splice(i, 1); drawShots(); }); img.src = s.thumb; img.alt = "截图"; x.setAttribute("aria-label", "去掉这张"); d.append(img, x); return d; }));
  }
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
    const h = location.hash.slice(1), deep = /^(task|conv|game|status)/.test(h);
    $("#app").dataset.view = h ? "panel" : "board"; $("#app").classList.toggle("deep", deep);
    if (state && started) { drawPanel(); drawBoard(); }
  }
  function notice(text) { const n = $("#notice"); n.textContent = text; n.hidden = !text; }

  /* ------------------------------------------------ sending */
  const saveOut = () => localStorage.setItem(LS_OUT, JSON.stringify(outbox.map(({ images, ...m }) => m)));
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
  async function addFiles(files) {
    for (const f of files) {
      if (!f.type.startsWith("image/") || shots.length >= 4) continue;
      try { shots.push({ full: await shrink(f, 1920, .86), thumb: await shrink(f, 240, .7) }); } catch { notice("这张图读不了，换一张试试"); }
    }
    drawShots();
  }
  function say(m) {
    m = { id: hex(crypto.getRandomValues(new Uint8Array(16))), t: Date.now(), ...m };
    outbox.push(m); saveOut(); drawPanel(); deliver(m);
  }
  async function deliver(m) {
    m.failed = false; drawPanel();
    const { op, failed, thumbs, t, ...rest } = m;
    try { await send(op, rest); notice(""); tick(true); }
    catch (e) { m.failed = true; saveOut(); drawPanel(); if (e.kind === "token") askToken(e.message); else notice(e.message); }
  }
  function submit() {
    const words = $("#text").value.trim(), picked = $("#model").value, effort = $("#effort").value, { op, id } = aim;
    if (!words && (!shots.length || op === "adopt")) return;
    const m = { op, text: words, thumbs: shots.map(s => s.thumb), images: shots, model: picked, effort };
    if (op === "reply") m.task = id;
    else if (op === "adopt") m.conversation = id;
    else {
      m.project = $("#project").value || null;
      model = picked; localStorage.setItem(LS_MODEL, model); localStorage.setItem(LS_EFFORT, effort); choose("project", "");
      if (view().k !== "chat") location.hash = wide() ? "" : "#chat";
    }
    shots = []; $("#text").value = ""; keepDraft(); grow(); drawShots(); say(m); $("#pbody").scrollTop = op === "say" ? 1e9 : 0;
  }
  function grow() { const t = $("#text"); t.style.height = "auto"; t.style.height = t.scrollHeight + 2 + "px"; }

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
      await send("push", { sub: sub.toJSON() }); await checkPush(); drawPanel();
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
        notice(outbox.some(m => !m.failed && Date.now() - m.t > 90000) ? "Mac 还没接收，可能关机或断网了，开机后会自动处理" : "");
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
    route(); draw(); checkPush().then(() => view().k === "status" && drawPanel()); tick(true);
  }

  window.addEventListener("hashchange", () => { hops++; route(); });
  $("#composer").onsubmit = e => { e.preventDefault(); submit(); };
  $("#text").oninput = () => { grow(); keepDraft(); };
  for (const id of ["project", "model", "effort"]) $("#" + id).onchange = e => choose(id, e.target.value);
  $("#text").onkeydown = e => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing && e.keyCode !== 229 && matchMedia("(pointer: fine)").matches) { e.preventDefault(); submit(); } };
  document.addEventListener("paste", e => { const f = [...(e.clipboardData?.files || [])]; if (f.length && started) { e.preventDefault(); addFiles(f); } });
  document.addEventListener("keydown", e => {        // on the computer: just type; Esc goes back to the manager
    if (!wide() || !started || $("#viewer").open) return;
    if (e.key === "Escape" && location.hash) { location.hash = ""; return; }
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey && document.activeElement === document.body) $("#text").focus();
  });
  $("#file").onchange = e => { addFiles([...e.target.files]); e.target.value = ""; };
  document.addEventListener("dragover", e => e.preventDefault());
  document.addEventListener("drop", e => { e.preventDefault(); if (started) addFiles([...e.dataTransfer.files]); });
  $("#viewer").onclick = () => $("#viewer").close();
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") tick(true); });
  setInterval(() => { if (document.visibilityState === "visible") draw(); }, 30000);
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});

  (async () => {
    try {
      const saved = await load("key").catch(() => null);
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
