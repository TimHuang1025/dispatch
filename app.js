"use strict";
/* 总管: the page. It holds no data. With the user's GitHub key it reads the private repo dispatch-data and
   decrypts what the Mac wrote there; what the user says goes back the same way. See dispatcher.py. */
(() => {
  const OWNER = "TimHuang1025", REPO = "dispatch-data";
  const SUFFIX = new URLSearchParams(location.search).get("branches") === "test" ? "-test" : "";
  const API = `https://api.github.com/repos/${OWNER}/${REPO}`;
  const LS_TOKEN = "ds.token" + SUFFIX, LS_OUT = "ds.outbox" + SUFFIX, LS_MODEL = "ds.model" + SUFFIX;
  const TOKEN_URL = "https://github.com/settings/personal-access-tokens/new?" + new URLSearchParams({
    name: "总管", description: "总管网页：只读写 dispatch-data", expires_in: "none", contents: "write" });
  const STATE = { queued: "排队中", running: "在做", done: "做完了", failed: "没做成", stopped: "已停止" };
  const TONE = { done: "ok", failed: "bad", stopped: "muted" };

  const $ = s => document.querySelector(s);
  const te = new TextEncoder(), td = new TextDecoder();
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const fail = (kind, message) => Object.assign(new Error(message), { kind });
  const hex = u8 => [...u8].map(b => b.toString(16).padStart(2, "0")).join("");
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  let token = localStorage.getItem(LS_TOKEN), key = null, keyId = null, params = null, etag = null, ref = null;
  let state = null, blobs = {}, about = null, shots = [], started = false, lastOk = 0;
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
  async function unseal(name, u8) {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: u8.subarray(1, 13), additionalData: te.encode("ds1:" + name) }, key, u8.subarray(13));
    return JSON.parse(td.decode(await pipe(new Uint8Array(plain), new DecompressionStream("gzip"))));
  }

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
        const b = await gh(`/git/blobs/${f.sha}`, { accept: "application/vnd.github.raw" });
        if (!b.ok) throw fail("busy", `GitHub 出错（${b.status}）`);
        const data = new Uint8Array(await b.arrayBuffer());
        if (f.path === "crypto.json") {
          params = JSON.parse(td.decode(data));
          if (key && params.key_id !== keyId) throw fail("rekey", "密码重设过了，输入新密码");
        }
        if (f.path === "state.bin" && key) { state = await unseal("state", data); store("state", state); }
        if (f.path !== "state.bin" || key) blobs[f.path] = { sha: f.sha };
      }
    }
    ref = key ? sha : null; etag = key ? tag : null;
    return true;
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

  /* ------------------------------------------------ drawing */
  const ago = t => { const m = Math.round((Date.now() - t) / 60000); return m < 1 ? "刚刚" : m < 60 ? `${m} 分钟前` : m < 1440 ? `${Math.floor(m / 60)} 小时前` : `${Math.floor(m / 1440)} 天前`; };
  const span = t => { const m = Math.max(0, Math.round((Date.now() - t) / 60000)); return m < 1 ? "刚开始" : m < 60 ? `${m} 分钟` : `${Math.floor(m / 60)} 小时 ${m % 60} 分`; };
  const project = t => state.projects[t.project] || t.project;
  function act(text, fn, cls) { const b = el("button", cls, text); b.type = "button"; b.onclick = fn; return b; }
  function pushedLink(p) { const a = el("a", "", `已推到 ${p.branch} · ${p.sha.slice(0, 7)}`); a.href = p.url; a.target = "_blank"; a.rel = "noopener"; return a; }
  function feedback(t) { about = t.id; drawComposer(); go("chat"); $("#text").focus(); }

  function drawTasks() {
    const box = $("#tasks"), all = [...state.tasks].reverse(), live = all.filter(t => t.state === "running" || t.state === "queued");
    const nodes = [];
    const card = t => {
      const n = el("article", "task"), meta = el("div", "meta"), acts = el("div", "acts");
      meta.append(el("span", "", project(t)), el("span", "", state.models[t.model]), el("span", TONE[t.state] || "", t.state === "running" ? span(t.started) : t.state === "queued" ? STATE.queued : `${STATE[t.state]} · ${ago(t.updated)}`));
      n.append(meta, el("h3", "", t.title));
      if (t.state === "running") n.append(el("p", "now busy", t.activity || "开始了"));
      if (t.state === "queued") n.append(el("p", "now", "等前面的任务做完就开始"));
      if (t.warn && !live.includes(t)) n.append(el("p", "now warn", t.warn));
      if (t.pushed && !live.includes(t)) acts.append(pushedLink(t.pushed));
      acts.append(act(live.includes(t) ? "补充" : "反馈", () => feedback(t)));
      if (live.includes(t)) {
        const stop = act("停止", async () => {
          if (stop.dataset.sure) { stop.disabled = true; stop.textContent = "正在停止"; try { await send("stop", { task: t.id }); } catch (e) { link(e.message, true); } return; }
          stop.dataset.sure = 1; stop.textContent = "再点一次就停止"; setTimeout(() => { delete stop.dataset.sure; stop.textContent = "停止"; }, 4000);
        }, "stop");
        acts.append(stop);
      }
      n.append(acts);
      return n;
    };
    if (live.length) nodes.push(el("h2", "", "进行中"), ...live.map(card));
    const old = all.filter(t => !live.includes(t));
    if (old.length) nodes.push(el("h2", "", "做过的"), ...old.map(card));
    if (!all.length) nodes.push(el("h2", "", "任务"), el("p", "muted", "派出去的任务会列在这里。"));
    if (state.others.length) {
      const ul = el("ul", "others");
      for (const o of state.others) { const li = el("li"); li.append(el("span", "", o.name), el("span", "", o.status)); ul.append(li); }
      nodes.push(el("h2", "", "电脑上开着的其他对话"), ul);
    }
    box.replaceChildren(...nodes);
    $("#count").textContent = live.length || "";
  }

  function drawChat() {
    const box = $("#log"), atEnd = box.scrollHeight - box.scrollTop - box.clientHeight < 80, nodes = [];
    const byId = Object.fromEntries(state.tasks.map(t => [t.id, t]));
    const mine = (m, waiting) => {
      const n = el("div", "msg me");
      if (m.about && byId[m.about]) n.append(el("span", "ref", `${project(byId[m.about])} · ${byId[m.about].title}`));
      n.append(m.text || "");
      const pics = (m.thumbs || []).filter(s => /^data:image\//.test(s));
      if (pics.length) { const d = el("div", "pics"); for (const s of pics) { const i = el("img"); i.src = s; i.alt = "截图"; d.append(i); } n.append(d); }
      if (waiting) n.append(el("span", "state", waiting));
      return n;
    };
    for (const m of state.messages) {
      if (m.who === "me") nodes.push(mine(m));
      else if (m.who === "boss") nodes.push(el("div", "msg boss", m.text));
      else {
        const t = byId[m.task], n = el("article", "report"), acts = el("div", "acts"), body = el("p", "body", m.text);
        n.append(el("p", "head " + (TONE[m.result] || ""), `${t ? project(t) + " · " + t.title : "任务"}${m.turn > 1 ? `（第 ${m.turn} 轮）` : ""} ${STATE[m.result]}`), body);
        if (m.warn) n.append(el("p", "now warn", m.warn));
        if (m.pushed) acts.append(pushedLink(m.pushed));
        if (m.text.length > 260 && !opened.has(m.id)) { body.classList.add("long"); acts.append(act("看全文", () => { opened.add(m.id); drawChat(); })); }
        if (t) acts.append(act("反馈", () => feedback(t)));
        n.append(acts); nodes.push(n);
      }
    }
    for (const m of outbox) nodes.push(mine(m, m.failed ? "没送出去，点这里再发" : "已送出，等 Mac 接收"));
    outbox.forEach((m, i) => { if (m.failed) { const n = nodes[nodes.length - outbox.length + i]; n.style.cursor = "pointer"; n.onclick = () => deliver(m); } });
    if (state.thinking) nodes.push(el("div", "msg boss muted busy", "总管在安排"));
    if (!nodes.length) {
      const e = el("div", "empty");
      e.append(el("p", "", "直接说用哪个模型、做什么。比如："), el("p", "", "“用 Opus 给挖穿地球加自动存档”"), el("p", "", "做完会推到 GitHub 并在这里告诉你。你测完，点那条的“反馈”说哪里不对就行。"));
      nodes.push(e);
    }
    box.replaceChildren(...nodes);
    if (atEnd) box.scrollTop = box.scrollHeight;
  }
  const opened = new Set();

  function drawComposer() {
    const t = about && state.tasks.find(x => x.id === about);
    $("#about").hidden = !t;
    if (t) $("#about span").textContent = `反馈给：${project(t)} · ${t.title}`;
    $("#text").placeholder = t ? "哪里不对，或者还要加什么" : "用哪个模型，做什么";
    $("#models").hidden = !!t;
    $("#models").replaceChildren(...Object.entries(state.models).map(([k, name]) => {
      const b = act(name, () => { model = model === k ? "" : k; localStorage.setItem(LS_MODEL, model); drawComposer(); });
      b.setAttribute("aria-pressed", model === k);
      return b;
    }));
    $("#shots").hidden = !shots.length;
    $("#shots").replaceChildren(...shots.map((s, i) => { const d = el("div"), img = el("img"); img.src = s.thumb; img.alt = "截图"; d.append(img, act("×", () => { shots.splice(i, 1); drawComposer(); })); return d; }));
  }
  const draw = () => { if (state && started) { outbox = outbox.filter(m => !state.seen.includes(m.id)); saveOut(); drawTasks(); drawChat(); } };
  const go = tab => { $("#app").dataset.tab = tab; if (tab === "chat") $("#log").scrollTop = 1e9; };
  function link(text, bad) { const n = $("#link"); n.textContent = text; n.classList.toggle("bad", !!bad); }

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
      try { shots.push({ full: await shrink(f, 1920, .86), thumb: await shrink(f, 240, .7) }); } catch { link("这张图读不了，换一张试试", true); }
    }
    drawComposer();
  }
  async function deliver(m) {
    m.failed = false; drawChat();
    try { await send("say", { id: m.id, text: m.text, task: m.about, images: m.images || [] }); tick(true); }
    catch (e) { m.failed = true; saveOut(); drawChat(); if (e.kind === "token") askToken(e.message); else link(e.message, true); }
  }
  function submit() {
    const words = $("#text").value.trim();
    if (!words && !shots.length) return;
    const named = /fable|opus|sonnet|haiku|astra|gpt|codex/i.test(words);   // the words name a model: they win over the button
    const text = !about && model && words && !named ? `用 ${state.models[model]}：${words}` : words;
    const m = { id: hex(crypto.getRandomValues(new Uint8Array(16))), text, about, thumbs: shots.map(s => s.thumb), images: shots };
    outbox.push(m); shots = []; about = null; $("#text").value = ""; grow(); drawComposer(); saveOut(); drawChat(); $("#log").scrollTop = 1e9;
    deliver(m);
  }
  function grow() { const t = $("#text"); t.style.height = "auto"; t.style.height = t.scrollHeight + 2 + "px"; }

  /* ------------------------------------------------ notifications */
  async function bell() {
    const b = $("#bell");
    if (!("PushManager" in window) || !("serviceWorker" in navigator)) { b.hidden = true; return; }
    const reg = await navigator.serviceWorker.ready;
    b.hidden = !!(await reg.pushManager.getSubscription()) || Notification.permission === "denied";
    b.onclick = async () => {
      try {
        if (await Notification.requestPermission() !== "granted") { link("手机没有允许通知，要到系统设置里打开", true); return; }
        const k = state.vapid.replace(/-/g, "+").replace(/_/g, "/");
        const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: dec64(k + "=".repeat((4 - k.length % 4) % 4)) });
        await send("push", { sub: sub.toJSON() }); b.hidden = true; link("通知开好了，做完会提醒你");
      } catch (e) { link(e.message || "通知没开成", true); }
    };
  }

  /* ------------------------------------------------ the loop */
  let timer, running = false;
  async function tick(soon) {
    clearTimeout(timer);
    if (!running && document.visibilityState === "visible" && started) {
      running = true;
      try {
        const fresh = await pull();
        if (!started) return;
        if (fresh) draw();
        lastOk = Date.now(); link(outbox.some(m => !m.failed && Date.now() - (m.t ||= Date.now()) > 90000) ? "Mac 还没接收，可能关机或断网了，开机后会自动处理" : "");
      } catch (e) {
        if (e.kind === "token") return askToken(e.message);
        if (e.kind === "rekey") { key = null; return askPassword(e.message); }
        link(e.message, true);
      } finally { running = false; }
    }
    timer = setTimeout(tick, soon || outbox.length || state?.thinking ? 1500 : 4000);
  }
  function start() {
    $("#gate").hidden = true; $("#app").hidden = false; started = true;
    draw(); drawComposer(); $("#log").scrollTop = 1e9; bell(); tick(true);
  }

  $("#composer").onsubmit = e => { e.preventDefault(); submit(); };
  $("#text").oninput = grow;
  $("#text").onkeydown = e => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing && e.keyCode !== 229 && matchMedia("(pointer: fine)").matches) { e.preventDefault(); submit(); } };
  $("#text").onpaste = e => { const f = [...e.clipboardData.files]; if (f.length) { e.preventDefault(); addFiles(f); } };
  $("#file").onchange = e => { addFiles([...e.target.files]); e.target.value = ""; };
  $("#chat").ondragover = e => e.preventDefault();
  $("#chat").ondrop = e => { e.preventDefault(); addFiles([...e.dataTransfer.files]); };
  $("#about button").onclick = () => { about = null; drawComposer(); };
  document.querySelectorAll("[data-go]").forEach(b => { b.onclick = () => go(b.dataset.go); });
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") tick(true); });
  setInterval(() => { if (started && state && document.visibilityState === "visible" && !document.querySelector("[data-sure]")) drawTasks(); }, 30000);
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});

  (async () => {
    try {
      const saved = await load("key").catch(() => null);
      if (!token) return askToken();
      if (saved) { ({ key, keyId } = saved); state = await load("state").catch(() => null); if (state) start(); }
      await pull();
      if (!key) return askPassword();
      if (!started) start(); else draw();
    } catch (e) {
      if (e.kind === "token") askToken(e.message);
      else if (e.kind === "rekey") { key = null; askPassword(e.message); }
      else if (started) link(e.message, true);
      else { $("#gate").replaceChildren(el("p", "muted", e.message), act("再试一次", () => location.reload())); }
    }
  })();
})();
