(() => {
  "use strict";

  const SUPPORTED_LANGS = ["en", "es", "fr", "de", "pt", "it", "ja", "zh"];
  const state = {
    lang: detectInitialLang(),
    snippets: [],
    lastReport: "",
    quoteSupported: true,
    statsSupported: true,
  };

  function detectInitialLang() {
    const saved = localStorage.getItem("nokyma_pg_lang");
    if (saved && SUPPORTED_LANGS.includes(saved)) return saved;
    const nav = (navigator.language || "en").split("-")[0].toLowerCase();
    return SUPPORTED_LANGS.includes(nav) ? nav : "en";
  }

  function t(key) {
    const dict = (window.NOKYMA_I18N && window.NOKYMA_I18N[state.lang]) || window.NOKYMA_I18N.en;
    return dict[key] || window.NOKYMA_I18N.en[key] || key;
  }

  function applyTranslations() {
    document.documentElement.lang = state.lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (k) el.textContent = t(k);
    });
  }

  function escHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // Theme
  const savedTheme = localStorage.getItem("nokyma_pg_theme");
  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = savedTheme || (prefersDark ? "dark" : "light");
  document.getElementById("theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("nokyma_pg_theme", next);
  });

  // Language selector
  const langSelect = document.getElementById("lang-select");
  langSelect.value = state.lang;
  langSelect.addEventListener("change", () => {
    state.lang = langSelect.value;
    localStorage.setItem("nokyma_pg_lang", state.lang);
    applyTranslations();
    loadPets();
  });

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      document.querySelectorAll(".tab-btn").forEach((b) => {
        const active = b.dataset.tab === target;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      document.querySelectorAll(".tab-panel").forEach((p) => {
        p.classList.toggle("active", p.id === `panel-${target}`);
      });
    });
  });

  // Token mode
  const tokenMode = document.getElementById("token-mode");
  const customToken = document.getElementById("custom-token");
  tokenMode.addEventListener("change", () => {
    customToken.classList.toggle("hidden", tokenMode.value !== "custom");
  });

  function currentAuthHeader(overrideToken) {
    if (overrideToken !== undefined) return overrideToken;
    if (tokenMode.value === "custom") return customToken.value;
    return "";
  }

  function animateCqrsFlow() {
    const ids = ["flow-http", "flow-pg", "flow-relay", "flow-mongo"];
    ids.forEach((id, idx) => {
      const el = document.getElementById(id);
      if (!el) return;
      setTimeout(() => {
        el.classList.add("pulse");
        setTimeout(() => el.classList.remove("pulse"), 380);
      }, idx * 140);
    });
  }

  function logHttp(method, path, status, elapsedUs, bodyText) {
    const log = document.getElementById("http-log");
    const entry = document.createElement("div");
    entry.className = "log-entry";
    const ok = status >= 200 && status < 300;
    let pretty = bodyText;
    try {
      pretty = JSON.stringify(JSON.parse(bodyText), null, 2);
    } catch (_) {}
    const ms = elapsedUs ? `${(Number(elapsedUs) / 1000).toFixed(2)} ms` : "";
    entry.innerHTML =
      `<div class="log-head">` +
      `<span class="badge ${ok ? "badge-ok" : "badge-err"}">${status}</span>` +
      `<strong>${escHtml(method)}</strong> <span>${escHtml(path)}</span>` +
      `<span class="muted">${escHtml(ms)}</span>` +
      `</div><pre class="log-body">${escHtml(pretty)}</pre>`;
    log.prepend(entry);
    while (log.children.length > 25) log.removeChild(log.lastChild);
  }

  async function petshopFetch(method, path, bodyObj, opts = {}) {
    const headers = { "Accept-Language": state.lang };
    const tok = currentAuthHeader(opts.token);
    if (tok) headers["X-Nokyma-Token"] = tok;
    let rawBody;
    if (opts.rawBody !== undefined) {
      rawBody = opts.rawBody;
      headers["Content-Type"] = "application/json";
    } else if (bodyObj !== undefined) {
      rawBody = JSON.stringify(bodyObj);
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(`/api/petshop${path}`, { method, headers, body: rawBody });
    const text = await resp.text();
    const elapsedUs = resp.headers.get("X-Upstream-Elapsed-Us") || "";
    if (!opts.silent) logHttp(method, path, resp.status, elapsedUs, text);
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (_) {}
    return { status: resp.status, ok: resp.ok, text, json, elapsedUs: Number(elapsedUs || 0) };
  }

  async function refreshStats() {
    if (!state.statsSupported || state.readOnlyProxy) return;
    const res = await petshopFetch("GET", "/admin/stats", undefined, { silent: true });
    if (res.status === 404 || res.status === 403) {
      state.statsSupported = false;
      return;
    }
    if (res.ok && res.json) {
      document.getElementById("stat-pg-val").textContent = String(res.json.pets_pg ?? "—");
      document.getElementById("stat-mongo-val").textContent = String(res.json.pets_view ?? "—");
      document.getElementById("stat-outbox-val").textContent = String(res.json.outbox_pending ?? "—");
      document.getElementById("stat-stage-val").textContent = `stage: ${res.json.stage || "prod"}`;
    }
  }

  async function loadPets() {
    const res = await petshopFetch("GET", "/pets", undefined, { silent: true });
    const tbody = document.getElementById("pets-tbody");
    const countBadge = document.getElementById("catalog-count");
    if (!res.ok || !Array.isArray(res.json)) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted">${escHtml(t("emptyCatalog"))}</td></tr>`;
      return;
    }
    const pets = res.json;
    countBadge.textContent = String(pets.length);
    if (document.getElementById("stat-mongo-val").textContent === "—") {
      document.getElementById("stat-mongo-val").textContent = String(pets.length);
    }
    if (pets.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted">${escHtml(t("emptyCatalog"))}</td></tr>`;
      return;
    }
    const currency = document.getElementById("quote-currency").value || "EUR";
    const fmt = new Intl.NumberFormat(state.lang, { style: "currency", currency });

    tbody.innerHTML = "";
    for (const pet of pets) {
      const id = pet.id || pet._id || "";
      const cents = Number(pet.price_cents ?? Math.round(Number(pet.price || 0) * 100));
      let priceHtml = escHtml(fmt.format(cents / 100));
      if (state.quoteSupported && id) {
        const q = await petshopFetch(
          "GET",
          `/pets/${encodeURIComponent(id)}/quote?currency=${encodeURIComponent(currency)}`,
          undefined,
          { silent: true }
        );
        if (q.status === 404 && q.json && q.json.error === "route_not_found") {
          state.quoteSupported = false;
        } else if (q.ok && q.json && q.json.formatted) {
          priceHtml = `${escHtml(q.json.formatted)}<span class="quote-tag">${escHtml(t("formattedByNokyma"))}</span>`;
        }
      }
      const tr = document.createElement("tr");
      tr.innerHTML =
        `<td class="mono">${escHtml(id)}</td>` +
        `<td>${escHtml(pet.name)}</td>` +
        `<td>${escHtml(pet.category)}</td>` +
        `<td>${priceHtml}</td>` +
        `<td><span class="badge">${escHtml(pet.status || "available")}</span></td>` +
        `<td>` +
        `<button class="btn btn-ghost btn-sm" data-edit="${escHtml(id)}">${escHtml(t("edit"))}</button> ` +
        `<button class="btn btn-ghost btn-sm btn-danger" data-del="${escHtml(id)}">${escHtml(t("del"))}</button>` +
        `</td>`;
      tr.querySelector("[data-edit]").addEventListener("click", () => {
        document.getElementById("pet-id").value = id;
        document.getElementById("pet-name").value = pet.name || "";
        document.getElementById("pet-category").value = pet.category || "";
        document.getElementById("pet-price").value = String(cents);
        document.getElementById("pet-status").value = pet.status || "available";
      });
      tr.querySelector("[data-del]").addEventListener("click", async () => {
        const d = await petshopFetch("DELETE", `/pets/${encodeURIComponent(id)}`);
        showFeedback(d);
        animateCqrsFlow();
        await Promise.all([loadPets(), refreshStats()]);
      });
      tbody.appendChild(tr);
    }
  }

  function showFeedback(res) {
    const el = document.getElementById("pet-feedback");
    el.classList.remove("hidden", "ok", "err");
    el.classList.add(res.ok ? "ok" : "err");
    const msg =
      res.json && (res.json.message || res.json.error)
        ? `${res.status} — ${res.json.message || res.json.error}`
        : `${res.status} — ${res.text}`;
    el.textContent = msg;
  }

  function readFormPayload(includeId) {
    const payload = {};
    const id = document.getElementById("pet-id").value.trim();
    const name = document.getElementById("pet-name").value;
    const category = document.getElementById("pet-category").value;
    const priceRaw = document.getElementById("pet-price").value.trim();
    const status = document.getElementById("pet-status").value;
    if (includeId && id) payload.id = id;
    if (name !== "") payload.name = name;
    if (category !== "") payload.category = category;
    if (priceRaw !== "") {
      const n = Number(priceRaw);
      payload.price_cents = Number.isNaN(n) ? priceRaw : Math.round(n);
    }
    payload.status = status;
    return { id, payload };
  }

  document.getElementById("pet-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const { payload } = readFormPayload(true);
    const res = await petshopFetch("POST", "/pets", payload);
    showFeedback(res);
    if (res.ok) animateCqrsFlow();
    await Promise.all([loadPets(), refreshStats()]);
  });

  document.getElementById("btn-update-pet").addEventListener("click", async () => {
    const { id, payload } = readFormPayload(false);
    const res = await petshopFetch("PUT", `/pets/${encodeURIComponent(id || "missing")}`, payload);
    showFeedback(res);
    if (res.ok) animateCqrsFlow();
    await Promise.all([loadPets(), refreshStats()]);
  });

  document.getElementById("btn-flush-outbox").addEventListener("click", async () => {
    const res = await petshopFetch("POST", "/outbox/flush", {});
    showFeedback(res);
    animateCqrsFlow();
    await Promise.all([loadPets(), refreshStats()]);
  });

  document.getElementById("btn-refresh-pets").addEventListener("click", () => {
    loadPets();
    refreshStats();
  });
  document.getElementById("quote-currency").addEventListener("change", loadPets);
  document.getElementById("btn-clear-log").addEventListener("click", () => {
    document.getElementById("http-log").innerHTML = "";
  });

  // --- SCENARIO RUNNER ---
  document.getElementById("btn-run-scenarios").addEventListener("click", runAllScenarios);
  document.getElementById("btn-copy-report").addEventListener("click", async () => {
    if (!state.lastReport) return;
    try {
      await navigator.clipboard.writeText(state.lastReport);
      alert(t("copied"));
    } catch (_) {}
  });

  async function runAllScenarios() {
    const list = document.getElementById("scn-list");
    const summary = document.getElementById("scn-summary");
    list.innerHTML = "";
    summary.classList.remove("hidden");
    const ts = Date.now();
    const petId = `scn-${ts}-1`;
    const badId = `scn-${ts}-bad`;
    let passed = 0;
    const totalStart = performance.now();
    const mdLines = [`# Nokyma PetShop CQRS Scenario Report (${new Date().toISOString()})`, ""];

    const scenarios = [
      {
        name: "1. Health Check (GET /health -> 200)",
        feature: "Zero-overhead public liveness endpoint via typed http_json(HealthStatus).",
        run: async () => {
          const r = await petshopFetch("GET", "/health", undefined, { silent: true });
          return { ok: r.status === 200 && r.json && r.json.ok === true, detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "2. Public CQRS Catalog Read (GET /pets -> 200)",
        feature: "Reads projected documents directly from MongoDB pets_view (BSON OP_MSG).",
        run: async () => {
          const r = await petshopFetch("GET", "/pets", undefined, { silent: true });
          return { ok: r.status === 200 && Array.isArray(r.json), detail: `HTTP ${r.status} (${Array.isArray(r.json) ? r.json.length : 0} items)`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "3. Missing Pet Lookup (GET /pets/:id -> 404)",
        feature: "Returns localized i18n JSON error without exceptions.",
        run: async () => {
          const r = await petshopFetch("GET", `/pets/${badId}`, undefined, { silent: true });
          return { ok: r.status === 404, detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "4. Read-Only Proxy Blocks POST /pets (403)",
        feature: "Gate B read-only allowlist refuses mutating HTTP methods on the public Playground.",
        run: async () => {
          const r = await petshopFetch("POST", "/pets", { id: petId, name: "Blocked", category: "cat", price_cents: 1000 }, { token: "", silent: true });
          return { ok: r.status === 403, detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "5. Read-Only Proxy Blocks DELETE /pets/:id (403)",
        feature: "Destructive routes are never exposed through the public read-only proxy.",
        run: async () => {
          const r = await petshopFetch("DELETE", `/pets/${petId}`, undefined, { token: "", silent: true });
          return { ok: r.status === 403, detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "6. Server Token Injection Rejected (403)",
        feature: "Legacy X-Nokyma-Token: __server__ substitution is strictly removed (fail-closed).",
        run: async () => {
          const r = await petshopFetch("GET", "/pets", undefined, { token: "__server__", silent: true });
          return { ok: r.status === 403 && r.json?.error === "server_token_injection_removed", detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "7. Admin Stats Blocked on Public Proxy (403)",
        feature: "Privileged /admin/stats is only accessible locally in full-stack nokyma-examples.",
        run: async () => {
          const r = await petshopFetch("GET", "/admin/stats", undefined, { token: "", silent: true });
          return { ok: r.status === 403, detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "8. Unknown Route Blocked by Allowlist (403/404)",
        feature: "Strict route allowlist blocks arbitrary upstream path traversal/probing.",
        run: async () => {
          const r = await petshopFetch("GET", "/does-not-exist", undefined, { silent: true });
          return { ok: r.status === 403 || r.status === 404, detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
    ];

    for (const s of scenarios) {
      const item = document.createElement("div");
      item.className = "scn-item";
      item.innerHTML = `<div class="scn-top"><span class="scn-title">${escHtml(s.name)}</span><span class="badge">running…</span></div><div class="scn-meta">${escHtml(s.feature)}</div>`;
      list.appendChild(item);
      try {
        const res = await s.run();
        if (res.ok) passed++;
        item.innerHTML =
          `<div class="scn-top">` +
          `<span class="scn-title">${escHtml(s.name)}</span>` +
          `<span><span class="muted text-xs">${res.ms.toFixed(1)} ms</span> <span class="badge ${res.ok ? "badge-ok" : "badge-err"}">${res.ok ? "PASS" : "FAIL"}</span></span>` +
          `</div>` +
          `<div class="scn-meta">${escHtml(s.feature)}</div>` +
          `<div class="scn-meta">${escHtml(res.detail)}</div>`;
        mdLines.push(`- [${res.ok ? "x" : " "}] **${s.name}** (${res.ms.toFixed(1)} ms) — ${res.detail}`);
      } catch (err) {
        item.innerHTML = `<div class="scn-top"><span class="scn-title">${escHtml(s.name)}</span><span class="badge badge-err">ERROR</span></div><div class="scn-meta">${escHtml(String(err))}</div>`;
        mdLines.push(`- [ ] **${s.name}** — ERROR: ${err}`);
      }
    }

    const totalMs = (performance.now() - totalStart).toFixed(0);
    summary.innerHTML = `<span class="badge ${passed === scenarios.length ? "badge-ok" : "badge-err"}">${passed} / ${scenarios.length} PASSED</span><span class="muted">${totalMs} ms</span>`;
    state.lastReport = mdLines.join("\n");
    await Promise.all([loadPets(), refreshStats()]);
  }

  // --- LANGUAGE LAB ---
  const editor = document.getElementById("code-editor");
  const gutter = document.getElementById("editor-gutter");
  const snippetSelect = document.getElementById("snippet-select");

  function updateGutter() {
    const lines = editor.value.split("\n").length;
    let out = "";
    for (let i = 1; i <= lines; i++) out += i + (i < lines ? "\n" : "");
    gutter.textContent = out;
  }

  editor.addEventListener("input", updateGutter);
  editor.addEventListener("keydown", (e) => {
    if (e.key === "Tab") {
      e.preventDefault();
      const s = editor.selectionStart;
      const end = editor.selectionEnd;
      editor.value = editor.value.slice(0, s) + "    " + editor.value.slice(end);
      editor.selectionStart = editor.selectionEnd = s + 4;
      updateGutter();
    } else if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      runLangAction("run");
    }
  });

  snippetSelect.addEventListener("change", () => {
    const sn = state.snippets.find((x) => x.id === snippetSelect.value);
    if (!sn) return;
    editor.value = sn.source;
    document.getElementById("snippet-desc").textContent = sn.description || sn.title;
    updateGutter();
  });

  document.getElementById("btn-check").addEventListener("click", () => runLangAction("check"));
  document.getElementById("btn-verify").addEventListener("click", () => runLangAction("verify"));
  document.getElementById("btn-run").addEventListener("click", () => runLangAction("run"));
  document.getElementById("btn-wasm").addEventListener("click", () => runWasmInBrowser(false));
  const btnWasmHost = document.getElementById("btn-wasm-host");
  if (btnWasmHost) {
    btnWasmHost.addEventListener("click", () => runWasmInBrowser(true));
  }
  document.getElementById("btn-inspect").addEventListener("click", () => runLangAction("inspect"));
  document.getElementById("btn-disasm").addEventListener("click", () => runLangAction("disasm"));
  document.getElementById("btn-emit-c").addEventListener("click", () => runLangAction("emit-c"));
  document.getElementById("btn-native").addEventListener("click", () => runLangAction("native"));

  async function showExplain(code) {
    const box = document.getElementById("explain-box");
    box.classList.remove("hidden");
    box.innerHTML = `<span class="muted">Loading ${escHtml(code)}…</span>`;
    const resp = await fetch("/api/lang/explain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, lang: state.lang }),
    });
    const data = await resp.json();
    const o = data.output || {};
    box.innerHTML =
      `<div><strong>${escHtml(o.code || code)}</strong> — ${escHtml(o.title || "")}</div>` +
      `<p>${escHtml(o.message || "")}</p>` +
      (o.help ? `<p class="muted">${escHtml(o.help)}</p>` : "") +
      (o.example_bad ? `<div class="text-xs muted">Incorrect:</div><pre class="code-block">${escHtml(o.example_bad)}</pre>` : "") +
      (o.example_good ? `<div class="text-xs muted">Correct:</div><pre class="code-block">${escHtml(o.example_good)}</pre>` : "");
  }

  async function runLangAction(action) {
    const outEl = document.getElementById("lab-output");
    const elapsedEl = document.getElementById("lab-elapsed");
    document.getElementById("explain-box").classList.add("hidden");
    outEl.innerHTML = `<span class="muted">Running ${escHtml(action)}…</span>`;

    const resp = await fetch(`/api/lang/${action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: editor.value, lang: state.lang }),
    });
    const data = await resp.json();
    elapsedEl.classList.remove("hidden");
    elapsedEl.textContent = `${Number(data.elapsed_ms || data.run_ms || 0).toFixed(1)} ms`;

    if (resp.status === 403 && data.error === "capability_denied") {
      outEl.innerHTML =
        `<div class="feedback err"><strong>Sandbox Capability Denied (HTTP 403)</strong><br/>` +
        `Disallowed capabilities: <code>${escHtml((data.capabilities || []).join(", "))}</code>. ` +
        `Playground execution permits pure computation and ClockCap only.</div>`;
      return;
    }

    if (action === "native") {
      if (!data.ok) {
        outEl.innerHTML = `<div class="feedback err">${escHtml(data.error || data.output || "Native build failed")}</div>`;
        return;
      }
      const natMs = Number(data.run_ms || 0.01);
      const vmMs = Number(data.vm_ms || natMs);
      const maxMs = Math.max(natMs, vmMs, 0.1);
      const speedup = vmMs > 0 && natMs > 0 ? (vmMs / natMs).toFixed(2) : "—";
      outEl.innerHTML =
        `<div class="bench-bars">` +
        `<div class="bench-row"><span>Native AOT (-O3)</span><div class="bench-track"><div class="bench-fill" style="width:${Math.max(4, (natMs / maxMs) * 100)}%"></div></div><span class="mono">${natMs.toFixed(2)} ms</span></div>` +
        `<div class="bench-row"><span>Bytecode VM</span><div class="bench-track"><div class="bench-fill vm" style="width:${Math.max(4, (vmMs / maxMs) * 100)}%"></div></div><span class="mono">${vmMs.toFixed(2)} ms</span></div>` +
        `</div>` +
        `<div class="muted text-xs">C11 compile: ${Number(data.compile_ms || 0).toFixed(1)} ms · Speedup: <strong>${speedup}x</strong></div>` +
        `<pre class="code-block">${escHtml(data.stdout || "")}</pre>`;
      return;
    }

    const o = data.output;
    if (o && typeof o === "object") {
      if (action === "run" && o.ok) {
        const lines = Array.isArray(o.stdout) && o.stdout.length ? o.stdout.join("\n") + "\n" : "";
        outEl.innerHTML =
          `<div class="feedback ok">VM (${escHtml(o.vm || "bytecode")}) · ${(Number(o.elapsed_us || 0) / 1000).toFixed(2)} ms</div>` +
          (lines ? `<div class="text-xs muted">stdout</div><pre class="code-block">${escHtml(lines)}</pre>` : "") +
          `<div class="text-xs muted">result</div><pre class="code-block">${escHtml(o.result)}</pre>`;
        return;
      }
      if (o.ok === false) {
        const codeBtn = o.code
          ? `<button type="button" class="badge badge-code" id="btn-explain-diag">${escHtml(o.code)}</button> `
          : "";
        const loc = o.line ? `Line ${o.line}:${o.column || 1}` : "";
        const caret = o.snippet && o.column ? `\n${" ".repeat(Math.max(0, o.column - 1))}^` : "";
        outEl.innerHTML =
          `<div class="feedback err">${codeBtn}<strong>${escHtml(o.phase || "error")}</strong> ${escHtml(loc)}<br/>${escHtml(o.message || "")}` +
          (o.help ? `<div class="text-xs" style="margin-top:6px">help: ${escHtml(o.help)}</div>` : "") +
          `</div>` +
          (o.snippet ? `<pre class="code-block">${escHtml(o.snippet + caret)}</pre>` : "");
        const btn = document.getElementById("btn-explain-diag");
        if (btn && o.code) btn.addEventListener("click", () => showExplain(o.code));
        return;
      }
      if (action === "check" && o.ok) {
        outEl.innerHTML = `<div class="feedback ok">${escHtml(o.message || "Check passed")}</div>`;
        return;
      }
      outEl.innerHTML = `<pre class="code-block">${escHtml(JSON.stringify(o, null, 2))}</pre>`;
    } else {
      outEl.innerHTML = `<pre class="code-block">${escHtml(String(o || data.error || ""))}</pre>`;
    }
  }

  // --- PHASE 52: CLIENT-SIDE BROWSER WASM RUNNER ---
  function decodeBase64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function runWasmInBrowser(useHostBridge = false) {
    const outEl = document.getElementById("lab-output");
    const elapsedEl = document.getElementById("lab-elapsed");
    document.getElementById("explain-box").classList.add("hidden");
    const endpoint = useHostBridge ? "/api/lang/wasm-host" : "/api/lang/wasm";
    outEl.innerHTML = `<span class="muted">${
      useHostBridge
        ? "Compiling with --wasm-host and instantiating capability-gated plugin in browser…"
        : "Compiling to WebAssembly and instantiating in browser…"
    }</span>`;

    const resp = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: editor.value, lang: state.lang }),
    });
    const data = await resp.json();
    elapsedEl.classList.remove("hidden");
    elapsedEl.textContent = `${Number(data.elapsed_ms || 0).toFixed(1)} ms`;

    if (resp.status === 403 && data.error === "capability_denied") {
      outEl.innerHTML =
        `<div class="feedback err"><strong>Sandbox Capability Denied (HTTP 403)</strong><br/>` +
        `Disallowed capabilities: <code>${escHtml((data.capabilities || []).join(", "))}</code>.</div>`;
      return;
    }
    if (!data.ok || !data.wasm_base64) {
      outEl.innerHTML = `<div class="feedback err">${escHtml(String(data.output || data.error || "WASM compile failed"))}</div>`;
      return;
    }

    try {
      const wasmBytes = decodeBase64ToBytes(data.wasm_base64);
      const t0 = performance.now();
      const auditLog = [];
      let instanceRef = null;
      const decoder = new TextDecoder("utf-8", { fatal: false });
      const encoder = new TextEncoder();

      const allowLog = !useHostBridge || Boolean(document.getElementById("cap-host-log")?.checked);
      const allowUpper = !useHostBridge || Boolean(document.getElementById("cap-host-upper")?.checked);
      const allowPrice = !useHostBridge || Boolean(document.getElementById("cap-host-price")?.checked);

      function readRawBytes(ptr, len) {
        return decoder.decode(new Uint8Array(instanceRef.exports.memory.buffer, ptr, len));
      }

      function writeNokymaString(str) {
        const utf8 = encoder.encode(str);
        const ptr = instanceRef.exports.__nk_alloc(4 + utf8.length);
        const view = new DataView(instanceRef.exports.memory.buffer);
        view.setUint32(ptr, utf8.length, true);
        new Uint8Array(instanceRef.exports.memory.buffer, ptr + 4, utf8.length).set(utf8);
        return ptr;
      }

      const imports = useHostBridge
        ? {
            env: {
              nk_host_log(ptr, len) {
                const msg = readRawBytes(ptr, len);
                if (!allowLog) {
                  auditLog.push(`[DENIED] host_log("${msg}") — enable host_log capability`);
                  return;
                }
                auditLog.push(`[ALLOW]  host_log("${msg}")`);
              },
              nk_host_call(opPtr, opLen, argPtr, argLen) {
                const op = readRawBytes(opPtr, opLen);
                const arg = readRawBytes(argPtr, argLen);
                if (op === "upper") {
                  if (!allowUpper) {
                    auditLog.push(`[DENIED] host_call("upper", "${arg}") — capability disabled`);
                    return writeNokymaString("DENIED:upper");
                  }
                  const res = arg.toUpperCase();
                  auditLog.push(`[ALLOW]  host_call("upper", "${arg}") -> "${res}"`);
                  return writeNokymaString(res);
                }
                if (op === "price_quote") {
                  if (!allowPrice) {
                    auditLog.push(`[DENIED] host_call("price_quote", "${arg}") — capability disabled`);
                    return writeNokymaString("DENIED:price_quote");
                  }
                  const res = `${arg}:EUR 29.00`;
                  auditLog.push(`[ALLOW]  host_call("price_quote", "${arg}") -> "${res}"`);
                  return writeNokymaString(res);
                }
                auditLog.push(`[DENIED] host_call("${op}", "${arg}") — unknown host operation`);
                return writeNokymaString(`DENIED:${op}`);
              },
            },
          }
        : {};

      const { instance } = await WebAssembly.instantiate(wasmBytes, imports);
      instanceRef = instance;
      const exp = instance.exports;
      const exportedNames = Object.keys(exp);
      let mainDisplay = "(no main() export)";
      if (typeof exp.main === "function") {
        const raw = exp.main();
        mainDisplay = String(raw);
        if (exp.memory && typeof raw === "bigint" && raw >= 64n && raw < BigInt(exp.memory.buffer.byteLength - 4)) {
          const ptr = Number(raw);
          const view = new DataView(exp.memory.buffer);
          const slen = view.getUint32(ptr, true);
          if (slen > 0 && slen < 4096 && ptr + 4 + slen <= exp.memory.buffer.byteLength) {
            const txt = decoder.decode(new Uint8Array(exp.memory.buffer, ptr + 4, slen));
            if (/^[\x20-\x7E\n\r\t]+$/.test(txt)) {
              mainDisplay = `${raw} (linear-mem string: "${txt}")`;
            }
          }
        }
      }
      const execMs = (performance.now() - t0).toFixed(3);
      const auditHtml = useHostBridge
        ? `<div class="text-xs muted">Capability Audit Log (${auditLog.length} events)</div>` +
          `<pre class="code-block">${escHtml(auditLog.length ? auditLog.join("\n") : "(no host calls executed)")}</pre>`
        : "";
      outEl.innerHTML =
        `<div class="feedback ok"><strong>${
          useHostBridge
            ? "Executed in Browser WASM Host Plugin Sandbox"
            : "Executed 100% Client-Side in Browser WebAssembly"
        }</strong> · ` +
        `compile ${Number(data.elapsed_ms || 0).toFixed(1)} ms · browser exec ${execMs} ms · ${Number(data.wasm_bytes || wasmBytes.length)} bytes</div>` +
        `<div class="text-xs muted">exports</div><pre class="code-block">${escHtml(exportedNames.join(", "))}</pre>` +
        `<div class="text-xs muted">main() result</div><pre class="code-block">${escHtml(mainDisplay)}</pre>` +
        auditHtml;
    } catch (err) {
      outEl.innerHTML = `<div class="feedback err"><strong>WebAssembly.instantiate error</strong><br/>${escHtml(err.message || String(err))}</div>`;
    }
  }

  // --- PHASE 52: LIVE AST v2 & STRUCTURAL PATCH INSPECTOR ---
  let lastPatchedSource = null;

  async function refreshAstInspector() {
    const astEl = document.getElementById("ast-output");
    if (!astEl) return;
    astEl.textContent = "Loading nokymac ast --json --full…";
    const resp = await fetch("/api/lang/ast", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: editor.value, lang: state.lang }),
    });
    const data = await resp.json();
    const o = data.output;
    astEl.textContent =
      o && typeof o === "object" ? JSON.stringify(o, null, 2) : String(o || data.error || "");
  }

  async function previewStructuralPatch() {
    const opsEl = document.getElementById("patch-ops-input");
    const outEl = document.getElementById("patch-output");
    const loadBtn = document.getElementById("btn-load-patched");
    if (!opsEl || !outEl) return;
    outEl.innerHTML = `<span class="muted">Running nokymac patch --ops…</span>`;
    loadBtn.classList.add("hidden");
    lastPatchedSource = null;

    const resp = await fetch("/api/lang/patch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: editor.value, ops: opsEl.value, lang: state.lang }),
    });
    const data = await resp.json();
    const report = data.output;
    const reportStr =
      report && typeof report === "object" ? JSON.stringify(report, null, 2) : String(report || data.error || "");
    if (data.ok && typeof data.patched_source === "string") {
      lastPatchedSource = data.patched_source;
      loadBtn.classList.remove("hidden");
      outEl.innerHTML =
        `<div class="feedback ok">Patch verified atomically (${Number(data.elapsed_ms || 0).toFixed(1)} ms)</div>` +
        `<pre class="code-block">${escHtml(data.patched_source)}</pre>` +
        `<div class="text-xs muted">report</div><pre class="code-block">${escHtml(reportStr)}</pre>`;
    } else {
      outEl.innerHTML =
        `<div class="feedback err">Patch rejected (fail-closed rollback)</div>` +
        `<pre class="code-block">${escHtml(reportStr)}</pre>`;
    }
  }

  const btnRefreshAst = document.getElementById("btn-refresh-ast");
  if (btnRefreshAst) btnRefreshAst.addEventListener("click", refreshAstInspector);
  const btnApplyPatch = document.getElementById("btn-apply-patch");
  if (btnApplyPatch) btnApplyPatch.addEventListener("click", previewStructuralPatch);
  const btnLoadPatched = document.getElementById("btn-load-patched");
  if (btnLoadPatched) {
    btnLoadPatched.addEventListener("click", () => {
      if (lastPatchedSource !== null) {
        editor.value = lastPatchedSource;
        updateGutter();
        refreshAstInspector();
      }
    });
  }
  const tabBtnAst = document.getElementById("tab-btn-ast");
  if (tabBtnAst) tabBtnAst.addEventListener("click", refreshAstInspector);

  // --- i18n STUDIO ---
  document.getElementById("btn-run-i18n").addEventListener("click", runI18nStudio);
  async function runI18nStudio() {
    const loc = document.getElementById("i18n-locale").value;
    const amt = document.getElementById("i18n-amount").value.trim() || "1234.56";
    const cur = document.getElementById("i18n-currency").value;
    const tz = document.getElementById("i18n-tz").value;
    const iso = document.getElementById("i18n-iso").value.trim() || "2026-07-15T14:30:00Z";
    const cnt = Number(document.getElementById("i18n-count").value || 0);

    const safe = (s) => s.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
    const nk = `fn main() -> String {
    let m = money_parse("${safe(amt)}", "${safe(cur)}")
    let vat = money_mul(m, "1.21")
    let ms = i18n_parse_iso8601("${safe(iso)}")
    print("money_symbol|" + money_format("${safe(loc)}", m, "symbol"))
    print("money_vat|" + money_format("${safe(loc)}", vat, "symbol") + " (" + money_to_decimal(vat) + " " + money_currency(vat) + ")")
    print("money_name|" + money_format("${safe(loc)}", m, "name"))
    print("date_full|" + i18n_format_date("${safe(loc)}", ms, "${safe(tz)}", "full"))
    print("datetime|" + i18n_format_datetime("${safe(loc)}", ms, "${safe(tz)}", "long"))
    print("tz_offset|UTC" + to_string(i18n_tz_offset("${safe(tz)}", ms)) + " min (" + i18n_format_iso8601(ms, "${safe(tz)}") + ")")
    print("plural|" + i18n_plural_category("${safe(loc)}", "${cnt}") + " -> " + i18n_format_message("${safe(loc)}", "{n, plural, =0 {0} one {# item} other {# items}}", "{\\"n\\":${cnt}}"))
    print("relative|" + i18n_relative_time("${safe(loc)}", -259200))
    return "OK"
}`;
    const resEl = document.getElementById("i18n-results");
    resEl.innerHTML = `<div class="muted">Evaluating in Nokyma VM…</div>`;
    const resp = await fetch("/api/lang/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: nk, lang: state.lang }),
    });
    const data = await resp.json();
    const o = data.output || {};
    if (!o.ok) {
      resEl.innerHTML = `<div class="feedback err">${escHtml(o.message || data.error || "Evaluation failed")}</div>`;
      return;
    }
    const labels = {
      money_symbol: "Money (Symbol)",
      money_vat: "Exact × 1.21 VAT (HALF-EVEN)",
      money_name: "Money (Localized Name)",
      date_full: "CLDR Full Date",
      datetime: "CLDR Date & Time",
      tz_offset: "IANA Time Zone & DST",
      plural: "CLDR Plural + ICU Message",
      relative: "Relative Time (-3 days)",
    };
    resEl.innerHTML = "";
    for (const line of o.stdout || []) {
      const idx = line.indexOf("|");
      if (idx < 0) continue;
      const k = line.slice(0, idx);
      const v = line.slice(idx + 1);
      const tile = document.createElement("div");
      tile.className = "i18n-tile";
      tile.innerHTML = `<div class="i18n-tile-label">${escHtml(labels[k] || k)}</div><div class="i18n-tile-val">${escHtml(v)}</div>`;
      resEl.appendChild(tile);
    }
  }

  // Bootstrap
  async function init() {
    applyTranslations();
    try {
      const meta = await (await fetch("/api/meta")).json();
      state.snippets = meta.snippets || [];
      snippetSelect.innerHTML = "";
      for (const sn of state.snippets) {
        const opt = document.createElement("option");
        opt.value = sn.id;
        opt.textContent = sn.title;
        snippetSelect.appendChild(opt);
      }
      if (state.snippets.length > 0) {
        const params = new URLSearchParams(window.location.search);
        const requestedSnippet = params.get("snippet");
        const initial =
          (requestedSnippet && state.snippets.find((x) => x.id === requestedSnippet)) ||
          state.snippets[0];
        snippetSelect.value = initial.id;
        editor.value = initial.source;
        document.getElementById("snippet-desc").textContent = initial.description;
        updateGutter();
        const requestedTab = params.get("tab");
        if (requestedTab) {
          const btn = document.querySelector(`.tab-btn[data-tab="${requestedTab}"]`);
          if (btn) btn.click();
        }
      }
      const dot = document.getElementById("petshop-dot");
      const statusText = document.getElementById("petshop-status-text");
      const up = Boolean(meta.petshop && meta.petshop.reachable);
      state.readOnlyProxy = Boolean(meta.petshop && meta.petshop.read_only_proxy);
      if (state.readOnlyProxy) {
        state.statsSupported = false;
        ["btn-create-pet", "btn-update-pet", "btn-flush-outbox"].forEach((id) => {
          const el = document.getElementById(id);
          if (el) {
            el.disabled = true;
            el.title = "Disabled in public read-only Playground proxy. Use nokyma-examples docker compose for full CRUD.";
          }
        });
      }
      dot.classList.toggle("ok", up);
      dot.classList.toggle("err", !up);
      statusText.textContent = up ? t("online") : t("offline");
      if (!meta.native_available) {
        document.getElementById("btn-native").disabled = true;
      }
    } catch (_) {}
    await Promise.all([loadPets(), refreshStats()]);
  }

  init();
})();
