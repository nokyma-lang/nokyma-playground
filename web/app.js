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
    if (tokenMode.value === "server") return "__server__";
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
    if (!state.statsSupported) return;
    const res = await petshopFetch("GET", "/admin/stats", undefined, { silent: true });
    if (res.status === 404) {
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
      let priceHtml = escHtml(fmt.format(Number(pet.price || 0)));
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
        document.getElementById("pet-price").value = String(pet.price ?? "");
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
      payload.price = Number.isNaN(n) ? priceRaw : n;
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
        name: "1. Health Check (GET /health)",
        feature: "Zero-overhead public liveness endpoint via typed http_json(HealthStatus).",
        run: async () => {
          const r = await petshopFetch("GET", "/health", undefined, { silent: true });
          return { ok: r.status === 200 && r.json && r.json.ok === true, detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "2. Create Valid Pet (POST /pets -> 201)",
        feature: "Single-pass JsonDoc parsing + atomic PostgreSQL + Outbox write inside unique PgTx.",
        run: async () => {
          const r = await petshopFetch("POST", "/pets", { id: petId, name: "Kira", category: "dog", price: 145.5, status: "available" }, { token: "__server__", silent: true });
          return { ok: r.status === 201 && r.json && r.json.id === petId, detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "3. CQRS Read-After-Write Convergence (GET /pets/:id)",
        feature: "Transactional Outbox relay projects PET_UPSERTED into MongoDB pets_view (BSON OP_MSG).",
        run: async () => {
          const t0 = performance.now();
          let last = null;
          for (let i = 0; i < 6; i++) {
            last = await petshopFetch("GET", `/pets/${petId}`, undefined, { silent: true });
            if (last.status === 200) break;
            await new Promise((r) => setTimeout(r, 120));
          }
          return { ok: last && last.status === 200 && last.json && last.json.name === "Kira", detail: `HTTP ${last?.status} converged in ${(performance.now() - t0).toFixed(1)} ms`, ms: performance.now() - t0 };
        },
      },
      {
        name: "4. Update Pet & CQRS Sync (PUT /pets/:id -> 200)",
        feature: "pg_tx_query_doc zero-reparse existence check + updated MongoDB CQRS projection.",
        run: async () => {
          const u = await petshopFetch("PUT", `/pets/${petId}`, { name: "Kira", category: "dog", price: 199.0, status: "reserved" }, { token: "__server__", silent: true });
          const g = await petshopFetch("GET", `/pets/${petId}`, undefined, { silent: true });
          return { ok: u.status === 200 && g.status === 200 && Number(g.json?.price) === 199, detail: `PUT ${u.status}, GET price=${g.json?.price}`, ms: (u.elapsedUs + g.elapsedUs) / 1000 };
        },
      },
      {
        name: "5. Unauthorized Write Blocked (401)",
        feature: "Constant-time secret comparison (constant_time_eq) prevents timing attacks.",
        run: async () => {
          const r = await petshopFetch("POST", "/pets", { id: badId, name: "X", category: "cat", price: 10 }, { token: "", silent: true });
          return { ok: r.status === 401 && r.json?.error === "unauthorized_token", detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "6. Malformed JSON Rejected (400)",
        feature: "Boundary RFC 8259 json_parse() returns ADT JsonParseResult::JsonInvalid without exceptions.",
        run: async () => {
          const r = await petshopFetch("POST", "/pets", undefined, { token: "__server__", rawBody: "{broken_json", silent: true });
          return { ok: r.status === 400 && r.json?.error === "invalid_json", detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "7. Missing Required Fields (400)",
        feature: "jdoc_has_all(doc, [\"name\",\"category\",\"price\"]) validates in O(log K) without re-parsing.",
        run: async () => {
          const r = await petshopFetch("POST", "/pets", { id: badId, name: "OnlyName" }, { token: "__server__", silent: true });
          return { ok: r.status === 400 && r.json?.error === "missing_required_fields", detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "8. Negative Price -> Perceus Automatic ROLLBACK (400 + 404)",
        feature: "Early return drops linear unique PgTx; Perceus Drop automatically issues SQL ROLLBACK so nothing is persisted.",
        run: async () => {
          const r = await petshopFetch("POST", "/pets", { id: badId, name: "Ghost", category: "cat", price: -50.0 }, { token: "__server__", silent: true });
          const g = await petshopFetch("GET", `/pets/${badId}`, undefined, { silent: true });
          return { ok: r.status === 400 && g.status === 404, detail: `POST ${r.status} (${r.json?.error}), GET ${g.status} (rolled back!)`, ms: (r.elapsedUs + g.elapsedUs) / 1000 };
        },
      },
      {
        name: "9. Update Non-Existent Pet (404)",
        feature: "pg_tx_query_doc returns empty JsonDoc and exits early with automatic rollback.",
        run: async () => {
          const r = await petshopFetch("PUT", `/pets/${badId}`, { name: "N", category: "c", price: 10 }, { token: "__server__", silent: true });
          return { ok: r.status === 404, detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
        },
      },
      {
        name: "10. Delete Pet & CQRS Eviction (DELETE 200 -> GET 404)",
        feature: "Atomic DELETE + PET_DELETED outbox event evicts document from MongoDB pets_view.",
        run: async () => {
          const d = await petshopFetch("DELETE", `/pets/${petId}`, undefined, { token: "__server__", silent: true });
          const g = await petshopFetch("GET", `/pets/${petId}`, undefined, { silent: true });
          return { ok: d.status === 200 && g.status === 404, detail: `DELETE ${d.status}, GET ${g.status}`, ms: (d.elapsedUs + g.elapsedUs) / 1000 };
        },
      },
      {
        name: "11. Unknown Route Handling (404)",
        feature: "Explicit exhaustive route fallback returns typed ApiError struct.",
        run: async () => {
          const r = await petshopFetch("GET", "/does-not-exist", undefined, { silent: true });
          return { ok: r.status === 404 && r.json?.error === "route_not_found", detail: `HTTP ${r.status} ${r.text}`, ms: r.elapsedUs / 1000 };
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
  document.getElementById("btn-run").addEventListener("click", () => runLangAction("run"));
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
        editor.value = state.snippets[0].source;
        document.getElementById("snippet-desc").textContent = state.snippets[0].description;
        updateGutter();
      }
      const dot = document.getElementById("petshop-dot");
      const statusText = document.getElementById("petshop-status-text");
      const up = Boolean(meta.petshop && meta.petshop.reachable);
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
