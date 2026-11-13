// ── Real-time inventory (PQC) ─────────────────────────────────────────────────
// The evidence card's header gets a toggle: Upload Inventory (the offline upload,
// unchanged) or Real-time Inventory (assets the appliance reads crypto details
// from: On-Demand or Scheduled discovery). Discovered assets are evidence files of
// the session, so one Run Audit Scan reads uploads and assets together.
//
// Locks (the server enforces both; the page says so before you click):
//   - while assets are discovered you can still add assets; Run Audit Scan waits
//   - while the audit runs, adding assets and discovery wait for it
// Server: src/backend/api/inventory.py, src/backend/inventory/.

(function () {
    "use strict";

    const inv = {
        sessionId: "", catalog: null, assets: [], discovering: false, auditRunning: false,
        frameworkSupported: false, schedule: null, mode: "upload", viewAssetId: null, records: null,
        pollTimer: null, runBlocked: false, form: null, adminAssets: [], adminMode: false, loading: false,
    };
    window._inv = inv;

    const esc = (s) => (typeof escapeHtml === "function" ? escapeHtml(s) : String(s == null ? "" : s));
    // SAFE is PQC-ready, so Compliant, as on Audit Records. INFO has no verdict: a library
    // and its version, listed for the CBOM and judged by nothing.
    const STATUS_WORD = { SAFE: "COMPLIANT", INFO: "RECORDED" };
    const api = (path, opts) => authFetch(`${API_BASE}/inventory${path}`, opts);
    const jsonOpts = (method, body) => ({ method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

    async function readError(res) {
        try {
            const d = await res.json();
            // FastAPI's own answer for a path it has not got: the server is older than this page.
            if (res.status === 404 && d.detail === "Not Found") return gapMessage(404);
            return d.detail || d.message || `Request failed (${res.status}).`;
        } catch (e) { return res.status === 404 ? gapMessage(404) : `Request failed (${res.status}).`; }
    }

    // While the server cannot answer, say why once instead of trying.
    function serverGapStop() {
        if (!inv.serverGap) return false;
        if (typeof showToast === "function") showToast(inv.serverGap, "error"); else alert(inv.serverGap);
        return true;
    }

    function frameworkValue() {
        const el = document.getElementById("framework-select");
        return el ? String(el.value || "") : "";
    }
    function isPqc() { return frameworkValue().toUpperCase().includes("PQC"); }
    function runLocked() { return !!window._scopeRunLocked || inv.auditRunning; }

    function ago(iso) {
        if (!iso) return "";
        const t = new Date(iso).getTime();
        if (isNaN(t)) return "";
        const s = Math.max(0, (Date.now() - t) / 1000);
        if (s < 60) return "just now";
        if (s < 3600) return `${Math.round(s / 60)} min ago`;
        if (s < 86400) return `${Math.round(s / 3600)} h ago`;
        return new Date(iso).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
    }
    const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

    // ── Styles (theme variables, so dark and light both work) ────────────────
    function injectStyles() {
        if (document.getElementById("inv-styles")) return;
        const st = document.createElement("style");
        st.id = "inv-styles";
        st.textContent = `
.inv-toggle{display:inline-flex;align-items:center;gap:5px;padding:2px 7px;border:1px solid var(--border-color);border-radius:999px;white-space:nowrap}
.inv-toggle .inv-lbl{border:0;background:transparent;padding:2px 0;cursor:pointer;font-size:.67rem;color:var(--text-muted);font-weight:600;display:inline-flex;flex-direction:column;align-items:center}
.inv-toggle .inv-lbl::after{content:attr(data-label);font-weight:800;height:0;overflow:hidden;visibility:hidden;pointer-events:none}
.inv-toggle .inv-lbl.on{color:var(--text-main);font-weight:800}
.inv-toggle .inv-lbl.on.rt{color:#2563eb}
.inv-switch{position:relative;width:30px;height:16px;border-radius:999px;border:0;padding:0;cursor:pointer;background:#94a3b8;flex:none;transition:background .15s}
.inv-switch.on{background:#2563eb}
.inv-switch span{position:absolute;top:2px;left:2px;width:12px;height:12px;border-radius:999px;background:#fff;box-shadow:0 1px 2px rgba(15,23,42,.35);transition:left .15s}
.inv-switch.on span{left:16px}
.inv-card{border:1px solid var(--border-color);border-radius:12px;padding:12px;display:flex;flex-direction:column;gap:8px}
.inv-h{font-size:.72rem;font-weight:800;color:var(--text-muted);text-transform:uppercase;letter-spacing:.4px}
.inv-seg{display:flex;gap:4px;padding:4px;border:1px solid var(--border-color);border-radius:10px}
.inv-seg button{flex:1;padding:7px 6px;font-size:.76rem;border-radius:8px;border:0;cursor:pointer;background:transparent;color:var(--text-muted);font-weight:600}
.inv-seg button.on{background:#2563eb;color:#fff;font-weight:700;box-shadow:0 2px 6px rgba(37,99,235,.35)}
.inv-seg button:disabled{opacity:.55;cursor:not-allowed}
.inv-muted{font-size:.74rem;color:var(--text-muted);line-height:1.5}
.inv-btn{padding:6px 12px;font-size:.76rem;font-weight:700;border-radius:8px;border:1px solid var(--border-color);background:transparent;color:var(--text-main);cursor:pointer}
.inv-btn.primary{background:linear-gradient(135deg,#2563eb,#1d4ed8);color:#fff;border-color:#2563eb}
.inv-btn:disabled{opacity:.5;cursor:not-allowed}
.inv-row{border:1px solid var(--border-color);border-radius:10px;padding:10px;display:flex;gap:10px;align-items:flex-start}
.inv-row.sel{border-color:#60a5fa}
.inv-badge{flex:none;font-size:.62rem;font-weight:800;border-radius:8px;padding:8px 5px;min-width:26px;text-align:center}
.inv-badge.git{color:#7c3aed;background:rgba(124,58,237,.12)}
.inv-badge.db{color:#0d9488;background:rgba(13,148,136,.12)}
.inv-pill{font-size:.66rem;font-weight:700;border-radius:999px;padding:2px 8px;border:1px solid var(--border-color);color:var(--text-muted)}
.inv-pill.org{color:#7c3aed;border-color:rgba(124,58,237,.35)}
.inv-mono{font-family:'JetBrains Mono',ui-monospace,monospace;font-size:.68rem;color:var(--text-muted);word-break:break-all}
.inv-bar{height:6px;background:rgba(37,99,235,.15);border-radius:999px;overflow:hidden}
.inv-bar > div{height:6px;background:#2563eb;border-radius:999px;transition:width .3s}
.inv-banner{border:1px solid rgba(37,99,235,.35);background:rgba(37,99,235,.08);border-radius:10px;padding:10px 12px;display:flex;flex-direction:column;gap:6px}
.inv-warn{border:1px solid rgba(245,158,11,.35);background:rgba(245,158,11,.1);border-radius:10px;padding:9px 12px;font-size:.74rem;color:#b45309;line-height:1.5}
.inv-st{display:inline-block;font-size:.6rem;font-weight:800;border-radius:999px;padding:2px 7px;white-space:nowrap}
.inv-st.VULNERABLE{color:#ef4444;background:rgba(239,68,68,.12)}
.inv-st.WEAK{color:#d97706;background:rgba(245,158,11,.14)}
.inv-st.SAFE{color:#10b981;background:rgba(16,185,129,.12)}
.inv-st.INFO{color:var(--text-muted);background:rgba(148,163,184,.14)}
.inv-table{width:100%;border-collapse:collapse;font-size:.72rem;table-layout:fixed}
.inv-table td{overflow-wrap:anywhere}
.inv-table .inv-mono{word-break:normal;overflow-wrap:anywhere}
.inv-table th{text-align:left;font-size:.64rem;text-transform:uppercase;color:var(--text-muted);padding:6px 8px;border-bottom:1px solid var(--border-color)}
.inv-table td{padding:6px 8px;border-bottom:1px solid var(--border-color);vertical-align:top;color:var(--text-main)}
.inv-link{border:0;background:transparent;padding:0;color:#2563eb;font-weight:700;cursor:pointer;font-size:inherit;text-decoration:underline}
.inv-danger{border:0;background:transparent;padding:2px 4px;color:#ef4444;font-weight:600;cursor:pointer;font-size:.7rem}
.inv-link:disabled,.inv-danger:disabled{opacity:.4;cursor:not-allowed;text-decoration:none}
.inv-modal-back{position:fixed;inset:0;background:rgba(15,23,42,.55);display:flex;justify-content:center;align-items:flex-start;padding:40px 16px;z-index:9999;overflow-y:auto}
.inv-modal{width:100%;max-width:640px;background:var(--bg-card);border:1px solid var(--border-color);border-radius:16px;box-shadow:0 24px 60px rgba(15,23,42,.35);color:var(--text-main);backdrop-filter:blur(12px)}
body:not(.light-theme) .inv-modal{background:#0f172a}
.inv-modal fieldset{border:0;margin:0;padding:0;display:flex;flex-direction:column;gap:8px}
.inv-modal legend{font-size:.76rem;font-weight:800;margin-bottom:8px;padding:0}
.inv-modal label{display:flex;flex-direction:column;gap:4px;font-size:.74rem;font-weight:600;color:var(--text-muted)}
.inv-modal label > span{text-transform:none;letter-spacing:normal;font-size:.78rem;line-height:1.5}
.inv-modal input[type=text],.inv-modal input[type=password]{padding:8px 10px;font-size:.8rem;border-radius:8px}
#inv-time{background:transparent;color:var(--text-main);border:1px solid var(--border-color)}
body:not(.light-theme) #inv-time{color-scheme:dark}
.inv-cat{border:2px solid var(--border-color);border-radius:12px;padding:8px 12px;text-align:left;cursor:pointer;background:transparent;color:var(--text-main)}
.inv-cat.on{border-color:#2563eb;background:rgba(37,99,235,.08)}
.inv-src{border:2px solid var(--border-color);border-radius:999px;padding:6px 14px;font-size:.76rem;font-weight:700;cursor:pointer;background:transparent;color:var(--text-main)}
.inv-src.on{border-color:#2563eb;background:#2563eb;color:#fff}
.inv-src:disabled{opacity:.55;cursor:not-allowed}
.inv-grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.inv-grid3{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,1fr) minmax(0,2fr);gap:10px}
.inv-grid-url{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,1fr);gap:10px}
@media (max-width:640px){.inv-grid2,.inv-grid3,.inv-grid-url{grid-template-columns:1fr}}
`;
        document.head.appendChild(st);
    }

    // ── The header toggle ────────────────────────────────────────────────────
    function ensureHeader() {
        const holder = document.getElementById("inv-header-controls");
        if (!holder || holder.dataset.ready) return;
        holder.dataset.ready = "1";
        holder.innerHTML = `
<div class="inv-toggle" role="group" aria-label="Inventory source" data-run-lock-exempt="1">
  <!-- data-label: each label always takes its bold width (inv-lbl::after), so the switch never shifts. -->
  <button type="button" class="inv-lbl" id="inv-lbl-upload" data-label="Upload Inventory" data-run-lock-exempt="1" onclick="invSetMode('upload')">Upload Inventory</button>
  <button type="button" class="inv-switch" id="inv-switch" role="switch" aria-checked="false" aria-label="Real-time Inventory" data-run-lock-exempt="1" onclick="invSetMode(window._inv.mode === 'realtime' ? 'upload' : 'realtime')"><span></span></button>
  <button type="button" class="inv-lbl rt" id="inv-lbl-realtime" data-label="Real-time Inventory" data-run-lock-exempt="1" onclick="invSetMode('realtime')">Real-time Inventory</button>
</div>`;
    }

    function modeKey() { return `inv_mode_${inv.sessionId || "none"}`; }

    window.invSetMode = function (mode) {
        if (mode === "realtime" && !isPqc()) mode = "upload";
        inv.mode = mode;
        try { localStorage.setItem(modeKey(), mode); } catch (e) { /* per-viewer convenience only */ }
        render();
        if (mode === "realtime") refresh();
    };

    // The page updates the moment its file changes; the server keeps running the code
    // it started with. New page, old server: every call here answers 404.
    function gapMessage(status) {
        if (status === 404) {
            return "The server is still running a version from before Real-time Inventory. "
                + "Restart the app when no audit is running, then reload this page.";
        }
        return `The server could not give the asset list (it answered ${status}). Reload the page and try again.`;
    }

    // ── Loading ──────────────────────────────────────────────────────────────
    async function loadCatalog() {
        if (inv.catalog) return inv.catalog;
        const res = await api("/catalog");
        if (!res.ok) { inv.serverGap = gapMessage(res.status); return null; }
        const d = await res.json();
        inv.serverGap = "";
        inv.catalog = d.categories || [];
        return inv.catalog;
    }

    async function refresh() {
        const sid = typeof activeSessionId !== "undefined" ? activeSessionId : "";
        if (!sid || !currentUser || !["auditor", "admin"].includes(currentUser.role)) return;
        if (sid !== inv.sessionId) {
            // Nothing of the session being left may show or act in this one.
            stopPolling();
            inv.sessionId = sid;
            inv.viewAssetId = null;
            inv.records = null;
            inv.assets = [];
            inv.discovering = false;
            inv.auditRunning = false;
            inv.awaitingEvidence = false;
            inv.schedule = null;
            let saved = "upload";
            try { saved = localStorage.getItem(modeKey()) || "upload"; } catch (e) { /* ignore */ }
            inv.mode = saved;
        }
        if (!isPqc()) { inv.mode = "upload"; render(); return; }
        try {
            const res = await api(`/assets?session_id=${encodeURIComponent(sid)}`);
            if (sid !== activeSessionId) return;
            if (!res.ok) {
                inv.serverGap = gapMessage(res.status);
                render();
                return;
            }
            inv.serverGap = "";
            const d = await res.json();
            inv.assets = d.assets || [];
            inv.discovering = !!d.discovering;
            inv.auditRunning = !!d.audit_running;
            inv.frameworkSupported = !!d.framework_supported;
            inv.schedule = d.schedule || null;
            render();
            if (inv.discovering) {
                // Running now (this page, a schedule, or another tab): its files are coming.
                inv.awaitingEvidence = true;
                startPolling();
            }
            if (inv.viewAssetId && !inv.records) loadRecords(inv.viewAssetId);
        } catch (e) { console.warn("[inventory] refresh failed", e); }
    }
    window.invRefresh = refresh;

    function startPolling() {
        if (inv.pollTimer) return;
        inv.pollTimer = setInterval(poll, 1500);
    }
    function stopPolling() { clearInterval(inv.pollTimer); inv.pollTimer = null; }

    async function poll() {
        const sid = inv.sessionId;
        if (!sid || sid !== activeSessionId) { stopPolling(); return; }
        try {
            const res = await api(`/status?session_id=${encodeURIComponent(sid)}`);
            if (!res.ok) return;
            const d = await res.json();
            const byId = {};
            (d.assets || []).forEach(a => { byId[a.id] = a.discovery; });
            inv.assets.forEach(a => { if (byId[a.id]) a.discovery = byId[a.id]; });
            inv.discovering = !!d.discovering;
            inv.auditRunning = !!d.audit_running;
            render();
            if (!inv.discovering) {
                stopPolling();
                await refresh();
                discoveryFinished();
            }
        } catch (e) { /* the next tick tries again */ }
    }

    // A discovery wrote evidence files: show them in "Already attached files".
    // Keyed on a flag, not on seeing "running" then "done": a fast discovery can
    // finish before the first poll, and the list must still be reloaded.
    function discoveryFinished() {
        if (!inv.awaitingEvidence) return;
        inv.awaitingEvidence = false;
        if (typeof loadEvidenceFileList === "function") loadEvidenceFileList();
        const done = inv.assets.filter(a => a.discovery && a.discovery.status === "done").length;
        const failed = inv.assets.filter(a => a.discovery && a.discovery.status === "failed").length;
        if (typeof showToast === "function") {
            showToast(failed ? `Discovery finished: ${done} discovered, ${failed} failed.` : "Discovery finished.",
                failed ? "warning" : "success");
        }
    }

    // ── Rendering ────────────────────────────────────────────────────────────
    function render() {
        injectStyles();
        ensureHeader();
        const pqc = isPqc();
        const rt = pqc && inv.mode === "realtime";
        const show = (id, on, disp) => { const el = document.getElementById(id); if (el) el.style.display = on ? (disp || "") : "none"; };
        show("inv-header-controls", pqc, "inline-flex");
        show("inv-upload-view", !rt, "contents");
        show("inv-realtime-view", rt, "flex");
        show("evidence-count-badge", !rt);
        show("btn-browse-files", !rt);
        show("btn-browse-folder", !rt);
        show("inv-asset-count", rt);
        show("inv-add-asset-btn", rt);
        const sw = document.getElementById("inv-switch");
        if (sw) { sw.classList.toggle("on", rt); sw.setAttribute("aria-checked", rt ? "true" : "false"); }
        const lu = document.getElementById("inv-lbl-upload"); if (lu) lu.classList.toggle("on", !rt);
        const lr = document.getElementById("inv-lbl-realtime"); if (lr) lr.classList.toggle("on", rt);
        const cnt = document.getElementById("inv-asset-count");
        if (cnt) cnt.textContent = plural(inv.assets.length, "asset", "assets");
        const add = document.getElementById("inv-add-asset-btn");
        if (add) { add.disabled = runLocked() || !!inv.serverGap; add.style.opacity = add.disabled ? "0.5" : ""; }
        // During a scan the Real-time view carries its own lock note; two say the same thing.
        const lockNote = document.getElementById("evidence-lock-note");
        if (lockNote && window._scopeRunLocked) lockNote.style.display = rt ? "none" : "block";
        if (rt) renderRealtime();
        renderRunGate();
    }
    window.invRender = render;

    function discoveryLine(a) {
        const d = a.discovery || { status: "new" };
        if (d.status === "running") {
            return `<div style="font-size:.72rem;font-weight:600;color:#2563eb;">${esc(d.step || "Starting")} · ${d.progress || 0}%</div>
                    <div class="inv-bar"><div style="width:${Math.max(3, d.progress || 0)}%"></div></div>`;
        }
        if (d.status === "done") {
            return `<div style="font-size:.72rem;color:var(--text-main);"><b style="color:#10b981;">✓ Discovered ${esc(ago(d.finished_at))}</b>
                    · ${plural(d.records || 0, "record", "records")} · ${d.vulnerable || 0} vulnerable · ${d.weak || 0} weak
                    · <button type="button" class="inv-link" data-run-lock-exempt="1" onclick="invViewRecords(${a.id})">${inv.viewAssetId === a.id ? "Hide records" : "View records"}</button></div>`
                + ((d.notes || []).length ? `<div class="inv-muted" style="color:#d97706;">⚠ ${esc(d.notes.join(" "))}</div>` : "");
        }
        if (d.status === "failed") {
            return `<div style="font-size:.72rem;color:#ef4444;"><b>✕ Discovery failed</b> · ${esc(d.error || "")}</div>`;
        }
        if (d.status === "removed") {
            return `<div class="inv-muted" style="color:#d97706;">Its discovered files were deleted from this session · left out of the audit until discovered again</div>`;
        }
        return `<div class="inv-muted">Not discovered yet · left out of the audit until discovered</div>`;
    }

    function renderRealtime() {
        const root = document.getElementById("inv-realtime-view");
        if (!root) return;
        const locked = runLocked();
        const running = inv.assets.filter(a => a.discovery && a.discovery.status === "running");
        const overall = running.length ? Math.round(running.reduce((t, a) => t + (a.discovery.progress || 0), 0) / running.length) : 0;
        const sch = inv.schedule || { mode: "ondemand", frequency: "daily", weekday: 0, time: "02:00" };
        const sched = sch.mode === "schedule";
        const discoverable = inv.assets.filter(a => !(a.discovery && a.discovery.status === "running"));
        const days = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
        const nextTxt = sch.next_run_at ? new Date(sch.next_run_at).toLocaleString([], { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "";

        let html = "";
        if (inv.serverGap) html += `<div class="inv-warn" id="inv-server-gap">⚠ ${esc(inv.serverGap)}</div>`;
        if (locked) {
            html += `<div class="inv-warn">🔒 <b>Audit scan running.</b> Adding assets and discovery come back when it completes; the assets below are read-only until then.</div>`;
        }
        html += `<div class="inv-card">
          <div class="inv-seg" role="group" aria-label="Discovery">
            <button type="button" class="${sched ? "" : "on"}" onclick="invSetSchedule('ondemand')" ${locked ? "disabled" : ""}>On-Demand Discovery</button>
            <button type="button" class="${sched ? "on" : ""}" onclick="invSetSchedule('schedule')" ${locked ? "disabled" : ""}>Schedule Discovery</button>
          </div>`;
        if (!sched) {
            html += `<div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;">
                <span class="inv-muted" style="flex:1 1 220px;">Pull fresh records from every asset now, or one asset at a time from its row.</span>
                <button type="button" class="inv-btn primary" id="inv-discover-all" onclick="invDiscover(null)" ${locked || !discoverable.length ? "disabled" : ""}>▶ Discover all now</button>
              </div>`;
        } else {
            html += `<div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;font-size:.76rem;">
                <label style="display:flex;align-items:center;gap:6px;">Every
                  <select id="inv-freq" onchange="invSetSchedule('schedule')" ${locked ? "disabled" : ""} style="padding:5px 28px 5px 8px;font-size:.76rem;border-radius:7px;">
                    <option value="daily" ${sch.frequency === "daily" ? "selected" : ""}>day</option>
                    <option value="weekly" ${sch.frequency === "weekly" ? "selected" : ""}>week</option>
                    <option value="monthly" ${sch.frequency === "monthly" ? "selected" : ""}>month (on the 1st)</option>
                  </select></label>
                ${sch.frequency === "weekly" ? `<label style="display:flex;align-items:center;gap:6px;">on
                  <select id="inv-wday" onchange="invSetSchedule('schedule')" ${locked ? "disabled" : ""} style="padding:5px 28px 5px 8px;font-size:.76rem;border-radius:7px;">
                    ${days.map((d, i) => `<option value="${i}" ${Number(sch.weekday) === i ? "selected" : ""}>${d}</option>`).join("")}
                  </select></label>` : ""}
                <label style="display:flex;align-items:center;gap:6px;">at
                  <input type="time" id="inv-time" value="${esc(sch.time || "02:00")}" onchange="invSetSchedule('schedule')" ${locked ? "disabled" : ""} style="padding:5px 8px;font-size:.76rem;border-radius:7px;"></label>
                <button type="button" class="inv-btn" onclick="invDiscover(null)" ${locked || !discoverable.length ? "disabled" : ""}>▶ Discover now too</button>
              </div>
              <div class="inv-muted">${nextTxt ? `Next run: <b>${esc(nextTxt)}</b>. ` : ""}It refreshes the records only; the audit runs when you press Run Audit Scan. A run due during an audit scan waits until the scan completes.</div>`;
        }
        html += `</div>`;

        if (inv.discovering) {
            html += `<div class="inv-banner" role="status">
              <div style="display:flex;flex-wrap:wrap;justify-content:space-between;gap:6px;font-size:.76rem;">
                <b style="color:#2563eb;">Discovering ${plural(running.length, "asset", "assets")} · ${overall}%</b>
                <span class="inv-muted">You can keep adding assets. Run Audit Scan waits until this finishes.</span>
              </div>
              <div class="inv-bar"><div style="width:${Math.max(3, overall)}%"></div></div>
            </div>`;
        }

        html += `<div class="inv-card" style="flex:1;">
          <div style="display:flex;flex-wrap:wrap;gap:6px;justify-content:space-between;align-items:center;">
            <span class="inv-h">Connected assets</span>
            <span class="inv-muted">Client-wide assets come from the Admin portal</span>
          </div>`;
        if (!inv.assets.length) {
            html += `<div style="border:1.5px dashed var(--border-color);border-radius:10px;padding:22px 14px;text-align:center;" class="inv-muted">
                No assets yet. Press <b>+ Add asset</b> to connect a GitHub repository or a database (PostgreSQL, SQL Server).</div>`;
        }
        inv.assets.forEach(a => {
            const d = a.discovery || { status: "new" };
            const isRunning = d.status === "running";
            const git = a.category === "source_code";
            const failed = d.status === "failed";
            const btnLabel = failed ? (a.can_edit ? "Fix" : "Retry") : (d.status === "done" ? "Refresh" : (isRunning ? "Running…" : "Discover"));
            const btnAction = failed && a.can_edit ? `invOpenAddAsset(${a.id})` : `invDiscover([${a.id}])`;
            // A failed row's button opens the form, so its link runs it again unchanged
            // (the server was down, not the asset wrong).
            const firstLink = failed && a.can_edit
                ? `<button type="button" class="inv-link" style="font-size:.68rem;" onclick="invDiscover([${a.id}])" ${locked || isRunning ? "disabled" : ""}>Retry</button>`
                : (a.scope === "session" ? `<button type="button" class="inv-link" style="font-size:.68rem;" onclick="invOpenAddAsset(${a.id})" ${locked || isRunning ? "disabled" : ""}>Edit</button>` : "");
            html += `<div class="inv-row ${inv.viewAssetId === a.id ? "sel" : ""}">
              <span class="inv-badge ${git ? "git" : "db"}">${git ? "GIT" : "DB"}</span>
              <div style="flex:1;min-width:0;display:flex;flex-direction:column;gap:3px;">
                <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">
                  <span style="font-size:.82rem;font-weight:700;">${esc(a.name)}</span>
                  <span class="inv-pill">${esc(a.source_label)}</span>
                  <span class="inv-pill ${a.scope === "org" ? "org" : ""}">${a.scope === "org" ? "Admin portal" : "This session"}</span>
                </div>
                <span class="inv-mono">${esc(a.location)}</span>
                ${discoveryLine(a)}
              </div>
              <div style="flex:none;width:92px;display:flex;flex-direction:column;align-items:stretch;gap:4px;">
                <button type="button" class="inv-btn ${d.status === "new" || d.status === "failed" || d.status === "removed" ? "primary" : ""}" onclick="${btnAction}" ${locked || isRunning ? "disabled" : ""}>${btnLabel}</button>
                ${firstLink || a.scope === "session" ? `<div style="display:flex;justify-content:center;gap:8px;">
                  ${firstLink}
                  ${a.scope === "session" ? `<button type="button" class="inv-danger" onclick="invRemoveAsset(${a.id})" ${locked || isRunning ? "disabled" : ""}>Remove</button>` : ""}
                </div>` : ""}
              </div>
            </div>`;
        });
        html += `</div>`;

        if (inv.viewAssetId && inv.records) {
            const r = inv.records;
            html += `<div class="inv-card" id="inv-records-panel" style="border-color:#60a5fa;">
              <div style="display:flex;flex-wrap:wrap;gap:8px;justify-content:space-between;align-items:center;">
                <span class="inv-h">Records pulled from ${esc(r.asset)} · ${plural((r.records || []).length, "record", "records")}</span>
                <button type="button" class="inv-link" style="font-size:.74rem;" data-run-lock-exempt="1" onclick="invViewRecords(null)">Hide</button>
              </div>
              <div id="inv-records-scroll" style="overflow-x:auto;max-height:320px;overflow-y:auto;">
                <table class="inv-table"><colgroup><col style="width:15%"><col style="width:39%"><col style="width:25%"><col style="width:21%"></colgroup>
                <thead><tr><th>CBOM type</th><th>What was found</th><th>Where</th><th>Status</th></tr></thead><tbody>
                ${(r.records || []).map(x => `<tr><td>${esc(x.type)}</td><td>${esc(x.what)}</td><td class="inv-mono">${esc(x.where)}</td>
                  <td><span class="inv-st ${esc(x.status)}">${esc(STATUS_WORD[x.status] || x.status)}</span>${x.severity && x.severity !== "INFO" ? `<div class="inv-muted" style="font-size:.62rem;">${esc(x.severity)}</div>` : ""}</td></tr>`).join("")}
                </tbody></table>
              </div>
              ${(r.notes || []).length ? `<div class="inv-warn">${(r.notes || []).map(esc).join("<br>")}</div>` : ""}
              <div class="inv-muted">The audit judges these records with the same PQC rules as uploaded files. Discovery only reads; nothing on the asset is changed.</div>
            </div>`;
        }
        // Redrawn every poll during a discovery: reading another asset's records
        // must not jump back to the top each time.
        const prev = document.getElementById("inv-records-scroll");
        const top = prev ? prev.scrollTop : 0;
        root.innerHTML = html;
        const next = document.getElementById("inv-records-scroll");
        if (next && top) next.scrollTop = top;
    }

    // A scheduled discovery starts without this page asking for it: notice it, so
    // its progress shows and Run Audit Scan waits (the server refuses it anyway).
    setInterval(async () => {
        if (inv.pollTimer || !inv.sessionId || document.hidden || !isPqc() || inv.sessionId !== activeSessionId) return;
        try {
            const res = await api(`/status?session_id=${encodeURIComponent(inv.sessionId)}`);
            if (res.ok && (await res.json()).discovering) refresh();
        } catch (e) { /* the next look tries again */ }
    }, 30000);

    // The Run Audit Scan button waits while assets are being discovered.
    function renderRunGate() {
        const btn = document.getElementById("run-analysis-btn");
        const note = document.getElementById("inv-run-note");
        const running = inv.assets.filter(a => a.discovery && a.discovery.status === "running").length;
        const block = isPqc() && inv.discovering && !window._scopeRunLocked;
        if (btn) {
            if (block && !inv.runBlocked) {
                inv.runBlocked = true;
                btn.disabled = true;
                btn.style.opacity = "0.55";
                btn.style.cursor = "not-allowed";
            } else if (!block && inv.runBlocked) {
                inv.runBlocked = false;
                if (!window._scopeRunLocked) { btn.disabled = false; btn.style.opacity = ""; btn.style.cursor = "pointer"; }
            }
        }
        if (note) {
            note.style.display = block ? "block" : "none";
            note.innerHTML = block ? `⏳ Run Audit Scan waits for asset discovery to finish (${plural(Math.max(1, running), "asset", "assets")} still running). You can still add assets.` : "";
        }
    }

    // Called first thing by triggerAuditAnalysis (app.js).
    window.invBlockRun = function () {
        if (isPqc() && inv.discovering) {
            if (typeof showToast === "function") showToast("Asset discovery is still running. Run Audit Scan when it finishes.", "warning");
            return true;
        }
        return false;
    };
    // Called by _setRunLockedInputs (app.js) when an audit starts or ends.
    window.invOnRunLock = function (locked) {
        inv.auditRunning = !!locked;
        if (isPqc()) render();
        if (!locked && isPqc()) refresh();
    };
    window.invOnFrameworkChange = function () {
        if (!isPqc()) inv.mode = "upload";
        render();
        if (isPqc()) refresh();
    };

    // Discovered files in "Already attached files": say which asset wrote them.
    window.invOnEvidenceList = function (files, sid) {
        (files || []).forEach(f => {
            if (!f.realtime) return;
            document.querySelectorAll(`.modern-file-card[data-evidence-id="${f.id}"]`).forEach(card => {
                if (card.querySelector(".inv-ev-tag")) return;
                const host = card.querySelector(".vapt-reader-note");
                const tag = document.createElement("div");
                tag.className = "inv-ev-tag";
                tag.style.cssText = "font-size:.68rem;font-weight:600;color:#2563eb;margin-top:2px;";
                tag.textContent = `📡 Real-time · ${f.realtime.source} · ${f.realtime.asset} · discovered ${ago(f.realtime.discovered_at)}`;
                if (host && host.parentNode) host.parentNode.insertBefore(tag, host); else card.appendChild(tag);
            });
        });
        if (sid && sid !== inv.sessionId) refresh();
        else render();
    };

    // ── Actions ──────────────────────────────────────────────────────────────
    window.invDiscover = async function (ids) {
        if (!inv.sessionId || serverGapStop()) return;
        try {
            const res = await api("/discover", jsonOpts("POST", { session_id: inv.sessionId, asset_ids: ids, current_framework: frameworkValue() }));
            if (!res.ok) { alert(await readError(res)); return; }
            const started = (await res.json()).started || [];
            // Shown running at once, so the banner and the Run note agree from the first moment.
            inv.assets.forEach(a => {
                if (started.includes(a.id)) a.discovery = { status: "running", progress: 0, step: "Queued" };
            });
            inv.discovering = true;
            inv.awaitingEvidence = true;
            render();
            startPolling();
        } catch (e) { alert("Could not start discovery: " + e); }
    };

    window.invViewRecords = async function (id) {
        if (!id || inv.viewAssetId === id) { inv.viewAssetId = null; inv.records = null; render(); return; }
        inv.viewAssetId = id;
        inv.records = null;
        await loadRecords(id);
    };
    async function loadRecords(id) {
        try {
            const res = await api(`/records?session_id=${encodeURIComponent(inv.sessionId)}&asset_id=${id}`);
            if (!res.ok) return;
            inv.records = await res.json();
            render();
            // It opens below the asset list: bring it into view, once.
            const panel = document.getElementById("inv-records-panel");
            if (panel) panel.scrollIntoView({ block: "nearest", behavior: "smooth" });
        } catch (e) { /* the row keeps its link */ }
    }

    window.invRemoveAsset = async function (id) {
        const a = inv.assets.find(x => x.id === id);
        if (!a || !confirm(`Remove "${a.name}" from this session? Its discovered evidence is removed from the session too.`)) return;
        const res = await api(`/assets/${id}?session_id=${encodeURIComponent(inv.sessionId)}`, { method: "DELETE" });
        if (!res.ok) { alert(await readError(res)); return; }
        if (inv.viewAssetId === id) { inv.viewAssetId = null; inv.records = null; }
        await refresh();
        if (typeof loadEvidenceFileList === "function") loadEvidenceFileList();
    };

    window.invSetSchedule = async function (mode) {
        if (!inv.sessionId || serverGapStop()) return;
        const sch = Object.assign({ frequency: "daily", weekday: 0, time: "02:00" }, inv.schedule || {});
        const f = document.getElementById("inv-freq"), w = document.getElementById("inv-wday"), t = document.getElementById("inv-time");
        const body = {
            session_id: inv.sessionId, mode,
            frequency: f ? f.value : sch.frequency, weekday: w ? Number(w.value) : Number(sch.weekday || 0),
            time: t && t.value ? t.value : (sch.time || "02:00"), tz_offset: -new Date().getTimezoneOffset(),
        };
        const res = await api("/schedule", jsonOpts("PUT", body));
        if (!res.ok) { alert(await readError(res)); return; }
        inv.schedule = (await res.json()).schedule;
        render();
    };

    // ── Add / edit an asset ──────────────────────────────────────────────────
    function emptyForm(scope) {
        return { id: null, scope: scope || "session", category: "source_code", source: "github", name: "", url: "", branch: "",
                 host: "", port: "", database: "", username: "", secret: "", mfa_disabled: false, has_secret: false };
    }

    window.invOpenAddAsset = async function (assetId, scope) {
        await loadCatalog();
        const list = scope === "org" ? inv.adminAssets : inv.assets;
        const a = assetId ? list.find(x => x.id === assetId) : null;
        inv.form = a ? Object.assign(emptyForm(a.scope), {
            id: a.id, scope: a.scope, category: a.category, source: a.source, name: a.name, url: a.url || "",
            branch: a.branch || "", host: a.host || "", port: a.port || "", database: a.database || "",
            username: a.username || "", mfa_disabled: !!a.mfa_disabled, has_secret: a.has_secret,
        }) : emptyForm(scope);
        inv.form.test = null;
        renderModal();
    };

    function sourcesFor(category) {
        const c = (inv.catalog || []).find(x => x.code === category);
        return c ? c.sources : [];
    }

    function renderModal() {
        let back = document.getElementById("inv-modal-back");
        if (!inv.form) { if (back) back.remove(); return; }
        if (!back) {
            back = document.createElement("div");
            back.id = "inv-modal-back";
            back.className = "inv-modal-back";
            back.addEventListener("click", (e) => { if (e.target === back) invCloseModal(); });
            document.body.appendChild(back);
        }
        const f = inv.form;
        const isCode = f.category === "source_code";
        const src = sourcesFor(f.category).find(s => s.code === f.source) || {};
        const editing = !!f.id;
        const rights = f.source === "mssql" ? "VIEW SERVER STATE and VIEW ANY DEFINITION" : "the pg_monitor role";
        const t = f.test;
        back.innerHTML = `<div class="inv-modal" role="dialog" aria-modal="true" aria-labelledby="inv-modal-title">
          <div style="padding:16px 20px 12px;border-bottom:1px solid var(--border-color);display:flex;justify-content:space-between;gap:12px;">
            <div><h2 id="inv-modal-title" style="margin:0;font-size:1.02rem;font-weight:800;">${editing ? "Edit asset" : "Add asset"}</h2>
              <p class="inv-muted" style="margin:4px 0 0;">${f.scope === "org" ? "A client-wide asset: offered in every PQC session." : "Added to this session only. A client admin adds assets for every session in the Admin portal."}</p></div>
            <button type="button" onclick="invCloseModal()" aria-label="Close" style="border:0;background:transparent;font-size:1.1rem;cursor:pointer;color:var(--text-main);">✕</button>
          </div>
          <div style="padding:14px 20px;display:flex;flex-direction:column;gap:14px;">
            ${(inv.catalog || []).length ? "" : `<div class="inv-warn" id="inv-catalog-error">⚠ ${esc(inv.serverGap || gapMessage(0))}</div>`}
            <fieldset><legend>1 · Asset category</legend>
              <div class="inv-grid2">
                ${(inv.catalog || []).map(c => `<button type="button" class="inv-cat ${f.category === c.code ? "on" : ""}" onclick="invFormSet('category','${c.code}')" ${editing ? "disabled" : ""}>
                    <span style="display:block;font-size:.84rem;font-weight:700;">${esc(c.label)}</span>
                    <span class="inv-muted">${esc(c.cbom_field || "")}</span></button>`).join("")}
              </div></fieldset>
            <fieldset><legend>2 · Asset source</legend>
              <div style="display:flex;flex-wrap:wrap;gap:8px;">
                ${sourcesFor(f.category).map(s => `<button type="button" class="inv-src ${f.source === s.code ? "on" : ""}" onclick="invFormSet('source','${s.code}')" ${s.enabled && !editing ? "" : "disabled"}>${esc(s.label)}${s.enabled ? "" : " · later"}</button>`).join("")}
              </div></fieldset>
            <fieldset><legend>3 · Asset path</legend>
              <label>Asset name<input type="text" id="inv-f-name" maxlength="120" value="${esc(f.name)}" placeholder="${isCode ? "e.g. payments-api" : "e.g. core-banking-db"}"></label>
              ${isCode ? `<div class="inv-grid-url">
                  <label>Repository URL<input type="text" inputmode="url" id="inv-f-url" value="${esc(f.url)}" placeholder="https://github.example.com/team/payments-api"></label>
                  <label>Branch<input type="text" id="inv-f-branch" value="${esc(f.branch)}" placeholder="default"></label></div>`
                : `<div class="inv-grid3">
                  <label>Host<input type="text" id="inv-f-host" value="${esc(f.host)}" placeholder="db.example.local"></label>
                  <label>Port<input type="text" inputmode="numeric" id="inv-f-port" value="${esc(f.port || src.default_port || "")}"></label>
                  <label>Database<input type="text" id="inv-f-db" value="${esc(f.database)}" placeholder="${f.source === "mssql" ? "master" : "postgres"}"></label></div>`}
            </fieldset>
            <fieldset><legend>4 · Asset login credentials</legend>
              ${isCode ? `<label>API key / access token${f.has_secret ? " (stored; leave blank to keep it)" : ""}
                  <input type="password" id="inv-f-secret" autocomplete="new-password" placeholder="${f.has_secret ? "••••••••" : "A read-only token (blank for a public repository)"}"></label>
                  <div class="inv-muted">Read-only is enough: repository Contents and Metadata (read).</div>`
                : `<div class="inv-grid2">
                  <label>User ID (service account)<input type="text" id="inv-f-user" value="${esc(f.username)}" autocomplete="off" placeholder="svc_pqc_audit"></label>
                  <label>Password${f.has_secret ? " (stored; blank keeps it)" : ""}<input type="password" id="inv-f-secret" autocomplete="new-password" placeholder="${f.has_secret ? "••••••••" : ""}"></label></div>
                  <label style="flex-direction:row;align-items:flex-start;gap:10px;font-weight:500;color:var(--text-main);cursor:pointer;">
                    <input type="checkbox" id="inv-f-mfa" ${f.mfa_disabled ? "checked" : ""} style="width:16px;height:16px;margin-top:2px;">
                    <span>This is a <b>service account with MFA disabled</b> and read-only rights (${rights}). Discovery runs unattended, so it cannot answer an MFA prompt.</span></label>`}
              <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;">
                <button type="button" class="inv-btn" onclick="invTestConnection()" ${(inv.catalog || []).length ? "" : "disabled"}>Test connection</button>
                ${t ? `<span role="status" style="font-size:.74rem;font-weight:700;color:${t.ok === true ? "#10b981" : (t.ok === false ? "#ef4444" : "var(--text-muted)")};">${esc(t.message)}</span>` : ""}
              </div>
              <div class="inv-muted">🔒 Stored encrypted on this appliance. Never shown again, never written to logs or reports.</div>
            </fieldset>
            <div id="inv-f-error" class="inv-warn" style="display:${f.error ? "block" : "none"};">${esc(f.error || "")}</div>
          </div>
          <div style="padding:12px 20px;border-top:1px solid var(--border-color);display:flex;justify-content:flex-end;gap:10px;">
            <button type="button" class="inv-btn" onclick="invCloseModal()">Cancel</button>
            <button type="button" class="inv-btn primary" id="inv-f-save" onclick="invSaveAsset()" ${(inv.catalog || []).length ? "" : "disabled"}>${editing ? "Save changes" : "Save asset"}</button>
          </div></div>`;
        // The form is redrawn after Test connection or a source change: put back the
        // token/password the auditor typed (it lives only in this page, never in the
        // HTML), or Save would go without it.
        const sec = document.getElementById("inv-f-secret");
        if (sec && f.secret) sec.value = f.secret;
        const first = document.getElementById("inv-f-name");
        if (first && !editing && !f.name) first.focus();
    }

    function readForm() {
        const f = inv.form;
        const v = (id) => { const el = document.getElementById(id); return el ? el.value : undefined; };
        if (v("inv-f-name") !== undefined) f.name = v("inv-f-name").trim();
        if (v("inv-f-url") !== undefined) f.url = v("inv-f-url").trim();
        if (v("inv-f-branch") !== undefined) f.branch = v("inv-f-branch").trim();
        if (v("inv-f-host") !== undefined) f.host = v("inv-f-host").trim();
        if (v("inv-f-port") !== undefined) f.port = v("inv-f-port");
        if (v("inv-f-db") !== undefined) f.database = v("inv-f-db").trim();
        if (v("inv-f-user") !== undefined) f.username = v("inv-f-user").trim();
        if (v("inv-f-secret") !== undefined) f.secret = v("inv-f-secret");
        const mfa = document.getElementById("inv-f-mfa");
        if (mfa) f.mfa_disabled = mfa.checked;
        return f;
    }

    function formBody() {
        const f = readForm();
        return {
            session_id: f.scope === "org" ? null : inv.sessionId, scope: f.scope, name: f.name || "", source: f.source,
            url: f.url || null, branch: f.branch || null, host: f.host || null, port: f.port ? Number(f.port) : null,
            database: f.database || null, username: f.username || null, secret: f.secret || null, mfa_disabled: !!f.mfa_disabled,
        };
    }

    window.invFormSet = function (key, value) {
        readForm();
        const f = inv.form;
        if (key === "category") {
            f.category = value;
            const first = sourcesFor(value).find(s => s.enabled);
            f.source = first ? first.code : "";
        } else if (key === "source") {
            f.source = value;
            const s = sourcesFor(f.category).find(x => x.code === value);
            if (s && s.default_port) f.port = s.default_port;
        }
        f.test = null;
        renderModal();
    };

    window.invTestConnection = async function () {
        const body = Object.assign(formBody(), { asset_id: inv.form.id });
        if (!body.name) body.name = "connection test";
        inv.form.test = { ok: null, message: "Connecting…" };
        renderModal();
        try {
            const res = await api("/test-connection", jsonOpts("POST", body));
            const d = res.ok ? await res.json() : { ok: false, message: await readError(res) };
            inv.form.test = { ok: d.ok, message: d.message };
        } catch (e) { inv.form.test = { ok: false, message: String(e) }; }
        renderModal();
    };

    window.invSaveAsset = async function () {
        const body = formBody();
        const f = inv.form;
        const res = f.id ? await api(`/assets/${f.id}`, jsonOpts("PUT", body)) : await api("/assets", jsonOpts("POST", body));
        if (!res.ok) { f.error = await readError(res); renderModal(); return; }
        const scope = f.scope;
        inv.form = null;
        renderModal();
        if (scope === "org") loadAdmin(); else await refresh();
        if (typeof showToast === "function") {
            showToast(scope === "org" ? "Asset saved. Auditors now see it in every PQC session's Real-time Inventory."
                : "Asset saved. Discover it to pull its records.", "success");
        }
    };

    window.invCloseModal = function () { inv.form = null; renderModal(); };
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && inv.form) invCloseModal(); });

    // ── Admin portal: client-wide assets ─────────────────────────────────────
    async function loadAdmin() {
        const root = document.getElementById("inv-admin-root");
        if (!root) return;
        injectStyles();
        await loadCatalog();
        const res = await api("/assets?scope=org");
        if (!res.ok) { root.innerHTML = `<div class="inv-warn">${esc(await readError(res))}</div>`; return; }
        inv.adminAssets = (await res.json()).assets || [];
        root.innerHTML = `<div class="inv-card" style="gap:12px;">
          <div style="display:flex;flex-wrap:wrap;gap:12px;justify-content:space-between;align-items:flex-start;">
            <div><div style="font-size:.95rem;font-weight:800;">Client assets</div>
              <div class="inv-muted" style="max-width:640px;">Assets added here are offered in every PQC session's Real-time Inventory. Auditors can still add assets to a single session; those stay in it. Credentials are read-only service accounts or tokens, stored encrypted.</div></div>
            <button type="button" class="inv-btn primary" onclick="invOpenAddAsset(null,'org')">+ Add asset</button>
          </div>
          ${inv.adminAssets.length ? `<div style="overflow-x:auto;"><table class="inv-table"><thead><tr><th>Asset</th><th>Category · Source</th><th>Credentials</th><th>Last discovery</th><th></th></tr></thead><tbody>
            ${inv.adminAssets.map(a => {
                const d = a.discovery || {};
                const last = d.status === "done" ? `${esc(ago(d.finished_at))} · ${plural(d.records || 0, "record", "records")} · ${d.vulnerable || 0} vulnerable`
                    : (d.status === "failed" ? `<span style="color:#ef4444;">Failed: ${esc(d.error || "")}</span>` : (d.status === "running" ? "Running…" : "Not yet"));
                return `<tr><td><b>${esc(a.name)}</b><div class="inv-mono">${esc(a.location)}</div></td>
                  <td>${esc(a.category_label)}<div class="inv-muted">${esc(a.source_label)}</div></td>
                  <td>${a.has_secret ? `<span style="color:#10b981;font-weight:600;">Stored (encrypted)</span>` : `<span class="inv-muted">None</span>`}${a.username ? `<div class="inv-muted">${esc(a.username)}${a.mfa_disabled ? " · MFA disabled" : ""}</div>` : ""}</td>
                  <td>${last}</td>
                  <td style="white-space:nowrap;"><button type="button" class="inv-link" onclick="invOpenAddAsset(${a.id},'org')">Edit</button>
                    <button type="button" class="inv-danger" onclick="invRemoveOrgAsset(${a.id})">Remove</button></td></tr>`;
            }).join("")}</tbody></table></div>` : `<div class="inv-muted" style="border:1.5px dashed var(--border-color);border-radius:10px;padding:22px;text-align:center;">No client-wide assets yet.</div>`}
        </div>`;
    }
    window.invLoadAdminAssets = loadAdmin;

    window.invRemoveOrgAsset = async function (id) {
        const a = inv.adminAssets.find(x => x.id === id);
        if (!a || !confirm(`Remove the client-wide asset "${a.name}"? Sessions keep what they already discovered from it.`)) return;
        const res = await api(`/assets/${id}`, { method: "DELETE" });
        if (!res.ok) { alert(await readError(res)); return; }
        loadAdmin();
    };
})();
