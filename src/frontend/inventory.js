// ── Real-time inventory (PQC and DPDP) ─────────────────────────────────────────────────
// The evidence card's header gets a toggle: Upload Inventory (the offline upload,
// unchanged) or Real-time Inventory (assets the appliance reads crypto details
// from: On-Demand or Scheduled discovery). Discovered assets are evidence files of
// the session, so one Run Audit Scan reads uploads and assets together.
//
// Locks (the server enforces both; the page says so before you click):
//   - while assets are discovered you can still add assets; Run Audit Scan waits
//   - while the audit runs, adding assets and discovery wait for it
// PQC reads cryptography; DPDP reads where personal data is kept, through a filter set on
// the asset (inventory/dpdp.py). The switch, the assets, the locks and the schedule are one code.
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
    // Which discovery the picked framework has: "PQC", "DPDP", or "" (no switch, upload only).
    function profile() {
        const f = frameworkValue().toUpperCase();
        return f.includes("PQC") ? "PQC" : (f.includes("DPDP") ? "DPDP" : "");
    }
    function hasRealtime() { return !!profile(); }
    function isDpdp() { return profile() === "DPDP"; }
    const fwq = () => `&framework=${encodeURIComponent(frameworkValue())}`;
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
.inv-badge.web{color:#2563eb;background:rgba(37,99,235,.12)}
.inv-badge.net{color:#dc2626;background:rgba(220,38,38,.10)}
.inv-badge.key{color:#b45309;background:rgba(217,119,6,.12)}
.inv-badge.srv{color:#475569;background:rgba(71,85,105,.14)}
.inv-badge.cloud{color:#0284c7;background:rgba(2,132,199,.12)}
.inv-badge.oth{color:#6b7280;background:rgba(107,114,128,.14)}
.inv-badge.app{color:#9333ea;background:rgba(147,51,234,.12)}
.inv-badge.ctr{color:#0891b2;background:rgba(8,145,178,.12)}
.inv-badge.sto{color:#65a30d;background:rgba(101,163,13,.14)}
.inv-badge.end{color:#be185d;background:rgba(190,24,93,.10)}
.inv-badge.hsm{color:#a16207;background:rgba(161,98,7,.14)}
.inv-badge.iot{color:#4d7c0f;background:rgba(77,124,15,.14)}
.inv-mig{font-size:.62rem;font-weight:700;border-radius:999px;padding:2px 8px;border:1px solid var(--border-color)}
.inv-mig.m-started{color:#b45309;border-color:rgba(217,119,6,.4)}
.inv-mig.m-done{color:#059669;border-color:rgba(16,185,129,.45)}
.inv-cbom td,.inv-cbom th{font-size:.68rem;vertical-align:top}
.inv-need{border:1px solid rgba(37,99,235,.35);background:rgba(37,99,235,.06);border-radius:10px;padding:8px 10px;font-size:.74rem;line-height:1.45}
.inv-cats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}
@media (max-width:760px){.inv-cats{grid-template-columns:repeat(2,minmax(0,1fr))}}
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
.inv-ready{display:inline-block;font-size:.62rem;font-weight:800;border-radius:999px;padding:2px 8px;white-space:nowrap}
.inv-ready.r-ready{color:#047857;background:rgba(16,185,129,.14)}
.inv-ready.r-partly{color:#b45309;background:rgba(245,158,11,.16)}
.inv-ready.r-not{color:#b91c1c;background:rgba(239,68,68,.13)}
.inv-ready.r-unknown{color:var(--text-muted);background:rgba(148,163,184,.16)}
.inv-table{width:100%;border-collapse:collapse;font-size:.72rem;table-layout:fixed}
.inv-table td{overflow-wrap:anywhere}
.inv-table .inv-mono{word-break:normal;overflow-wrap:anywhere}
.inv-table th{text-align:left;font-size:.64rem;text-transform:uppercase;color:var(--text-muted);padding:6px 8px;border-bottom:1px solid var(--border-color)}
.inv-table td{padding:6px 8px;border-bottom:1px solid var(--border-color);vertical-align:top;color:var(--text-main)}
.inv-link{border:0;background:transparent;padding:0;color:#2563eb;font-weight:700;cursor:pointer;font-size:inherit;text-decoration:underline}
.inv-danger{border:0;background:transparent;padding:2px 4px;color:#ef4444;font-weight:600;cursor:pointer;font-size:.7rem}
.inv-link:disabled,.inv-danger:disabled{opacity:.4;cursor:not-allowed;text-decoration:none}
.inv-switch.part{background:#93b4f5}
.inv-switch:disabled{opacity:.4;cursor:not-allowed}
#inv-pd-types{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:8px;align-items:start}
.inv-pd-cat{border:1px solid var(--border-color);border-radius:10px;padding:8px 10px}
.inv-pd-row{display:flex;align-items:center;gap:10px}
.inv-pd-open{flex:1;display:flex;align-items:center;gap:8px;border:0;background:transparent;padding:0;cursor:pointer;color:var(--text-main);font-size:.78rem;text-align:left}
.inv-pd-open .inv-muted{margin-left:auto}
.inv-pd-chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.inv-pd-chip{padding:4px 10px;font-size:.72rem;font-weight:600;border-radius:999px;border:1px solid var(--border-color);background:transparent;color:var(--text-muted);cursor:pointer}
.inv-pd-chip.on{border-color:#2563eb;color:#2563eb;background:rgba(37,99,235,.1)}
.inv-pd-bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:4px 12px;font-size:.74rem}
#inv-pd-pick{display:flex;flex-direction:column;gap:8px}
#inv-pd-tags{display:flex;flex-wrap:wrap;gap:6px;max-height:92px;overflow-y:auto}
#inv-pd-tags:empty{display:none}
.inv-pd-tag{display:inline-flex;align-items:center;gap:6px;padding:3px 6px 3px 10px;border-radius:999px;font-size:.72rem;font-weight:600;color:#2563eb;background:rgba(37,99,235,.1)}
.inv-pd-tag.gone{color:#b45309;background:rgba(217,119,6,.12)}
.inv-pd-tag button{border:0;background:transparent;color:inherit;cursor:pointer;font-size:.7rem;padding:2px 4px}
#inv-pd-list{display:flex;flex-direction:column;gap:6px}
#inv-pd-items{max-height:230px;overflow-y:auto;border:1px solid var(--border-color);border-radius:10px}
.inv-pd-item{display:flex;align-items:center;gap:10px;padding:7px 10px;font-size:.76rem;border-bottom:1px solid var(--border-color)}
.inv-pd-item:last-child{border-bottom:0}
.inv-pd-item.on{background:rgba(37,99,235,.06)}
.inv-pd-item .n{flex:1;overflow-wrap:anywhere}
.inv-pd-lock{display:flex;gap:8px;border:1px dashed var(--border-color);border-radius:10px;padding:12px;font-size:.76rem;color:var(--text-muted)}
#inv-pd-more summary{cursor:pointer;font-size:.74rem;font-weight:700;color:var(--text-muted)}
#inv-pd-sum{font-size:.76rem;border-radius:10px;padding:9px 12px;background:rgba(37,99,235,.07)}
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
.inv-fields{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:10px}
.inv-fields .wide,.inv-grid2 .wide{grid-column:1/-1}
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
        if (mode === "realtime" && !hasRealtime()) mode = "upload";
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
    // The asset types offered: every type for PQC (and the admin's client-wide assets), for DPDP
    // the databases and servers personal data is read from.
    async function loadCatalog(scope) {
        const want = scope !== "org" && isDpdp() ? "DPDP" : "PQC";
        if (inv.catalog && inv.catalogFor === want) return inv.catalog;
        inv.catalog = null;
        const res = await api(want === "DPDP" ? "/catalog?framework=DPDP" : "/catalog");
        if (!res.ok) { inv.serverGap = gapMessage(res.status); return null; }
        const d = await res.json();
        inv.serverGap = "";
        inv.catalog = d.categories || [];
        inv.catalogFor = want;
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
        if (!hasRealtime()) { inv.mode = "upload"; render(); return; }
        const prof = profile();
        if (inv.profile !== prof) {             // PQC and DPDP list their own assets and records
            inv.profile = prof;
            inv.assets = [];
            inv.viewAssetId = null;
            inv.records = null;
        }
        if (prof === "DPDP") loadPdMeta();
        try {
            const res = await api(`/assets?session_id=${encodeURIComponent(sid)}${fwq()}`);
            if (sid !== activeSessionId || prof !== profile()) return;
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
            const res = await api(`/status?session_id=${encodeURIComponent(sid)}${fwq()}`);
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
        const pqc = hasRealtime();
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

    // An asset's PQC readiness (src/backend/vapt/pqc_readiness.py): a word, and what is done and left.
    function readyPill(r) {
        if (!r || !r.level) return "";
        const cls = { "Ready": "r-ready", "Partly ready": "r-partly", "Not ready": "r-not" }[r.level] || "r-unknown";
        return `<span class="inv-ready ${cls}" title="${esc(r.line || "")}">PQC: ${esc(r.level)}</span>`;
    }
    function discoveryLine(a) {
        const d = a.discovery || { status: "new" };
        if (d.status === "running") {
            return `<div style="font-size:.72rem;font-weight:600;color:#2563eb;">${esc(d.step || "Starting")} · ${d.progress || 0}%</div>
                    <div class="inv-bar"><div style="width:${Math.max(3, d.progress || 0)}%"></div></div>`;
        }
        if (d.status === "done") {
            return (d.readiness ? `<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;font-size:.7rem;">${readyPill(d.readiness)}<span class="inv-muted">${esc(d.readiness.line || "")}</span></div>` : "")
                + `<div style="font-size:.72rem;color:var(--text-main);"><b style="color:#10b981;">✓ Discovered ${esc(ago(d.finished_at))}</b>
                    · ${isDpdp() ? `${plural(d.records || 0, "place", "places")} with personal data · <span${d.vulnerable ? ' style="color:#ef4444;font-weight:700;"' : ""}>${d.vulnerable || 0} sensitive in clear text</span>`
                        : `${plural(d.records || 0, "record", "records")} · ${d.vulnerable || 0} vulnerable · ${d.weak || 0} weak`}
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
        const discoverable = inv.assets.filter(a => a.reader !== false && !(a.discovery && a.discovery.status === "running"));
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
            ${isDpdp() ? `<span class="inv-muted">Keep personal data at most
              <input type="number" id="inv-pd-years" min="1" max="50" value="${esc((inv.pdMeta || {}).retention_years || 5)}" onchange="invPdRetention(this.value)" ${locked ? "disabled" : ""}
                style="width:56px;padding:3px 6px;font-size:.72rem;border-radius:7px;"> years ·
              <button type="button" class="inv-link" id="inv-pd-types-link" onclick="invPdTypes()">Personal data types</button></span>`
            : `<span class="inv-muted">Client-wide assets come from the Admin portal ·
              <button type="button" class="inv-link" id="inv-import-link" onclick="invOpenImport('session')" ${locked ? "disabled" : ""}>Import from Excel</button> ·
              <button type="button" class="inv-link" id="inv-cbom-link" data-run-lock-exempt="1" onclick="invOpenCbom()">Crypto inventory (CBOM)</button></span>`}
          </div>`;
        if (!inv.assets.length) {
            html += `<div style="border:1.5px dashed var(--border-color);border-radius:10px;padding:22px 14px;text-align:center;" class="inv-muted">
                ${isDpdp() ? "No assets yet. Press <b>+ Add asset</b> to add a database or a server folder, and choose which personal data to look for (Aadhaar, PAN, mobile ...)."
                    : "No assets yet. Press <b>+ Add asset</b> to add any asset: a repository, a database, a firewall or other device, a server, an HSM, a cloud account, or anything else."}</div>`;
        }
        inv.assets.forEach(a => {
            const d = a.discovery || { status: "new" };
            const isRunning = d.status === "running";
            const [badgeCls, badgeTxt] = BADGES[a.category] || BADGES.other;
            const noReader = a.reader === false;
            const failed = d.status === "failed";
            const btnLabel = failed ? (a.can_edit ? "Fix" : "Retry") : (d.status === "done" ? "Refresh" : (isRunning ? "Running…" : "Discover"));
            const btnAction = failed && a.can_edit ? `invOpenAddAsset(${a.id})` : `invDiscover([${a.id}])`;
            // A failed row's button opens the form, so its link runs it again unchanged
            // (the server was down, not the asset wrong).
            const firstLink = failed && a.can_edit
                ? `<button type="button" class="inv-link" style="font-size:.68rem;" onclick="invDiscover([${a.id}])" ${locked || isRunning ? "disabled" : ""}>Retry</button>`
                : (a.scope === "session" ? `<button type="button" class="inv-link" style="font-size:.68rem;" onclick="invOpenAddAsset(${a.id})" ${locked || isRunning ? "disabled" : ""}>Edit</button>` : "");
            html += `<div class="inv-row ${inv.viewAssetId === a.id ? "sel" : ""}">
              <span class="inv-badge ${badgeCls}">${badgeTxt}</span>
              <div style="flex:1;min-width:0;display:flex;flex-direction:column;gap:3px;">
                <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">
                  <span style="font-size:.82rem;font-weight:700;">${esc(a.name)}</span>
                  <span class="inv-pill">${esc(a.source_label)}</span>
                  <span class="inv-pill ${a.scope === "org" ? "org" : ""}">${a.scope === "org" ? "Admin portal" : "This session"}</span>
                  ${isDpdp() ? pdPill(a) : migrationPill(a)}
                </div>
                <span class="inv-mono">${esc(a.location)}</span>
                ${noReader ? `<div class="inv-muted">📋 Kept as inventory · no automatic reader for this type yet: upload its configuration or a scan as evidence (Upload Inventory) and the audit reads it.</div>` : discoveryLine(a)}
              </div>
              <div style="flex:none;width:92px;display:flex;flex-direction:column;align-items:stretch;gap:4px;">
                ${noReader ? "" : `<button type="button" class="inv-btn ${d.status === "new" || d.status === "failed" || d.status === "removed" ? "primary" : ""}" onclick="${btnAction}" ${locked || isRunning ? "disabled" : ""}>${btnLabel}</button>`}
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
                <span class="inv-h">Records pulled from ${esc(r.asset)} · ${plural((r.records || []).length, "record", "records")} ${readyPill(r.readiness)}</span>
                <button type="button" class="inv-link" style="font-size:.74rem;" data-run-lock-exempt="1" onclick="invViewRecords(null)">Hide</button>
              </div>
              <div id="inv-records-scroll" style="overflow-x:auto;max-height:320px;overflow-y:auto;">
                <table class="inv-table"><colgroup>${(isDpdp() ? [18, 34, 25, 23] : [15, 39, 25, 21]).map(w => `<col style="width:${w}%">`).join("")}</colgroup>
                <thead><tr><th>${isDpdp() ? "Kind" : "CBOM type"}</th><th>What was found</th><th>Where</th><th>${isDpdp() ? "Protection" : "Status"}</th></tr></thead><tbody>
                ${(r.records || []).map(x => `<tr><td>${esc(x.type)}</td><td>${esc(x.what)}</td><td class="inv-mono">${esc(x.where)}</td>
                  <td><span class="inv-st ${esc(x.status)}"${x.word ? ' style="white-space:normal;border-radius:8px;"' : ""}>${esc(x.word || STATUS_WORD[x.status] || x.status)}</span>${x.severity && x.severity !== "INFO" ? `<div class="inv-muted" style="font-size:.62rem;">${esc(x.severity)}</div>` : ""}</td></tr>`).join("")}
                </tbody></table>
              </div>
              ${(r.notes || []).length ? `<div class="inv-warn">${(r.notes || []).map(esc).join("<br>")}</div>` : ""}
              ${isDpdp() ? pdControls(r.controls) + `<div class="inv-muted">These come from a sample of each table or file. Only counts, places and masked samples are kept. Run Audit Scan reads them as evidence with your uploaded files; policies, consent and contracts still need uploading.</div>`
                : `<div class="inv-muted">The audit judges these records with the same PQC rules as uploaded files. Discovery only reads; nothing on the asset is changed.</div>`}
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
        if (inv.pollTimer || !inv.sessionId || document.hidden || !hasRealtime() || inv.sessionId !== activeSessionId) return;
        try {
            const res = await api(`/status?session_id=${encodeURIComponent(inv.sessionId)}${fwq()}`);
            if (res.ok && (await res.json()).discovering) refresh();
        } catch (e) { /* the next look tries again */ }
    }, 30000);

    // The Run Audit Scan button waits while assets are being discovered.
    function renderRunGate() {
        const btn = document.getElementById("run-analysis-btn");
        const note = document.getElementById("inv-run-note");
        const running = inv.assets.filter(a => a.discovery && a.discovery.status === "running").length;
        const block = hasRealtime() && inv.discovering && !window._scopeRunLocked;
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
        if (hasRealtime() && inv.discovering) {
            if (typeof showToast === "function") showToast("Asset discovery is still running. Run Audit Scan when it finishes.", "warning");
            return true;
        }
        return false;
    };
    // Called by _setRunLockedInputs (app.js) when an audit starts or ends.
    window.invOnRunLock = function (locked) {
        inv.auditRunning = !!locked;
        if (hasRealtime()) render();
        if (!locked && hasRealtime()) refresh();
    };
    window.invOnFrameworkChange = function () {
        if (!hasRealtime()) inv.mode = "upload";
        render();
        if (hasRealtime()) refresh();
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
            const res = await api(`/records?session_id=${encodeURIComponent(inv.sessionId)}&asset_id=${id}${fwq()}`);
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
            current_framework: frameworkValue(),
        };
        const res = await api("/schedule", jsonOpts("PUT", body));
        if (!res.ok) { alert(await readError(res)); return; }
        inv.schedule = (await res.json()).schedule;
        render();
    };

    // ── Add / edit an asset ──────────────────────────────────────────────────
    // Every type's fields and login come from the catalog (inventory/asset_types.py),
    // so a type added there shows here with no change to this page.
    const BADGES = { source_code: ["git", "GIT"], database: ["db", "DB"], web: ["web", "WEB"], network: ["net", "NET"],
                     crypto: ["key", "KEY"], server: ["srv", "SRV"], cloud: ["cloud", "CLD"], application: ["app", "APP"],
                     container: ["ctr", "K8S"], storage: ["sto", "STO"], endpoint: ["end", "END"], other: ["oth", "ANY"],
                     hsm_pki: ["hsm", "HSM"], iot: ["iot", "IOT"] };
    const DETAIL_KEYS = ["vendor", "model", "version", "protocol", "region", "account", "tenant", "exposure", "migration"];
    function migrationPill(a) {
        const m = (a.details || {}).migration || "Not started";
        const cls = m === "Migrated" ? "m-done" : (m === "In progress" ? "m-started" : "");
        return `<span class="inv-mig ${cls}" title="PQC migration status, set in Edit">Migration: ${esc(m)}</span>`;
    }
    function sourceSpec(code) {
        for (const c of (inv.catalog || [])) {
            const s = (c.sources || []).find(x => x.code === code);
            if (s) return Object.assign({ category: c.code }, s);
        }
        return null;
    }
    function emptyForm(scope) {
        return { id: null, scope: scope || "session", category: "source_code", source: "github", name: "", url: "", branch: "", pd: null,
                 host: "", port: "", database: "", username: "", secret: "", mfa_disabled: false, has_secret: false,
                 path: "", type_label: "", details: {} };
    }

    window.invOpenAddAsset = async function (assetId, scope) {
        inv.imp = null;
        await loadCatalog(scope);
        const pd = scope !== "org" && isDpdp();
        if (pd) await loadPdMeta();
        const list = scope === "org" ? inv.adminAssets : inv.assets;
        const a = assetId ? list.find(x => x.id === assetId) : null;
        inv.form = a ? Object.assign(emptyForm(a.scope), {
            id: a.id, scope: a.scope, category: a.category, source: a.source, name: a.name, url: a.url || "",
            branch: a.branch || "", host: a.host || "", port: a.port || "", database: a.database || "",
            username: a.username || "", mfa_disabled: !!a.mfa_disabled, has_secret: a.has_secret,
            path: a.path || "", type_label: a.type_label || "", details: Object.assign({}, a.details || {}),
        }) : emptyForm(scope);
        if (pd) {
            if (!a) { inv.form.category = "database"; inv.form.source = "postgresql"; }
            inv.form.pd = Object.assign({}, (inv.pdMeta || {}).defaults, (a && a.pd_filter) || {});
            inv.form.pdPicks = (inv.form.pd.include || []).slice();
            inv.form.pdMode = inv.form.pdPicks.length ? "some" : "all";
        }
        inv.form.test = null;
        renderModal();
        if (pd && a) { readForm(); inv.form.savedSig = pdSig(inv.form); pdDraw(); }
    };

    function sourcesFor(category) {
        const c = (inv.catalog || []).find(x => x.code === category);
        return c ? c.sources : [];
    }

    function renderModal() {
        let back = document.getElementById("inv-modal-back");
        if (!inv.form && !inv.imp && !inv.cbom) { if (back) back.remove(); return; }
        if (!back) {
            back = document.createElement("div");
            back.id = "inv-modal-back";
            back.className = "inv-modal-back";
            back.addEventListener("click", (e) => { if (e.target === back) invCloseModal(); else pdClick(e); });
            // A changed address or login needs its own test; the search box filters as it is typed in.
            back.addEventListener("input", () => { if (inv.form && inv.form.pd) { readForm(); pdDraw(); } });
            document.body.appendChild(back);
        }
        if (inv.imp) { renderImport(back); return; }
        if (inv.cbom) { renderCbom(back); return; }
        const f = inv.form;
        const src = sourceSpec(f.source) || { fields: [], login: "password" };
        const editing = !!f.id;
        const t = f.test;
        const reader = src.reader !== false;
        const val = (k) => k in f ? f[k] : ((f.details || {})[k] || "");
        const fieldHtml = (fd) => {
            const k = fd.key;
            const wide = k === "url" || k === "type_label" ? " wide" : "";
            const v = k === "port" ? (f.port || src.default_port || "") : val(k);
            if (fd.options) {
                return `<label><span>${esc(fd.label)}</span><select id="inv-f-${k}" data-key="${k}" style="padding:7px 8px;font-size:.78rem;border-radius:8px;">
                    ${fd.options.map(o => `<option value="${esc(o)}" ${o === v ? "selected" : ""}>${esc(o || "Not known")}</option>`).join("")}</select></label>`;
            }
            return `<label class="${wide.trim()}"><span>${esc(fd.label)}${fd.required ? ' <b style="color:#ef4444;">*</b>' : ""}</span>
                <input type="text" id="inv-f-${k}" data-key="${k}" value="${esc(v)}" placeholder="${esc(fd.placeholder || "")}" ${k === "port" ? 'inputmode="numeric"' : ""} ${k === "url" ? 'inputmode="url"' : ""}></label>`;
        };
        const mfaBox = !!src.mfa;
        back.innerHTML = `<div class="inv-modal" role="dialog" aria-modal="true" aria-labelledby="inv-modal-title" style="max-width:760px;">
          <div style="padding:16px 20px 12px;border-bottom:1px solid var(--border-color);display:flex;justify-content:space-between;gap:12px;">
            <div><h2 id="inv-modal-title" style="margin:0;font-size:1.02rem;font-weight:800;">${editing ? "Edit asset" : "Add asset"}</h2>
              <p class="inv-muted" style="margin:4px 0 0;">${f.scope === "org" ? "A client-wide asset: offered in every PQC session." : "Added to this session only. A client admin adds assets for every session in the Admin portal."}</p>
              ${editing || f.pd ? "" : `<p class="inv-muted" style="margin:4px 0 0;">Many assets? <button type="button" class="inv-link" id="inv-open-import" onclick="invOpenImport('${f.scope}')">Import from Excel</button></p>`}</div>
            <button type="button" onclick="invCloseModal()" aria-label="Close" style="border:0;background:transparent;font-size:1.1rem;cursor:pointer;color:var(--text-main);">✕</button>
          </div>
          <div style="padding:14px 20px;display:flex;flex-direction:column;gap:14px;">
            ${(inv.catalog || []).length ? "" : `<div class="inv-warn" id="inv-catalog-error">⚠ ${esc(inv.serverGap || gapMessage(0))}</div>`}
            <fieldset><legend>1 · Asset category</legend>
              <div class="inv-cats">
                ${(inv.catalog || []).map(c => `<button type="button" class="inv-cat ${f.category === c.code ? "on" : ""}" data-cat="${c.code}" onclick="invFormSet('category','${c.code}')" ${editing ? "disabled" : ""}>
                    <span style="display:block;font-size:.8rem;font-weight:700;">${esc(c.label)}</span>
                    <span class="inv-muted" style="font-size:.64rem;">${esc(c.cbom_field || "")}</span></button>`).join("")}
              </div></fieldset>
            <fieldset><legend>2 · Asset type</legend>
              <div style="display:flex;flex-wrap:wrap;gap:8px;">
                ${sourcesFor(f.category).map(s => `<button type="button" class="inv-src ${f.source === s.code ? "on" : ""}" data-src="${s.code}" onclick="invFormSet('source','${s.code}')" ${s.enabled && !editing ? "" : "disabled"}>${esc(s.label)}${s.reader ? " ⚡" : ""}</button>`).join("")}
              </div>
              <div class="inv-muted">${f.pd ? "Personal data is read from these with a read-only login. For anything else, upload an export (Excel, CSV, PDF ...) as evidence."
                : `⚡ = read automatically: anything with an address is read from the network without a login (the TLS, SSH and IPSec it offers); a login, where the type takes one, reads more. A type without ⚡ is kept as inventory: upload its configuration or an export as evidence. Not listed? Pick the "Other …" type and say what it is.`}</div></fieldset>
            <fieldset><legend>3 · Asset path</legend>
              <div class="inv-fields">
                <label class="wide"><span>Asset name <b style="color:#ef4444;">*</b></span><input type="text" id="inv-f-name" maxlength="120" value="${esc(f.name)}" placeholder="e.g. ${f.category === "source_code" ? "payments-api" : (f.category === "network" ? "dc-perimeter-fw" : "core-banking-db")}"></label>
                ${(src.fields || []).map(fieldHtml).join("")}
              </div>
            </fieldset>
            <fieldset><legend>4 · Asset login credentials</legend>
              <div class="inv-need" id="inv-f-need"><b>What this needs:</b> ${esc(src.need || "")}
                ${!reader ? `<div style="margin-top:4px;color:#b45309;">No automatic reader for this type yet: the login is optional and, if given, stored encrypted for when one exists.</div>`
                  : (src.network ? `<div id="inv-f-netnote" style="margin-top:4px;color:#047857;">⚡ No login is needed to start: what its address offers (TLS, SSH, IPSec) is read from the network.${src.secret_label ? (src.login_reads ? " A login reads more." : " A login is stored encrypted, for when this type's own reader comes.") : ""}</div>` : "")}</div>
              ${src.secret_label ? `<div class="inv-grid2">
                ${src.user_label ? `<label>${esc(src.user_label)}<input type="text" id="inv-f-user" value="${esc(f.username)}" autocomplete="off" placeholder="${f.pd ? "svc_dpdp_audit" : "svc_pqc_audit"}"></label>` : ""}
                <label class="${src.user_label ? "" : "wide"}">${esc(src.secret_label || "Password")}${f.has_secret ? " (stored; blank keeps it)" : ""}
                  ${src.secret_label && /private key|JSON key/i.test(src.secret_label)
                    ? `<textarea id="inv-f-secret" rows="2" autocomplete="off" spellcheck="false" style="font-family:monospace;font-size:.72rem;-webkit-text-security:disc;" placeholder="${f.has_secret ? "••••••••" : ""}"></textarea>`
                    : `<input type="password" id="inv-f-secret" autocomplete="new-password" placeholder="${f.has_secret ? "••••••••" : (src.login === "token" ? "blank for a public repository" : (src.network ? "optional" : ""))}">`}</label></div>` : ""}
              ${mfaBox ? `<label style="flex-direction:row;align-items:flex-start;gap:10px;font-weight:500;color:var(--text-main);cursor:pointer;">
                    <input type="checkbox" id="inv-f-mfa" ${f.mfa_disabled ? "checked" : ""} style="width:16px;height:16px;margin-top:2px;">
                    <span>This is a <b>service account with MFA disabled</b> and read-only rights. Discovery runs unattended, so it cannot answer an MFA prompt.</span></label>` : ""}
              <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;">
                <button type="button" class="inv-btn" id="inv-f-test" onclick="invTestConnection()" ${(inv.catalog || []).length && reader ? "" : "disabled"} title="${reader ? "" : "No automatic reader for this type yet"}">Test connection</button>
                ${t ? `<span role="status" id="inv-f-test-msg" style="font-size:.74rem;font-weight:700;color:${t.ok === true ? (t.warn ? "#d97706" : "#10b981") : (t.ok === false ? "#ef4444" : "var(--text-muted)")};">${esc(t.message)}</span>` : ""}
              </div>
              ${testSteps(t)}
              <div class="inv-muted">🔒 Stored encrypted on this appliance. Never shown again, never written to logs or reports.</div>
            </fieldset>
            ${f.pd ? pdFields(f) : ""}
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
        if (f.pd) pdDraw();
    }

    function readForm() {
        const f = inv.form;
        const v = (id) => { const el = document.getElementById(id); return el ? el.value : undefined; };
        if (v("inv-f-name") !== undefined) f.name = v("inv-f-name").trim();
        document.querySelectorAll("#inv-modal-back input[data-key], #inv-modal-back select[data-key]").forEach(el => {
            const k = el.dataset.key;
            if (DETAIL_KEYS.includes(k)) { f.details = f.details || {}; f.details[k] = el.value.trim(); }
            else f[k] = k === "port" ? el.value : el.value.trim();
        });
        if (v("inv-f-user") !== undefined) f.username = v("inv-f-user").trim();
        if (v("inv-f-secret") !== undefined) f.secret = v("inv-f-secret");
        const mfa = document.getElementById("inv-f-mfa");
        if (mfa) f.mfa_disabled = mfa.checked;
        if (f.pd && document.getElementById("inv-pd-box")) readPd(f);
        return f;
    }

    function formBody() {
        const f = readForm();
        return {
            session_id: f.scope === "org" ? null : inv.sessionId, scope: f.scope, name: f.name || "", source: f.source,
            url: f.url || null, branch: f.branch || null, host: f.host || null, port: f.port ? Number(f.port) : null,
            database: f.database || null, username: f.username || null, secret: f.secret || null, mfa_disabled: !!f.mfa_disabled,
            path: f.path || null, type_label: f.type_label || null, details: f.details || {},
            framework: f.pd ? "DPDP" : null, pd_filter: f.pd ? pdOut(f) : null,
        };
    }

    window.invFormSet = function (key, value) {
        readForm();
        const f = inv.form;
        if (key === "category") {
            f.category = value;
            const first = sourcesFor(value).find(s => s.enabled);
            f.source = first ? first.code : "";
            f.port = first && first.default_port ? first.default_port : "";
        } else if (key === "source") {
            f.source = value;
            const s = sourcesFor(f.category).find(x => x.code === value);
            f.port = s && s.default_port ? s.default_port : "";
        }
        f.test = null;
        f.pdList = null;
        if (f.pd) { f.pdPicks = []; f.pdMode = "all"; f.pdFind = ""; f.pd.exclude = []; }
        renderModal();
    };

    // Where a test failed and what to correct: each step passed (✓), the one that failed (✕), the rest not reached.
    function testSteps(t) {
        if (!t || !t.steps || !t.steps.length) return "";
        const mark = { ok: ["✓", "#10b981"], fail: ["✕", "#ef4444"], warn: ["!", "#d97706"], skip: ["·", "var(--text-muted)"], none: ["–", "var(--text-muted)"] };
        const row = s => { const [m, c] = mark[s.state] || mark.skip;
            const why = s.state === "skip" ? " <span style='font-weight:400'>(not reached)</span>" : (s.state === "none" ? " <span style='font-weight:400'>(no login given)</span>" : "");
            return `<span id="inv-f-step-${esc(s.key)}" style="color:${c};font-weight:${s.state === "fail" ? 800 : 600};white-space:nowrap;">${m} ${esc(s.label)}${why}</span>`; };
        return `<div id="inv-f-steps" style="display:flex;flex-wrap:wrap;gap:4px 14px;font-size:.7rem;margin-top:6px;">${t.steps.map(row).join("")}</div>`
            + (t.ok === false && t.fix ? `<div id="inv-f-fix" class="inv-warn" style="margin-top:6px;font-size:.72rem;"><b>What to correct:</b> ${esc(t.fix)}</div>` : "");
    }

    window.invTestConnection = async function () {
        const body = Object.assign(formBody(), { asset_id: inv.form.id });
        if (!body.name) body.name = "connection test";
        const f = inv.form;
        f.testSig = f.pd ? pdSig(f) : "";
        inv.form.test = { ok: null, message: "Connecting…" };
        renderModal();
        try {
            const res = await api("/test-connection", jsonOpts("POST", body));
            const d = res.ok ? await res.json() : { ok: false, message: await readError(res) };
            inv.form.test = { ok: d.ok, message: d.message, step: d.step, fix: d.fix, steps: d.steps, warn: !!d.warn };
        } catch (e) { inv.form.test = { ok: false, message: String(e) }; }
        renderModal();
        if (f.pd && inv.form === f && pdTested(f)) {
            document.getElementById("inv-pd-box").scrollIntoView({ block: "start", behavior: "smooth" });
            pdLoadList(f);
        }
    };

    window.invSaveAsset = async function () {
        const body = formBody();
        const f = inv.form;
        const why = f.pd ? pdBlock(f) : "";
        if (why) { f.error = why; renderModal(); return; }
        const res = f.id ? await api(`/assets/${f.id}`, jsonOpts("PUT", body)) : await api("/assets", jsonOpts("POST", body));
        if (!res.ok) { f.error = await readError(res); renderModal(); return; }
        const scope = f.scope;
        inv.form = null;
        renderModal();
        if (scope === "org") loadAdmin(); else await refresh();
        if (typeof showToast === "function") {
            showToast(scope === "org" ? "Asset saved. Auditors now see it in every PQC session's Real-time Inventory."
                : (isDpdp() ? "Asset saved. Press Discover to look for personal data in it." : "Asset saved. Discover it to pull its records."), "success");
        }
    };

    window.invCloseModal = function () { inv.form = null; inv.imp = null; inv.cbom = null; renderModal(); };
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && (inv.form || inv.imp || inv.cbom)) invCloseModal(); });

    // ── DPDP: which personal data, where, how much ────────────────────────────
    async function loadPdMeta() {
        if (inv.pdMeta) return inv.pdMeta;
        try {
            const res = await authFetch(`${API_BASE}/privacy/discovery/kinds`);
            if (res.ok) { inv.pdMeta = await res.json(); if (isDpdp()) render(); }
        } catch (e) { /* the form says the list is missing */ }
        return inv.pdMeta;
    }
    function pdLabels(keys) {
        const by = {};
        ((inv.pdMeta || {}).types || []).forEach(t => { by[t.key] = t.label; });
        return (keys || []).map(k => by[k] || k);
    }
    function pdPill(a) {
        const all = ((inv.pdMeta || {}).types || []).length;
        const names = a.pd_filter ? pdLabels(a.pd_filter.types) : [];
        const txt = !names.length || (all && names.length >= all) ? "all personal data"
            : (names.length <= 3 ? names.join(", ") : `${names.slice(0, 2).join(", ")} +${names.length - 2} more`);
        const inc = (a.pd_filter || {}).include || [];
        return `<span class="inv-pill inv-pd-pill" title="${esc(names.join(", ") + (inc.length ? " | in: " + inc.join(", ") : ""))}">Looks for: ${esc(txt)}${inc.length ? ` · in ${esc(inc.length === 1 ? inc[0] : `${inc.length} selected`)}` : ""}</span>`;
    }
    const PD_STATE = { "Not met": "VULNERABLE", "Partly met": "WEAK", "Needs review": "WEAK", "Met": "SAFE" };
    function pdControls(list) {
        if (!list || !list.length) return "";
        return `<div id="inv-pd-controls" style="display:flex;flex-direction:column;gap:5px;"><span class="inv-h">What this tells about the DPDP controls</span>
            ${list.map(c => `<div style="font-size:.72rem;"><span class="inv-st ${PD_STATE[c.state] || "INFO"}">${esc(c.state)}</span> <b>${esc(c.control)} ${esc(c.title)}</b> <span class="inv-muted">${esc(c.summary)}</span></div>`).join("")}</div>`;
    }
    // The filter opens once Test connection has passed: the test signs in and the list of
    // table names is read, no record. inv.form holds all of it (pd.types, pdMode, pdPicks);
    // only the "More options" boxes are read back from the page (readPd).
    const PD_SHOWN = 200;
    const pdSwitch = (state, attrs, label) => `<button type="button" role="switch" class="inv-switch ${state === "off" ? "" : "on"} ${state === "part" ? "part" : ""}" aria-checked="${state === "part" ? "mixed" : state === "on"}" aria-label="${esc(label)}" ${attrs}><span></span></button>`;
    const pdUnit = (f) => f.source === "linux_server" ? ["folder", "folders"] : (f.source === "mongodb" ? ["collection", "collections"] : ["table", "tables"]);
    const pdItems = (f) => (f.pdList && f.pdList.items) || [];
    function pdCats() {
        const cats = {};
        ((inv.pdMeta || {}).types || []).forEach(t => { (cats[t.category || "Other"] = cats[t.category || "Other"] || []).push(t); });
        return Object.entries(cats);
    }
    // As the scan matches a name (privacy/discovery/sources.py, Filter.wanted).
    function pdHit(name, pattern) {
        const n = name.toLowerCase(), p = pattern.toLowerCase();
        if (n === p) return true;
        const re = new RegExp("^" + p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
        return re.test(n) || re.test(n.split(".").pop()) || n.startsWith(p.replace(/[/*]+$/, "") + "/") || (p.endsWith("/*") && n === p.slice(0, -2));
    }
    function pdWanted(f) {
        const leave = f.pd.exclude || [];
        return pdItems(f).filter(i => (f.pdMode === "all" || f.pdPicks.some(p => pdHit(i.name, p))) && !leave.some(p => pdHit(i.name, p)));
    }
    // What the connection is: change any of it and the test no longer speaks for it.
    function pdSig(f) {
        return JSON.stringify([f.source, f.host, String(f.port || ""), f.database, f.username, f.path, f.url, f.secret || "", f.details || {}].map(x => x || ""));
    }
    const pdTested = (f) => !!(f.test && f.test.ok === true && f.testSig === pdSig(f));
    // Why it cannot be saved yet, or "". An asset already saved keeps its filter while its connection is unchanged.
    function pdBlock(f) {
        if (!pdTested(f)) return f.id && f.savedSig === pdSig(f) ? "" : "Test the connection first: the filter opens when it passes.";
        if (((inv.pdMeta || {}).types || []).length && !(f.pd.types || []).length) return "Turn on at least one kind of personal data.";
        const [one, many] = pdUnit(f);
        if (f.pdMode === "some" && !f.pdPicks.length) return `Pick at least one ${one}, or choose All ${many}.`;
        if (f.pdList && f.pdList.items && f.pdList.items.length && !pdWanted(f).length) return `Your choice leaves no ${one} to read.`;
        return "";
    }
    function pdSummary(f) {
        const why = pdBlock(f);
        if (why) return `<span style="color:#d97706;">${esc(why)}</span>`;
        const [one, many] = pdUnit(f), all = pdItems(f).length, n = (f.pd.types || []).length;
        const where = !all ? (f.pdMode === "all" ? `all ${many}` : `the ${many} you named`)
            : `${pdWanted(f).length.toLocaleString()} of ${plural(all.toLocaleString(), one, many).replace(/^1 .*/, `1 ${one}`)}`;
        return `Will look for <b>${plural(n, "data type", "data types")}</b> in <b>${esc(where)}</b>. Nothing is read until you save and discover.`;
    }
    function pdTypesHtml(f) {
        const on = new Set(f.pd.types || []);
        return pdCats().map(([c, ts]) => {
            const n = ts.filter(t => on.has(t.key)).length, open = (f.pdOpen || []).includes(c);
            return `<div class="inv-pd-cat" data-cat="${esc(c)}"><div class="inv-pd-row">
                ${pdSwitch(!n ? "off" : (n === ts.length ? "on" : "part"), `data-pd="cat" data-v="${esc(c)}"`, `${c}: all on or off`)}
                <button type="button" class="inv-pd-open" data-pd="open" data-v="${esc(c)}" aria-expanded="${open}"><b>${esc(c)}</b><span class="inv-muted">${n} of ${ts.length} on</span><span aria-hidden="true">${open ? "▴" : "▾"}</span></button></div>
                ${open ? `<div class="inv-pd-chips">${ts.map(t => `<button type="button" class="inv-pd-chip ${on.has(t.key) ? "on" : ""}" data-pd="type" data-v="${esc(t.key)}" aria-pressed="${on.has(t.key)}">${on.has(t.key) ? "✓ " : ""}${esc(t.label)}</button>`).join("")}</div>` : ""}</div>`;
        }).join("");
    }
    function pdTagsHtml(f) {
        const items = pdItems(f);
        return f.pdPicks.map(p => {
            const gone = items.length && !items.some(i => pdHit(i.name, p));
            return `<span class="inv-pd-tag ${gone ? "gone" : ""}" title="${gone ? "Not found in this asset" : ""}">${esc(p)}${gone ? " (not found)" : ""}<button type="button" data-pd="drop" data-v="${esc(p)}" aria-label="Remove ${esc(p)}">✕</button></span>`;
        }).join("");
    }
    function pdMatches(f) {
        const q = (f.pdFind || "").trim().toLowerCase();
        return pdItems(f).filter(i => !q || (/[*?]/.test(q) ? pdHit(i.name, q) : i.name.toLowerCase().includes(q)));
    }
    function pdListHtml(f) {
        const l = f.pdList, [one, many] = pdUnit(f);
        if (!l || l.loading) return `<div class="inv-muted">Reading the list of ${many}…</div>`;
        if (l.error) return `<div class="inv-warn">${esc(l.error)} <button type="button" class="inv-link" data-pd="relist">Try again</button></div>`;
        const got = pdMatches(f), q = (f.pdFind || "").trim();
        const free = got.filter(i => i.readable !== false && !f.pdPicks.some(p => pdHit(i.name, p))).length;
        return `<div class="inv-pd-bar"><span class="inv-muted">${got.length > PD_SHOWN ? `First ${PD_SHOWN} of ${got.length.toLocaleString()} shown: type to narrow` : plural(got.length, one, many)}${l.total > l.items.length ? ` (the first ${l.items.length.toLocaleString()} of ${l.total.toLocaleString()} are listed)` : ""}</span>
              ${q && free ? `<button type="button" class="inv-link" data-pd="found">Turn on ${free === 1 ? "this 1" : `these ${free.toLocaleString()}`}</button>` : ""}
              ${f.pdPicks.length ? `<button type="button" class="inv-link" data-pd="clear">Clear all</button>` : ""}</div>
            <div id="inv-pd-items">${got.slice(0, PD_SHOWN).map(i => {
                const on = f.pdPicks.some(p => pdHit(i.name, p)), no = i.readable === false;
                const rows = i.rows === null || i.rows === undefined ? "" : (f.source === "linux_server" ? plural(Number(i.rows).toLocaleString(), "file", "files").replace(/^1 .*/, "1 file") : `about ${Number(i.rows).toLocaleString()} rows`);
                return `<div class="inv-pd-item ${on ? "on" : ""}">${pdSwitch(on ? "on" : "off", `data-pd="item" data-v="${esc(i.name)}" ${no && !on ? "disabled" : ""}`, i.name)}<span class="n">${esc(i.name)}</span><span class="inv-muted">${no ? "this login may not read it" : rows}</span></div>`;
            }).join("") || `<div class="inv-muted" style="padding:8px;">${q ? "Nothing matches." : "Nothing found."}</div>`}</div>`;
    }
    function pdFields(f) {
        const [one, many] = pdUnit(f), files = f.source === "linux_server", types = (inv.pdMeta || {}).types || [];
        const txt = (id, label, v, ph) => `<label>${label}<input type="text" id="${id}" value="${esc(v)}" placeholder="${esc(ph)}"></label>`;
        return `<fieldset id="inv-pd-locked"><legend>5 · What to look for</legend>
              <div class="inv-pd-lock">🔒 <span>${f.id ? `<b>Test the connection</b> to change what it looks for. Now: ${esc(pdLabels(f.pd.types).join(", ") || "all personal data")}, in ${f.pdMode === "all" ? `all ${many}` : esc(f.pdPicks.join(", "))}.`
                : `<b>Test the connection first.</b> When it passes, choose the data and the ${many} here. The test reads only the names of the ${many}, no records.`}</span></div></fieldset>
            <fieldset id="inv-pd-box"><legend>5 · What to look for</legend>
              ${types.length ? "" : `<div class="inv-warn">The list of personal data types could not be loaded. Close this and try again.</div>`}
              <div class="inv-pd-bar"><span class="inv-h">Personal data</span>
                <span><button type="button" class="inv-link" id="inv-pd-all" data-pd="types-all">All on</button> · <button type="button" class="inv-link" id="inv-pd-none" data-pd="types-none">All off</button></span></div>
              <div id="inv-pd-types"></div>
              <div class="inv-h" style="margin-top:6px;">Where to look</div>
              <div class="inv-seg" id="inv-pd-mode">
                <button type="button" data-pd="mode" data-v="all">All ${many}</button><button type="button" data-pd="mode" data-v="some">Only selected ${many}</button></div>
              <div id="inv-pd-pick"><div id="inv-pd-tags"></div>
                <input type="text" id="inv-pd-find" aria-label="Search ${many}" value="${esc(f.pdFind || "")}" placeholder="Search ${many}, e.g. ${files ? "kyc" : "cust"}" autocomplete="off">
                <div id="inv-pd-list"></div></div>
              <details id="inv-pd-more" ${f.pdMore ? "open" : ""}><summary>More options</summary>
                <div class="inv-grid2" style="margin-top:8px;">${txt("inv-pd-exclude", `Leave out these ${many}`, (f.pd.exclude || []).join(", "), files ? "e.g. archive/*" : "e.g. *_log")}
                ${txt("inv-pd-rows", files ? "Rows read per file (sample)" : `Rows read per ${one} (sample)`, f.pd.sample_rows || 1000, "1000")}
                ${files ? txt("inv-pd-files", "Most files to read", f.pd.max_files || 2000, "2000") : ""}</div>
                ${files ? `<label style="flex-direction:row;align-items:center;gap:6px;font-weight:500;color:var(--text-main);margin-top:8px;"><input type="checkbox" id="inv-pd-ocr" ${f.pd.ocr ? "checked" : ""}><span>Read images too (slow)</span></label>` : ""}</details>
              <div id="inv-pd-sum" role="status"></div>
            </fieldset>`;
    }
    // Draws the parts that change, so the search box keeps its cursor and the lists their place.
    function pdDraw() {
        const f = inv.form, box = document.getElementById("inv-pd-box");
        if (!f || !f.pd || !box) return;
        const open = pdTested(f), $ = (id) => document.getElementById(id);
        box.style.display = open ? "" : "none";
        $("inv-pd-locked").style.display = open ? "none" : "";
        if (open) {
            const top = $("inv-pd-items") ? $("inv-pd-items").scrollTop : 0;
            $("inv-pd-types").innerHTML = pdTypesHtml(f);
            document.querySelectorAll("#inv-pd-mode button").forEach(b => { b.classList.toggle("on", b.dataset.v === f.pdMode); b.setAttribute("aria-pressed", b.dataset.v === f.pdMode); });
            $("inv-pd-pick").style.display = f.pdMode === "some" ? "" : "none";
            $("inv-pd-tags").innerHTML = pdTagsHtml(f);
            $("inv-pd-list").innerHTML = pdListHtml(f);
            if ($("inv-pd-items")) $("inv-pd-items").scrollTop = top;
            $("inv-pd-sum").innerHTML = pdSummary(f);
        }
        const save = $("inv-f-save"), why = pdBlock(f);
        if (save) { save.disabled = !!why || !(inv.catalog || []).length; save.title = why; }
        const msg = $("inv-f-test-msg");
        if (msg && f.test && f.test.ok === true) msg.style.opacity = open ? "1" : ".4";
    }
    function pdClick(e) {
        const b = e.target.closest("[data-pd]"), f = inv.form;
        if (!b || !f || !f.pd) return;
        const what = b.dataset.pd, v = b.dataset.v;
        const all = ((inv.pdMeta || {}).types || []).map(t => t.key), on = new Set(f.pd.types || []);
        const keep = (set) => { f.pd.types = all.filter(k => set.has(k)); };
        readForm();
        if (what === "types-all") keep(new Set(all));
        else if (what === "types-none") keep(new Set());
        else if (what === "type") { on.has(v) ? on.delete(v) : on.add(v); keep(on); }
        else if (what === "cat") {
            const keys = (pdCats().find(([c]) => c === v) || [v, []])[1].map(t => t.key), full = keys.every(k => on.has(k));
            keys.forEach(k => full ? on.delete(k) : on.add(k)); keep(on);
        } else if (what === "open") f.pdOpen = (f.pdOpen || []).includes(v) ? f.pdOpen.filter(c => c !== v) : (f.pdOpen || []).concat(v);
        else if (what === "mode") f.pdMode = v;
        else if (what === "drop") f.pdPicks = f.pdPicks.filter(p => p !== v);
        else if (what === "clear") f.pdPicks = [];
        else if (what === "item") {
            // Turned on by a pattern (kyc_*)? Turning one off keeps the pattern's other matches, by name.
            const by = f.pdPicks.filter(p => pdHit(v, p));
            if (!by.length) f.pdPicks = f.pdPicks.concat(v);
            else {
                const rest = pdItems(f).map(i => i.name).filter(n => n !== v && by.some(p => pdHit(n, p)));
                f.pdPicks = f.pdPicks.filter(p => !by.includes(p));
                rest.forEach(n => { if (!f.pdPicks.some(p => pdHit(n, p))) f.pdPicks.push(n); });
            }
        } else if (what === "found") {
            const q = (f.pdFind || "").trim();
            if (/[*?]/.test(q)) f.pdPicks = f.pdPicks.concat(q);
            else pdMatches(f).forEach(i => { if (i.readable !== false && !f.pdPicks.some(p => pdHit(i.name, p))) f.pdPicks.push(i.name); });
        } else if (what === "relist") { pdLoadList(f); return; }
        const id = `[data-pd="${what}"]` + (v === undefined ? "" : `[data-v="${CSS.escape(v)}"]`);
        pdDraw();
        const again = document.querySelector("#inv-pd-box " + id);
        if (again) again.focus({ preventScroll: true });
    }
    function readPd(f) {
        const el = (id) => document.getElementById(id);
        f.pd = Object.assign({}, f.pd, { exclude: el("inv-pd-exclude").value.split(",").map(x => x.trim()).filter(Boolean),
            sample_rows: el("inv-pd-rows").value.trim() || 1000 });
        f.pdFind = el("inv-pd-find").value;
        f.pdMore = el("inv-pd-more").open;
        if (el("inv-pd-files")) f.pd.max_files = el("inv-pd-files").value.trim() || 2000;
        if (el("inv-pd-ocr")) f.pd.ocr = el("inv-pd-ocr").checked;
    }
    // What is sent: "all" reads every table (the server's own ceiling is 5,000), not the first 500.
    function pdOut(f) {
        return Object.assign({}, f.pd, { include: f.pdMode === "some" ? f.pdPicks : [], max_tables: 5000 });
    }
    async function pdLoadList(f) {
        const body = Object.assign(formBody(), { asset_id: f.id });
        const sig = f.testSig;
        if (!body.name) body.name = "list";
        f.pdList = { loading: true, items: [], total: 0 };
        pdDraw();
        let got;
        try {
            const res = await api("/personal-data/containers", jsonOpts("POST", body));
            if (res.ok) { const d = await res.json(); got = { items: d.items || [], total: d.total || 0 }; }
            else got = { error: await readError(res) };
        } catch (e) { got = { error: "The server did not answer." }; }
        if (inv.form !== f || f.testSig !== sig) return;
        f.pdList = got;
        pdDraw();
    }
    window.invPdRetention = async function (v) {
        const years = Math.max(1, Math.min(50, Number(v) || 5));
        const res = await authFetch(`${API_BASE}/privacy/discovery/settings`, jsonOpts("PUT", { retention_years: years }));
        if (!res.ok) { alert(await readError(res)); return; }
        if (inv.pdMeta) inv.pdMeta.retention_years = years;
        if (typeof showToast === "function") showToast(`Saved: ${years} years. Discover again to apply it.`, "success");
    };
    window.invPdTypes = function () {
        if (typeof pvOpenDataTypes === "function") pvOpenDataTypes(() => { inv.pdMeta = null; loadPdMeta(); });
    };

    // ── Crypto inventory (CBOM) ──────────────────────────────────────────────
    // One row per algorithm per asset, from the last Run Audit Scan (vapt/pqc_cbom.py);
    // the same rows download as a CycloneDX 1.6 CBOM or as CSV.
    window.invOpenCbom = async function () {
        if (!inv.sessionId) return;
        inv.cbom = { loading: true, rows: [], columns: [], filter: "" };
        renderModal();
        try {
            const res = await api(`/cbom?session_id=${encodeURIComponent(inv.sessionId)}&format=table`);
            if (!res.ok) { inv.cbom = { error: await readError(res), rows: [], columns: [] }; renderModal(); return; }
            const d = await res.json();
            inv.cbom = { rows: d.rows || [], columns: d.columns || [], assets: d.assets || 0, filter: "" };
        } catch (e) {
            inv.cbom = { error: "The server did not answer. Try again in a moment.", rows: [], columns: [] };
        }
        renderModal();
    };

    window.invCbomFilter = function (v) {
        if (!inv.cbom) return;
        inv.cbom.filter = v;
        renderModal();
        const box = document.getElementById("inv-cbom-filter");
        if (box) { box.focus(); box.setSelectionRange(v.length, v.length); }
    };

    window.invCbomDownload = async function (fmt) {
        const res = await api(`/cbom?session_id=${encodeURIComponent(inv.sessionId)}&format=${fmt}`);
        if (!res.ok) { alert(await readError(res)); return; }
        const blob = await res.blob();
        const cd = res.headers.get("Content-Disposition") || "";
        const m = cd.match(/filename="([^"]+)"/);
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = m ? m[1] : (fmt === "csv" ? "cbom.csv" : "cbom.cdx.json");
        document.body.appendChild(a);
        a.click();
        setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    };

    const QUANTUM_CLS = { "Vulnerable": "VULNERABLE", "Weak (classically broken)": "WEAK", "Not vulnerable": "SAFE", "Unknown": "INFO" };
    function renderCbom(back) {
        const c = inv.cbom;
        const q = (c.filter || "").toLowerCase();
        const rows = q ? c.rows.filter(r => Object.values(r).some(v => String(v).toLowerCase().includes(q))) : c.rows;
        const shown = rows.slice(0, 500);
        const count = (w) => c.rows.filter(r => r.quantum === w).length;
        let body;
        if (c.loading) body = `<div class="inv-muted">Reading the session's findings…</div>`;
        else if (c.error) body = `<div class="inv-warn">⚠ ${esc(c.error)}</div>`;
        else if (!c.rows.length) body = `<div class="inv-muted" id="inv-cbom-empty">No crypto inventory yet. Discover the assets (or upload their evidence), then press <b>Run Audit Scan</b>: the CBOM lists what the scan found.</div>`;
        else body = `<div class="inv-muted">${plural(c.assets, "asset", "assets")} · ${plural(c.rows.length, "algorithm", "algorithms")} ·
              <b style="color:#ef4444;">${count("Vulnerable")} vulnerable</b> · <b style="color:#d97706;">${count("Weak (classically broken)")} weak</b> ·
              <b style="color:#10b981;">${count("Not vulnerable")} not vulnerable</b> · ${count("Unknown")} unknown</div>
            <input type="search" id="inv-cbom-filter" placeholder="Filter: asset, algorithm, RSA, TLSv1.0, Not started…" value="${esc(c.filter || "")}"
              oninput="invCbomFilter(this.value)" style="padding:7px 10px;font-size:.78rem;border-radius:8px;border:1px solid var(--border-color);background:var(--bg-card);color:var(--text-main);">
            <div style="overflow:auto;max-height:58vh;">
              <table class="inv-table inv-cbom" id="inv-cbom-table"><thead><tr>${c.columns.map(col => `<th>${esc(col.label)}</th>`).join("")}</tr></thead><tbody>
              ${shown.map(r => `<tr>${c.columns.map(col => col.key === "quantum"
                  ? `<td><span class="inv-st ${QUANTUM_CLS[r.quantum] || "INFO"}">${esc(r.quantum)}</span></td>`
                  : `<td class="${col.key === "found_at" ? "inv-mono" : ""}">${esc(r[col.key])}</td>`).join("")}</tr>`).join("")}
              </tbody></table></div>
            ${rows.length > shown.length ? `<div class="inv-muted">Showing the first 500 of ${rows.length}; the downloads hold every row.</div>` : ""}`;
        back.innerHTML = `<div class="inv-modal" role="dialog" aria-modal="true" aria-labelledby="inv-cbom-title" style="max-width:1280px;width:96vw;">
          <div style="padding:16px 20px 12px;border-bottom:1px solid var(--border-color);display:flex;justify-content:space-between;gap:12px;">
            <div><h2 id="inv-cbom-title" style="margin:0;font-size:1.02rem;font-weight:800;">Crypto inventory (CBOM)</h2>
              <p class="inv-muted" style="margin:4px 0 0;">Every algorithm the last scan found, by asset: key size, what it is used for, TLS version, certificate, crypto library, where the key is kept, quantum vulnerability and the migration status you set on the asset. "Not stated" = the evidence does not say.</p></div>
            <button type="button" onclick="invCloseModal()" aria-label="Close" style="border:0;background:transparent;font-size:1.1rem;cursor:pointer;color:var(--text-main);">✕</button>
          </div>
          <div style="padding:14px 20px;display:flex;flex-direction:column;gap:10px;">${body}</div>
          <div style="padding:12px 20px;border-top:1px solid var(--border-color);display:flex;flex-wrap:wrap;justify-content:flex-end;gap:8px;">
            <button type="button" class="inv-btn" id="inv-cbom-csv" onclick="invCbomDownload('csv')" ${c.rows.length ? "" : "disabled"}>Download CSV</button>
            <button type="button" class="inv-btn primary" id="inv-cbom-cdx" onclick="invCbomDownload('cyclonedx')" ${c.rows.length ? "" : "disabled"}>Download CBOM (CycloneDX 1.6)</button>
            <button type="button" class="inv-btn" onclick="invCloseModal()">Close</button>
          </div></div>`;
    }

    // ── Import many assets from Excel / CSV ─────────────────────────────────
    // Template -> upload -> preview (nothing saved) -> fix a row -> test -> save the
    // ticked rows. The rows wait on the server under a token; passwords and tokens
    // never come back to this page (has_secret only). Server: /api/inventory/import/*.
    const IMP_STATE = {
        ready: ["Ready", "#10b981"], error: ["Error", "#ef4444"], exists: ["Already exists", "#d97706"],
    };

    window.invOpenImport = async function (scope) {
        await loadCatalog(scope);             // each row's fields and login come from it
        inv.form = null;
        inv.imp = { scope: scope === "org" ? "org" : "session", token: "", rows: [], counts: {}, sel: new Set(),
                    upd: new Set(), mfa: false, busy: "", error: "", fixId: null, fileName: "" };
        renderModal();
    };

    window.invImportTemplate = async function () {
        try {
            const res = await api("/import/template");
            if (!res.ok) { alert(await readError(res)); return; }
            const url = URL.createObjectURL(await res.blob());
            const a = document.createElement("a");
            a.href = url; a.download = "asset_import_template.xlsx";
            document.body.appendChild(a); a.click(); a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 2000);
        } catch (e) { alert("Could not download the template: " + e); }
    };

    function impApply(d, defaults) {
        const m = inv.imp;
        m.token = d.token; m.rows = d.rows || []; m.counts = d.counts || {};
        const ids = new Set(m.rows.map(r => r.id));
        m.sel = new Set([...m.sel].filter(id => ids.has(id)));
        if (defaults) m.rows.forEach(r => { if (r.state === "ready") m.sel.add(r.id); });
        // A row that turned into an error cannot be saved: untick it.
        m.rows.forEach(r => { if (r.state === "error") m.sel.delete(r.id); if (!r.can_update) m.upd.delete(r.id); });
    }

    window.invImportUpload = async function () {
        const m = inv.imp;
        const input = document.getElementById("inv-imp-file");
        const file = input && input.files && input.files[0];
        if (!file) { m.error = "Choose the filled template (.xlsx) or a .csv first."; renderModal(); return; }
        const fd = new FormData();
        fd.append("file", file);
        fd.append("scope", m.scope);
        if (m.scope !== "org") fd.append("session_id", inv.sessionId);
        m.busy = "Reading the file…"; m.error = ""; m.fileName = file.name; renderModal();
        try {
            const res = await api("/import/preview", { method: "POST", body: fd });
            if (!res.ok) { m.error = await readError(res); m.busy = ""; renderModal(); return; }
            m.sel = new Set(); m.upd = new Set();
            impApply(await res.json(), true);
        } catch (e) { m.error = "Upload failed: " + e; }
        m.busy = ""; renderModal();
    };

    window.invImportToggle = function (id, on) {
        const m = inv.imp;
        if (on) m.sel.add(id); else m.sel.delete(id);
        renderModal();
    };
    window.invImportToggleAll = function (on) {
        const m = inv.imp;
        m.rows.forEach(r => { if (r.state !== "error") { if (on) m.sel.add(r.id); else m.sel.delete(r.id); } });
        renderModal();
    };
    window.invImportUpdate = function (id, on) {
        const m = inv.imp;
        if (on) { m.upd.add(id); m.sel.add(id); } else m.upd.delete(id);
        renderModal();
    };
    window.invImportFix = function (id) { inv.imp.fixId = inv.imp.fixId === id ? null : id; renderModal(); };

    window.invImportApplyFix = async function (id) {
        const m = inv.imp;
        const v = (k) => { const el = document.getElementById(`inv-imp-${k}`); return el ? el.value : undefined; };
        const body = { token: m.token, id };
        ["name", "source", "url", "branch", "host", "port", "database", "username", "secret", "path", "type_label",
         ...DETAIL_KEYS].forEach(k => {
            const x = v(k); if (x !== undefined) body[k] = x;
        });
        m.busy = "Checking the row…"; renderModal();
        try {
            const res = await api("/import/row", jsonOpts("POST", body));
            if (!res.ok) { m.error = await readError(res); }
            else {
                impApply(await res.json(), false);
                const r = m.rows.find(x => x.id === id);
                if (r && r.state === "ready") { m.sel.add(id); m.fixId = null; }
                m.error = "";
            }
        } catch (e) { m.error = String(e); }
        m.busy = ""; renderModal();
    };

    window.invImportTest = async function () {
        const m = inv.imp;
        const ids = m.rows.filter(r => m.sel.has(r.id) && r.state !== "error").map(r => r.id);
        if (!ids.length) { m.error = "Tick the rows to test."; renderModal(); return; }
        m.busy = `Testing ${plural(ids.length, "connection", "connections")}, 4 at a time…`; m.error = ""; renderModal();
        try {
            const res = await api("/import/test", jsonOpts("POST", { token: m.token, ids }));
            if (!res.ok) { m.error = await readError(res); }
            else {
                impApply(await res.json(), false);
                // Rows that passed stay ticked; rows that failed are unticked until fixed.
                m.rows.forEach(r => { if (ids.includes(r.id) && r.test && r.test.ok === false) m.sel.delete(r.id); });
            }
        } catch (e) { m.error = String(e); }
        m.busy = ""; renderModal();
    };

    window.invImportSave = async function () {
        const m = inv.imp;
        const mfa = document.getElementById("inv-imp-mfa");
        if (mfa) m.mfa = mfa.checked;
        const ids = m.rows.filter(r => m.sel.has(r.id) && (r.state === "ready" || (r.state === "exists" && m.upd.has(r.id)))).map(r => r.id);
        if (!ids.length) { m.error = "Tick at least one Ready row (or an Already-exists row set to Update)."; renderModal(); return; }
        m.busy = "Saving…"; m.error = ""; renderModal();
        try {
            const res = await api("/import/save", jsonOpts("POST", { token: m.token, ids, update_ids: [...m.upd], mfa_disabled: !!m.mfa }));
            if (!res.ok) { m.error = await readError(res); m.busy = ""; renderModal(); return; }
            const d = await res.json();
            const scope = m.scope;
            inv.imp = null; renderModal();
            if (scope === "org") loadAdmin(); else await refresh();
            const skipped = (d.skipped || []).length;
            if (typeof showToast === "function") {
                showToast(`${d.added} added, ${d.updated} updated${skipped ? `, ${skipped} skipped` : ""}.`
                    + (scope === "org" ? "" : " Discover them to pull their records."), skipped ? "warning" : "success");
            }
        } catch (e) { m.error = String(e); m.busy = ""; renderModal(); }
    };

    function impFixForm(r) {
        const spec = sourceSpec(r.source);
        const cat = (spec && spec.category) || r.category || "other";
        const types = sourcesFor(cat);
        const known = types.some(t => t.code === r.source);
        const inp = (k, label, val, type, ph) => `<label>${esc(label)}<input type="${type || "text"}" id="inv-imp-${k}" value="${esc(val || "")}" placeholder="${esc(ph || "")}" ${type === "password" ? 'autocomplete="new-password"' : ""}></label>`;
        const fields = (spec ? spec.fields : []).map(fd => fd.options
            ? `<label>${esc(fd.label)}<select id="inv-imp-${fd.key}" style="padding:7px 8px;font-size:.78rem;border-radius:8px;">${fd.options.map(o => `<option value="${esc(o)}" ${o === (r[fd.key] || "") ? "selected" : ""}>${esc(o || "Not known")}</option>`).join("")}</select></label>`
            : inp(fd.key, fd.label + (fd.required ? " *" : ""),
            fd.key === "port" ? r.port : r[fd.key], "text", fd.key === "port" ? (spec.default_port || "") : fd.placeholder)).join("");
        return `<tr class="inv-imp-fix"><td colspan="8" style="background:rgba(37,99,235,.05);">
          <div class="inv-fields" style="margin-bottom:8px;">
            ${inp("name", "Asset name *", r.name)}
            <label>Asset type<select id="inv-imp-source" style="padding:7px 8px;font-size:.78rem;border-radius:8px;">
              ${known ? "" : `<option value="${esc(r.source_label)}" selected>${esc(r.source_label || "(empty)")}</option>`}
              ${types.map(t => `<option value="${t.code}" ${t.code === r.source ? "selected" : ""}>${esc(t.label)}</option>`).join("")}</select></label>
            ${fields}
            ${spec && spec.user_label ? inp("username", spec.user_label, r.username) : ""}
            ${spec && !spec.secret_label ? "" : inp("secret", ((spec && spec.secret_label) || "Password / token") + (r.has_secret ? " (stored; blank keeps it)" : ""), "", "password", r.has_secret ? "••••••••" : "")}
          </div>
          ${spec ? `<div class="inv-need" style="margin-bottom:8px;"><b>What this needs:</b> ${esc(spec.need || "")}</div>` : ""}
          <div style="display:flex;gap:8px;justify-content:flex-end;">
              <button type="button" class="inv-btn" onclick="invImportFix(${r.id})">Close</button>
              <button type="button" class="inv-btn primary" onclick="invImportApplyFix(${r.id})">Apply</button></div>
          </td></tr>`;
    }

    function renderImport(back) {
        const m = inv.imp;
        const busy = !!m.busy;
        const rows = m.rows || [];
        let body = "";
        if (!m.token) {
            body = `<ol class="inv-muted" style="margin:0;padding-left:18px;display:flex;flex-direction:column;gap:4px;">
                <li><b>Download the template</b>: a sheet per category (source code, databases, web servers, firewalls and other devices, key stores, servers, cloud accounts, anything else), one asset per row. Its <b>Asset types</b> sheet says what each type needs.</li>
                <li>Fill it. Passwords and tokens may stay empty and be typed in the next step: a file holding passwords should not be emailed.</li>
                <li>Upload it: every row is checked and nothing is saved until you press <b>Save selected</b>.</li></ol>
              <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;">
                <button type="button" class="inv-btn" onclick="invImportTemplate()">⬇ Download template</button>
                <input type="file" id="inv-imp-file" accept=".xlsx,.csv" style="font-size:.76rem;flex:1 1 220px;" ${busy ? "disabled" : ""}>
                <button type="button" class="inv-btn primary" onclick="invImportUpload()" ${busy ? "disabled" : ""}>Upload and check</button>
              </div>
              <div class="inv-muted">.xlsx (the template) or .csv with the same columns · at most 200 assets and 2 MB · formulas are not read · the file is not stored.</div>`;
        } else {
            const c = m.counts || {};
            const selectable = rows.filter(r => r.state !== "error");
            const allOn = selectable.length && selectable.every(r => m.sel.has(r.id));
            const nSave = rows.filter(r => m.sel.has(r.id) && (r.state === "ready" || (r.state === "exists" && m.upd.has(r.id)))).length;
            const nTest = rows.filter(r => m.sel.has(r.id) && r.state !== "error").length;
            const dbTicked = rows.some(r => {
                if (!m.sel.has(r.id) || r.state === "error") return false;
                const sp = sourceSpec(r.source);
                return sp && sp.mfa && r.has_secret;
            });
            body = `<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;font-size:.76rem;">
                <b>${esc(m.fileName || "File")}</b>
                <span class="inv-pill" style="color:#10b981;">${c.ready || 0} ready</span>
                <span class="inv-pill" style="color:#ef4444;">${c.error || 0} with errors</span>
                <span class="inv-pill" style="color:#d97706;">${c.exists || 0} already exist</span>
                <button type="button" class="inv-link" style="margin-left:auto;font-size:.74rem;" onclick="invOpenImport('${m.scope}')" ${busy ? "disabled" : ""}>Upload another file</button>
              </div>
              <div style="overflow:auto;max-height:52vh;border:1px solid var(--border-color);border-radius:10px;">
              <table class="inv-table" id="inv-imp-table"><colgroup><col style="width:34px"><col style="width:13%"><col style="width:16%"><col style="width:11%"><col style="width:24%"><col style="width:11%"><col style="width:17%"><col style="width:8%"></colgroup>
              <thead><tr><th><input type="checkbox" title="Tick all" onchange="invImportToggleAll(this.checked)" ${allOn ? "checked" : ""}></th>
                <th>Row</th><th>Asset</th><th>Type</th><th>Path</th><th>Login</th><th>State · Test</th><th></th></tr></thead><tbody>
              ${rows.map(r => {
                  const [word, color] = IMP_STATE[r.state] || [r.state, "var(--text-muted)"];
                  const t = r.test;
                  const sp = sourceSpec(r.source) || {};
                  const login = !sp.user_label
                      ? (r.has_secret ? "Stored" : (sp.login === "token" ? "No token (public)" : "None"))
                      : `${esc(r.username || "—")}<div class="inv-muted" style="font-size:.64rem;">${r.has_secret ? "Stored" : (r.username ? '<span style="color:#ef4444;">No password</span>' : (sp.network ? "None (network only)" : "None"))}</div>`;
                  return `<tr data-row="${r.id}">
                    <td><input type="checkbox" ${m.sel.has(r.id) ? "checked" : ""} ${r.state === "error" ? "disabled" : ""} onchange="invImportToggle(${r.id}, this.checked)"></td>
                    <td class="inv-muted" style="font-size:.66rem;">${esc(r.where)}</td>
                    <td><b>${esc(r.name || "—")}</b></td>
                    <td>${esc(r.source_label || "—")}</td>
                    <td class="inv-mono">${esc(r.location || "—")}</td>
                    <td style="font-size:.7rem;">${login}</td>
                    <td><b style="color:${color};font-size:.7rem;">${word}</b>
                      ${r.message ? `<div class="inv-muted" style="font-size:.64rem;">${esc(r.message)}</div>` : ""}
                      ${r.state === "exists" && r.can_update ? `<label style="display:flex;flex-direction:row;gap:4px;align-items:center;font-size:.66rem;font-weight:600;cursor:pointer;"><input type="checkbox" ${m.upd.has(r.id) ? "checked" : ""} onchange="invImportUpdate(${r.id}, this.checked)"> Update it</label>` : ""}
                      ${r.reader === false && r.state !== "error" ? `<div class="inv-muted" style="font-size:.64rem;">Kept as inventory (no automatic reader)</div>` : ""}
                      ${t ? `<div style="font-size:.66rem;font-weight:700;color:${t.ok === true ? "#10b981" : (t.ok === false ? "#ef4444" : "var(--text-muted)")};">${t.ok === true ? "✓" : (t.ok === false ? "✕" : "–")} ${esc(t.message)}</div>` : ""}</td>
                    <td><button type="button" class="inv-link" style="font-size:.7rem;" onclick="invImportFix(${r.id})" ${busy ? "disabled" : ""}>${m.fixId === r.id ? "Close" : "Fix"}</button></td>
                  </tr>${m.fixId === r.id ? impFixForm(r) : ""}`;
              }).join("")}</tbody></table></div>
              ${dbTicked ? `<label style="flex-direction:row;align-items:flex-start;gap:10px;font-weight:500;color:var(--text-main);cursor:pointer;">
                  <input type="checkbox" id="inv-imp-mfa" ${m.mfa ? "checked" : ""} onchange="window._inv.imp.mfa=this.checked" style="width:16px;height:16px;margin-top:2px;">
                  <span>The accounts in the ticked rows are <b>service accounts with MFA disabled</b> and read-only rights. Discovery runs unattended, so it cannot answer an MFA prompt.</span></label>` : ""}
              <div class="inv-muted">🔒 Passwords and tokens are stored encrypted on this appliance and never shown again. Rows that pass the test stay ticked; failed ones are unticked until fixed.</div>
              <div style="display:flex;flex-wrap:wrap;gap:10px;justify-content:flex-end;">
                <button type="button" class="inv-btn" id="inv-imp-test" onclick="invImportTest()" ${busy || !nTest ? "disabled" : ""}>Test connections (${nTest})</button>
                <button type="button" class="inv-btn primary" id="inv-imp-save" onclick="invImportSave()" ${busy || !nSave ? "disabled" : ""}>Save selected (${nSave})</button>
              </div>`;
        }
        back.innerHTML = `<div class="inv-modal" role="dialog" aria-modal="true" aria-labelledby="inv-imp-title" style="max-width:980px;">
          <div style="padding:16px 20px 12px;border-bottom:1px solid var(--border-color);display:flex;justify-content:space-between;gap:12px;">
            <div><h2 id="inv-imp-title" style="margin:0;font-size:1.02rem;font-weight:800;">Import assets from Excel</h2>
              <p class="inv-muted" style="margin:4px 0 0;">${m.scope === "org" ? "Client-wide assets: offered in every PQC session." : "Added to this session only."} One asset at a time: <button type="button" class="inv-link" onclick="invOpenAddAsset(null${m.scope === "org" ? ",'org'" : ""})">Add asset</button>.</p></div>
            <button type="button" onclick="invCloseModal()" aria-label="Close" style="border:0;background:transparent;font-size:1.1rem;cursor:pointer;color:var(--text-main);">✕</button>
          </div>
          <div style="padding:14px 20px;display:flex;flex-direction:column;gap:12px;">
            ${body}
            ${m.busy ? `<div role="status" style="font-size:.76rem;font-weight:700;color:#2563eb;">⏳ ${esc(m.busy)}</div>` : ""}
            <div id="inv-imp-error" class="inv-warn" style="display:${m.error ? "block" : "none"};">${esc(m.error || "")}</div>
          </div></div>`;
    }

    // ── Admin portal: client-wide assets ─────────────────────────────────────
    async function loadAdmin() {
        const root = document.getElementById("inv-admin-root");
        if (!root) return;
        injectStyles();
        await loadCatalog("org");
        const res = await api("/assets?scope=org");
        if (!res.ok) { root.innerHTML = `<div class="inv-warn">${esc(await readError(res))}</div>`; return; }
        inv.adminAssets = (await res.json()).assets || [];
        root.innerHTML = `<div class="inv-card" style="gap:12px;">
          <div style="display:flex;flex-wrap:wrap;gap:12px;justify-content:space-between;align-items:flex-start;">
            <div><div style="font-size:.95rem;font-weight:800;">Client assets</div>
              <div class="inv-muted" style="max-width:640px;">Assets added here are offered in every PQC session's Real-time Inventory. Auditors can still add assets to a single session; those stay in it. Credentials are read-only service accounts or tokens, stored encrypted.</div></div>
            <div style="display:flex;gap:8px;"><button type="button" class="inv-btn" onclick="invOpenImport('org')">Import from Excel</button>
              <button type="button" class="inv-btn primary" onclick="invOpenAddAsset(null,'org')">+ Add asset</button></div>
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
