// ── Privacy (DPDP): Assessments, DPIA, Privacy notices and policies ───────────
// The "Privacy (DPDP)" tab of auditors and admins, and "My Questionnaires" of auditees.
//
//   Dashboard          every assessment and DPIA, filtered and sorted (the central dashboard)
//   Assessment         answer, assign, comment, attach, review, approve, risks, export, history
//   DPIA               which purposes need one, metrics, re-assessment when the law changes
//   Risk register      inherent and residual heat maps, treatment of each risk
//   Questionnaires     the templates: the shipped DPDP / GDPR / DPIA / vendor ones, the designer,
//                      import and export (Excel, CSV, JSON), versions
//   Notices & policies template library, import, edit, approve, publish, versions, differences
//   Registers          business processes, personal data, Data Processors, purposes
//   Data discovery     where personal data sits: databases and server folders read through a filter,
//                      masked samples, protection settings, the DPDP controls they answer
//   Settings & API     organisation profile, risk scales and levels, reminders, the API's schema
//
// Server: src/backend/api/privacy.py and src/backend/privacy/.

(function () {
    "use strict";

    const pv = {
        view: "dashboard", staff: false, me: "", role: "", users: [], settings: null, filters: {},
        sort: { key: "updated_at", order: "desc" }, aid: null, tab: "questions", current: null, fresh: false,
        pid: null, policy: null, tid: null, designer: null, rf: {}, risks: [], openComments: {}, saving: Promise.resolve(),
    };
    window._pv = pv;

    // ── basics ───────────────────────────────────────────────────────────────
    function esc(s) {
        if (s === null || s === undefined) return "";
        return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
    }
    const $ = (sel, root) => (root || document).querySelector(sel);
    const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
    const val = (id) => { const el = document.getElementById(id); return el ? String(el.value || "").trim() : ""; };
    const base = () => `${API_BASE}/privacy`;

    async function readError(res) {
        let d = null;
        try { d = await res.json(); } catch (e) { return `Request failed (${res.status}).`; }
        const x = d && d.detail;
        if (!x) return `Request failed (${res.status}).`;
        if (typeof x === "string") {
            if (res.status === 404 && x === "Not Found") return "The server does not have this feature yet: restart it on the new version.";
            return x;
        }
        if (Array.isArray(x)) return x.map(e => `${(e.loc || []).slice(1).join(".")}: ${e.msg}`).join("; ");
        if (x.message) return x.message + (x.first ? ` First one: "${x.first}"` : "");
        return JSON.stringify(x);
    }
    async function call(method, path, body) {
        const opts = { method };
        if (body instanceof FormData) opts.body = body;
        else if (body !== undefined) { opts.headers = { "Content-Type": "application/json" }; opts.body = JSON.stringify(body); }
        const res = await authFetch(base() + path, opts);
        if (!res.ok) throw new Error(await readError(res));
        return res.json();
    }
    async function download(path) {
        const res = await authFetch(base() + path);
        if (!res.ok) throw new Error(await readError(res));
        const m = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") || "");
        const blob = await res.blob();
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = m ? m[1] : "download";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    }
    function toast(msg, type) {
        if (typeof showToast === "function") showToast(msg, type || "success"); else alert(msg);
    }
    async function run(fn) {
        try { await fn(); } catch (e) { console.error("[privacy]", e); toast(e.message || String(e), "error"); }
    }
    function fmt(iso, withTime) {
        if (!iso) return "";
        const d = new Date(iso);
        if (isNaN(d.getTime())) return esc(iso);
        return d.toLocaleString([], withTime === false ? { day: "2-digit", month: "short", year: "numeric" }
            : { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
    }
    const day = (s) => (s ? fmt(s + "T00:00:00", false) : "");
    function kb(n) { return n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`; }

    const KIND_LABELS = { assessment: "Assessment", dpia: "DPIA", vendor: "Vendor assessment" };
    const REG_PLURAL = { process: "Business processes", data_element: "Personal data elements", processor: "Data Processors", purpose: "Purposes" };
    const RECURRENCE = { none: "Does not repeat", monthly: "Every month", quarterly: "Every quarter", half_yearly: "Every six months", yearly: "Every year" };
    const RISK_STATUS = { open: "Open", in_treatment: "In treatment", accepted: "Accepted", closed: "Closed" };
    const COLORS = {
        draft: "#64748b", sent: "#2563eb", in_progress: "#0ea5e9", submitted: "#7c3aed", in_review: "#a855f7",
        returned: "#f59e0b", approved: "#16a34a", cancelled: "#94a3b8", published: "#16a34a", superseded: "#94a3b8",
        retired: "#94a3b8", open: "#ef4444", in_treatment: "#f59e0b", accepted: "#0ea5e9", closed: "#16a34a",
        needed: "#ef4444", covered: "#16a34a", not_needed: "#94a3b8",
    };
    const pill = (status, label) => {
        const c = COLORS[status] || "#64748b";
        return `<span class="pv-pill" style="color:${c};border-color:${c}66;background:${c}18">${esc(label || status)}</span>`;
    };
    const lvl = (name, color) => (name ? `<span class="pv-lvl" style="background:${esc(color || "#94a3b8")}">${esc(name)}</span>` : `<span class="pv-muted">-</span>`);
    function levelOf(score, cfg) {
        for (const lv of cfg.levels) if (score <= lv.max) return lv;
        return cfg.levels[cfg.levels.length - 1];
    }
    function userOptions(selected, blank) {
        let h = blank === null ? "" : `<option value="">${esc(blank || "(none)")}</option>`;
        for (const u of pv.users) h += `<option value="${esc(u.username)}" ${u.username === selected ? "selected" : ""}>${esc(u.username)} (${esc(u.role)})</option>`;
        if (selected && !pv.users.some(u => u.username === selected)) h += `<option value="${esc(selected)}" selected>${esc(selected)}</option>`;
        return h;
    }
    const options = (map, selected) => Object.entries(map).map(([v, l]) => `<option value="${esc(v)}" ${v === selected ? "selected" : ""}>${esc(l)}</option>`).join("");

    // ── modal and question box ───────────────────────────────────────────────
    function modal(title, body, opts) {
        opts = opts || {};
        closeModal();
        const back = document.createElement("div");
        back.className = "pv-modal-back";
        back.id = "pv-modal-back";
        back.innerHTML = `<div class="pv-modal ${opts.wide ? "wide" : ""}" role="dialog" aria-modal="true" aria-label="${esc(title)}">
            <div class="pv-modal-head"><h3>${esc(title)}</h3><button class="pv-x" data-act="closeModal" aria-label="Close">&times;</button></div>
            <div class="pv-modal-body">${body}</div>${opts.foot ? `<div class="pv-modal-foot">${opts.foot}</div>` : ""}</div>`;
        back.addEventListener("mousedown", (e) => { if (e.target === back) closeModal(); });
        back.addEventListener("click", onClick);
        back.addEventListener("change", onChange);
        document.body.appendChild(back);
        return back;
    }
    function closeModal() { const b = document.getElementById("pv-modal-back"); if (b) b.remove(); }

    // A short text from the user, in a modal (prompt() cannot be styled or tested).
    function ask(title, label, opts) {
        opts = opts || {};
        return new Promise((resolve) => {
            const back = modal(title, `<div class="pv-form"><label>${esc(label)}${opts.multiline === false
                ? `<input id="pv-ask" value="${esc(opts.value || "")}" placeholder="${esc(opts.placeholder || "")}">`
                : `<textarea id="pv-ask" rows="3" placeholder="${esc(opts.placeholder || "")}">${esc(opts.value || "")}</textarea>`}</label></div>`,
                { foot: `<button class="pv-btn" id="pv-ask-no">Cancel</button><button class="pv-btn primary" id="pv-ask-ok">${esc(opts.ok || "OK")}</button>` });
            const done = (v) => { closeModal(); resolve(v); };
            back.querySelector("#pv-ask-no").onclick = () => done(null);
            back.querySelector("#pv-ask-ok").onclick = () => {
                const v = back.querySelector("#pv-ask").value.trim();
                if (!v && !opts.allowEmpty) { toast("Please fill this in.", "warning"); return; }
                done(v);
            };
            setTimeout(() => { const i = back.querySelector("#pv-ask"); if (i) i.focus(); }, 30);
        });
    }

    // ── style ────────────────────────────────────────────────────────────────
    function injectStyle() {
        if (document.getElementById("pv-style")) return;
        const st = document.createElement("style");
        st.id = "pv-style";
        const inp = ":is(#pv-root,.pv-modal) :is(input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=color]),select,textarea)";
        st.textContent = `
${inp}{width:auto;background-color:rgba(15,23,42,.55);border:1px solid var(--border-color);border-radius:8px;padding:6px 9px;color:var(--text-main);font-size:.78rem;font-family:var(--font-sans)}
:is(#pv-root,.pv-modal) select{padding-right:30px;background-position:right 8px center}
:is(body.light-theme,[data-theme="light"] body) ${inp}{background-color:#fff}
.pv-top{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px;flex-wrap:wrap}
.pv-nav{display:flex;gap:4px;padding:4px;border:1px solid var(--border-color);border-radius:10px;flex-wrap:wrap}
.pv-nav button{padding:7px 12px;font-size:.78rem;border-radius:8px;border:0;cursor:pointer;background:transparent;color:var(--text-muted);font-weight:600}
.pv-nav button.on{background:#2563eb;color:#fff;font-weight:700}
.pv-view{display:flex;flex-direction:column;gap:12px;padding-bottom:30px}
.pv-card{border:1px solid var(--border-color);border-radius:12px;padding:12px 14px;background:var(--bg-card);display:flex;flex-direction:column;gap:8px}
.pv-card-h{font-size:.88rem;font-weight:800;color:var(--text-main);display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.pv-h{font-size:.68rem;font-weight:800;color:var(--text-muted);text-transform:uppercase;letter-spacing:.4px}
.pv-muted{font-size:.75rem;color:var(--text-muted);line-height:1.5}
.pv-small{font-size:.7rem}
.pv-btn{padding:6px 12px;font-size:.76rem;font-weight:700;border-radius:8px;border:1px solid var(--border-color);background:transparent;color:var(--text-main);cursor:pointer;white-space:nowrap}
.pv-btn.primary{background:linear-gradient(135deg,#2563eb,#1d4ed8);color:#fff;border-color:#2563eb}
.pv-btn.danger{color:#ef4444;border-color:rgba(239,68,68,.4)}
.pv-btn.hot{border-color:#f59e0b;color:#d97706}
.pv-btn.small{padding:4px 9px;font-size:.7rem}
.pv-btn:disabled{opacity:.5;cursor:not-allowed}
.pv-link{border:0;background:transparent;padding:0;color:#2563eb;font-weight:700;cursor:pointer;font-size:.74rem}
.pv-link.danger{color:#ef4444}
.pv-actions{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.pv-sep{flex:1}
.pv-table-wrap{overflow-x:auto}
.pv-table{width:100%;border-collapse:collapse;font-size:.74rem}
.pv-table th{text-align:left;font-size:.63rem;text-transform:uppercase;color:var(--text-muted);padding:6px 8px;border-bottom:1px solid var(--border-color);white-space:nowrap}
.pv-table th.sort{cursor:pointer}
.pv-table th.sort:hover{color:#2563eb}
.pv-table td{padding:7px 8px;border-bottom:1px solid var(--border-color);vertical-align:top;color:var(--text-main)}
.pv-table tr.pv-click{cursor:pointer}
.pv-table tr.pv-click:hover td{background:rgba(37,99,235,.07)}
.pv-table td.pv-indent{padding-left:24px;color:var(--text-muted)}
.pv-pill{display:inline-block;font-size:.64rem;font-weight:800;border-radius:999px;padding:2px 8px;border:1px solid;white-space:nowrap}
.pv-lvl{display:inline-block;font-size:.64rem;font-weight:800;border-radius:6px;padding:2px 7px;color:#fff;white-space:nowrap}
.pv-tag{display:inline-block;font-size:.64rem;font-weight:700;border-radius:999px;padding:2px 8px;border:1px solid var(--border-color);color:var(--text-muted);white-space:nowrap}
.pv-kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:8px}
.pv-kpi{border:1px solid var(--border-color);border-radius:10px;padding:10px 12px;background:var(--bg-card)}
.pv-kpi b{display:block;font-size:1.3rem;color:var(--text-main)}
.pv-kpi span{font-size:.68rem;color:var(--text-muted);font-weight:600}
.pv-filters{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.pv-bar{height:6px;background:rgba(37,99,235,.15);border-radius:999px;overflow:hidden;min-width:60px;margin-top:4px}
.pv-bar>div{height:6px;background:#2563eb}
.pv-q{border-top:1px solid var(--border-color);padding:10px 0 4px;display:flex;flex-direction:column;gap:6px}
.pv-q.missing .pv-q-text::before{content:"";display:inline-block;width:7px;height:7px;border-radius:50%;background:#f59e0b;margin-right:6px;vertical-align:middle}
.pv-q-text{font-size:.8rem;font-weight:600;color:var(--text-main)}
.pv-ref{font-size:.63rem;font-weight:700;color:#7c3aed;background:rgba(124,58,237,.1);border-radius:6px;padding:1px 6px;margin-left:4px;white-space:nowrap}
.pv-req{color:#ef4444}
.pv-q-in{display:flex;flex-wrap:wrap;gap:6px 16px;align-items:center}
.pv-q-in textarea{width:100%!important}
.pv-q-in input[type=number],.pv-q-in input[type=date]{min-width:200px}
.pv-opt{display:inline-flex;gap:5px;align-items:center;font-size:.78rem;color:var(--text-main);cursor:pointer;text-transform:none;letter-spacing:normal;font-weight:500}
#pv-root label.pv-link,#pv-root label.pv-btn{text-transform:none;letter-spacing:normal}
.pv-q-meta{display:flex;gap:12px;flex-wrap:wrap;align-items:center;font-size:.7rem;color:var(--text-muted)}
.pv-ok{color:#16a34a;font-weight:700}
.pv-comments{border-left:3px solid rgba(37,99,235,.35);padding:6px 10px;display:flex;flex-direction:column;gap:6px;margin-left:4px}
.pv-comments[hidden]{display:none}
.pv-cmt{font-size:.75rem;color:var(--text-main)}
.pv-cmt-new{display:flex;gap:6px;align-items:flex-start}
.pv-cmt-new textarea{flex:1;width:100%!important}
.pv-banner{border-radius:10px;padding:9px 12px;font-size:.76rem;line-height:1.5;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.pv-banner.warn{border:1px solid rgba(245,158,11,.45);background:rgba(245,158,11,.1);color:#b45309}
.pv-banner.info{border:1px solid rgba(37,99,235,.35);background:rgba(37,99,235,.08);color:var(--text-main)}
.pv-err{border:1px solid rgba(239,68,68,.4);background:rgba(239,68,68,.08);border-radius:10px;padding:10px;color:#ef4444;font-size:.8rem}
.pv-subtabs{display:flex;gap:2px;border-bottom:1px solid var(--border-color);flex-wrap:wrap}
.pv-subtabs button{border:0;background:transparent;padding:8px 12px;font-size:.78rem;font-weight:700;color:var(--text-muted);cursor:pointer;border-bottom:2px solid transparent}
.pv-subtabs button.on{color:#2563eb;border-bottom-color:#2563eb}
.pv-title{font-size:1.06rem;font-weight:800;color:var(--text-main);margin:0}
.pv-headrow{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.pv-form{display:flex;flex-direction:column;gap:10px}
.pv-form label{display:flex;flex-direction:column;gap:4px;font-size:.72rem;font-weight:700;color:var(--text-muted)}
.pv-form label>input:not([type=checkbox]):not([type=radio]),.pv-form label>select,.pv-form label>textarea{width:100%}
.pv-grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
#pd-form label.pd-chk,#pd-cont-list label{display:inline-flex!important;flex-direction:row!important;align-items:center;gap:5px;text-transform:none!important;letter-spacing:0!important;font-size:.74rem;font-weight:600;color:var(--text-main);margin:2px 12px 2px 0}
#pd-form label.pd-chk input,#pd-cont-list label input{margin:0;width:auto}
#pd-cont-list label{display:flex!important;margin:2px 0}
.pv-grid3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.pv-form label.pv-check,.pv-check{display:flex;flex-direction:row;align-items:center;gap:6px;font-weight:600;color:var(--text-main);font-size:.76rem;text-transform:none;letter-spacing:normal}
.pv-modal-back{position:fixed;inset:0;background:rgba(15,23,42,.55);display:flex;justify-content:center;align-items:flex-start;padding:40px 16px;z-index:9999;overflow-y:auto}
.pv-modal{width:100%;max-width:620px;background:#0f172a;border:1px solid var(--border-color);border-radius:16px;box-shadow:0 24px 60px rgba(15,23,42,.35);color:var(--text-main)}
.pv-modal.wide{max-width:920px}
:is(body.light-theme,[data-theme="light"] body) .pv-modal{background:#fff}
.pv-modal-head{display:flex;justify-content:space-between;align-items:center;padding:14px 18px;border-bottom:1px solid var(--border-color)}
.pv-modal-head h3{margin:0;font-size:.98rem;font-weight:800}
.pv-modal-body{padding:16px 18px;display:flex;flex-direction:column;gap:10px;max-height:72vh;overflow-y:auto}
.pv-modal-foot{display:flex;justify-content:flex-end;gap:8px;padding:12px 18px;border-top:1px solid var(--border-color)}
.pv-x{border:0;background:transparent;font-size:1.4rem;color:var(--text-muted);cursor:pointer;line-height:1}
.pv-heats{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:12px}
.pv-heat table{border-collapse:separate;border-spacing:3px}
.pv-heat td{width:54px;height:38px;text-align:center;font-weight:800;color:#fff;border-radius:6px;font-size:.86rem;text-shadow:0 1px 2px rgba(0,0,0,.35)}
.pv-heat th{font-size:.6rem;color:var(--text-muted);font-weight:700}
.pv-heat .pv-heat-y{text-align:right;padding-right:6px;white-space:nowrap}
.pv-heat .pv-heat-x{width:54px;text-align:center;vertical-align:top}
.pv-rev{display:flex;gap:6px;align-items:center;margin-bottom:6px}
.pv-links{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px}
.pv-linkgrp{border:1px solid var(--border-color);border-radius:10px;padding:8px;display:flex;flex-direction:column;gap:4px}
.pv-files{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.pv-file{font-size:.7rem;border:1px solid var(--border-color);border-radius:8px;padding:2px 8px;color:#2563eb;background:transparent;cursor:pointer;font-weight:600}
.pv-dsec{gap:10px}
.pv-dq{border:1px dashed var(--border-color);border-radius:10px;padding:8px 10px;display:flex;flex-direction:column;gap:6px}
.pv-row{display:flex;gap:6px;align-items:center;flex-wrap:wrap;font-size:.72rem;color:var(--text-muted)}
.pv-row .grow{flex:1;min-width:220px}
.pv-otable input{width:100%!important}
.pv-otable td{padding:3px 4px}
.pv-note{border:1px solid var(--border-color);border-radius:10px;padding:8px 10px;cursor:pointer;font-size:.76rem}
.pv-note.unread{border-color:#2563eb;background:rgba(37,99,235,.07)}
.pv-diff{width:100%;border-collapse:collapse}
.pv-diff td{font-family:'JetBrains Mono',ui-monospace,monospace;font-size:.7rem;white-space:pre-wrap;vertical-align:top;padding:2px 6px;width:50%;border-bottom:1px solid var(--border-color)}
.pv-diff .del{background:rgba(239,68,68,.16)}
.pv-diff .ins{background:rgba(34,197,94,.16)}
.pv-doc{border:1px solid var(--border-color);border-radius:10px;padding:14px 18px;background:#fff;color:#1f2937;font-size:.82rem;line-height:1.55;max-height:520px;overflow-y:auto}
.pv-doc h1{font-size:1.2rem;color:#1F4E79;margin:0 0 8px}.pv-doc h2{font-size:.98rem;color:#1F4E79;margin:12px 0 6px}.pv-doc p{margin:0 0 8px}.pv-doc ul{margin:0 0 8px 18px}
.pv-editor{width:100%!important;min-height:340px;font-family:'JetBrains Mono',ui-monospace,monospace!important;font-size:.76rem!important;line-height:1.5}
.pv-red{color:#ef4444;font-weight:700}
@media (max-width:760px){.pv-grid2,.pv-grid3{grid-template-columns:1fr}}
`;
        document.head.appendChild(st);
    }

    // ── shell ────────────────────────────────────────────────────────────────
    const A = {};   // click actions: data-act
    const C = {};   // change handlers: data-chg
    const VIEWS = {};

    function onClick(e) {
        const el = e.target.closest("[data-act]");
        if (!el) return;
        const fn = A[el.dataset.act];
        if (!fn) return;
        e.preventDefault();
        run(() => fn(el, e));
    }
    function onChange(e) {
        const el = e.target;
        const fn = el && el.dataset ? C[el.dataset.chg] : null;
        if (fn) run(() => fn(el, e));
    }

    const NAV_STAFF = [["dashboard", "Dashboard"], ["dpia", "DPIA"], ["risks", "Risk register"], ["templates", "Questionnaires"],
        ["policies", "Notices & policies"], ["registers", "Registers"], ["discovery", "Data discovery"], ["settings", "Settings & API"]];
    const NAV_AUDITEE = [["mine", "My questionnaires"]];

    async function open(view) {
        injectStyle();
        const root = document.getElementById("pv-root");
        if (!root) return;
        pv.me = currentUser && currentUser.username ? currentUser.username : "";
        pv.role = currentUser && currentUser.role ? String(currentUser.role).toLowerCase() : "";
        pv.staff = pv.role === "auditor" || pv.role === "admin";
        if (!root.dataset.ready) {
            root.dataset.ready = "1";
            root.addEventListener("click", onClick);
            root.addEventListener("change", onChange);
        }
        if (typeof view === "string") pv.view = view;
        if (!pv.staff && !["mine", "assessment"].includes(pv.view)) pv.view = "mine";
        await run(async () => {
            const jobs = [call("GET", "/settings").then(s => { pv.settings = s; })];
            if (pv.staff) jobs.push(call("GET", "/users").then(u => { pv.users = u.users; }));
            await Promise.all(jobs);
        });
        await render();
    }
    window.pvOpen = open;
    // The organisation's own personal data types, opened from the evidence card's Real-time
    // Inventory (inventory.js) while the Privacy tab is hidden.
    window.pvOpenDataTypes = (saved) => { injectStyle(); pv.onTypesSaved = saved || null; run(() => A.pdTypes()); };

    function parentView() {
        if (pv.view === "assessment") return pv.staff ? (pv.current && pv.current.kind === "dpia" ? "dpia" : "dashboard") : "mine";
        if (pv.view === "designer") return "templates";
        if (pv.view === "policy") return "policies";
        return pv.view;
    }

    async function render() {
        const root = document.getElementById("pv-root");
        if (!root) return;
        const nav = pv.staff ? NAV_STAFF : NAV_AUDITEE;
        const active = parentView();
        root.innerHTML = `<div class="pv-top"><div class="pv-nav" role="tablist">${nav.map(([k, l]) =>
            `<button class="${k === active ? "on" : ""}" data-act="nav" data-view="${k}">${l}</button>`).join("")}</div>
            <button class="pv-btn" data-act="notes" id="pv-bell">Notifications</button></div>
            <div id="pv-view" class="pv-view"><div class="pv-muted">Loading...</div></div>`;
        refreshBell();
        await renderView(true);
    }

    function scroller() {
        let el = document.getElementById("pv-root");
        while (el && el !== document.body) {
            const s = getComputedStyle(el);
            if (/(auto|scroll)/.test(s.overflowY) && el.scrollHeight > el.clientHeight) return el;
            el = el.parentElement;
        }
        return document.scrollingElement;
    }

    async function renderView(top) {
        const v = document.getElementById("pv-view");
        if (!v) return render();
        const box = scroller();
        const keep = box && !top ? box.scrollTop : 0;
        try {
            v.innerHTML = await (VIEWS[pv.view] || VIEWS.dashboard)();
            afterRender();
        } catch (e) {
            console.error("[privacy]", e);
            v.innerHTML = `<div class="pv-err">${esc(e.message || e)}</div>`;
        }
        if (box) box.scrollTop = keep;
        const nav = $$("#pv-root .pv-nav button");
        nav.forEach(b => b.classList.toggle("on", b.dataset.view === parentView()));
    }

    function afterRender() {
        if (pv.view === "assessment") Object.keys(pv.openComments).forEach(k => loadComments(k));
    }

    A.nav = (el) => { pv.view = el.dataset.view; pv.current = null; render(); };
    A.closeModal = () => closeModal();

    async function refreshBell() {
        try {
            const n = await call("GET", "/notifications?unread=true");
            const b = document.getElementById("pv-bell");
            if (b) { b.textContent = n.unread ? `Notifications (${n.unread})` : "Notifications"; b.classList.toggle("hot", !!n.unread); }
        } catch (e) { /* the bell is a convenience */ }
    }
    A.notes = async () => {
        const n = await call("GET", "/notifications");
        const rows = n.items.map(x => `<div class="pv-note ${x.read ? "" : "unread"}" data-act="openNote" data-entity="${esc(x.entity || "")}"
            data-id="${x.entity_id || ""}" data-nid="${x.id}"><div>${esc(x.message)}</div><div class="pv-muted pv-small">${fmt(x.created_at)}</div></div>`).join("");
        modal("Notifications", rows || `<div class="pv-muted">No notifications yet.</div>`,
            { foot: `<button class="pv-btn" data-act="readAll">Mark all read</button>` });
    };
    A.openNote = async (el) => {
        await call("POST", "/notifications/read", { ids: [Number(el.dataset.nid)] });
        closeModal();
        if (el.dataset.entity === "assessment" && el.dataset.id) return openAssessment(Number(el.dataset.id));
        if (el.dataset.entity === "policy" && el.dataset.id && pv.staff) return openPolicy(Number(el.dataset.id));
        refreshBell();
    };
    A.readAll = async () => { await call("POST", "/notifications/read", {}); closeModal(); refreshBell(); };

    // ── dashboard (central list) ─────────────────────────────────────────────
    VIEWS.dashboard = () => listView({});
    VIEWS.mine = () => listView({ mine: true });

    async function listView(o) {
        const f = Object.assign({}, pv.filters);
        if (o.kind) f.kind = o.kind;
        const qs = new URLSearchParams();
        for (const [k, v] of Object.entries(f)) if (v) qs.set(k, v === true ? "true" : v);
        qs.set("sort", pv.sort.key);
        qs.set("order", pv.sort.order);
        const d = await call("GET", "/assessments?" + qs.toString());
        const c = d.counts, s = c.by_status || {};
        const n = (...ks) => ks.reduce((t, k) => t + (s[k] || 0), 0);
        let h = "";
        if (!o.kind) {
            h += `<div class="pv-kpis">${[["Total", c.total], ["Open with respondents", n("sent", "in_progress", "returned")],
                ["Waiting for review", n("submitted", "in_review")], ["Approved", n("approved")], ["Drafts", n("draft")],
                ["Overdue", c.overdue], ["Need re-assessment", c.needs_review]]
                .map(([l, v]) => `<div class="pv-kpi"><b>${v || 0}</b><span>${l}</span></div>`).join("")}</div>`;
        }
        const head = o.mine ? "Questionnaires for you" : o.kind === "dpia" ? "DPIAs" : "All assessments and DPIAs";
        const newBtns = pv.staff ? (o.kind === "dpia"
            ? `<button class="pv-btn primary" data-act="newAssessment" data-kind="dpia" data-code="dpia-dpdp">New DPIA</button>`
            : `<button class="pv-btn" data-act="newAssessment" data-kind="dpia" data-code="dpia-dpdp">New DPIA</button>
               <button class="pv-btn primary" data-act="newAssessment">New assessment</button>`) : "";
        const filt = `<div class="pv-filters">
            <input type="search" placeholder="Search title, questionnaire, owner" value="${esc(f.q || "")}" data-chg="filter" data-key="q" style="min-width:240px">
            ${o.kind ? "" : `<select data-chg="filter" data-key="kind"><option value="">All kinds</option>${options(KIND_LABELS, f.kind || "")}</select>`}
            <select data-chg="filter" data-key="status"><option value="">All statuses</option>${options(d.statuses, f.status || "")}</select>
            ${pv.staff ? `<select data-chg="filter" data-key="owner">${userOptions(f.owner || "", "Any owner")}</select>` : ""}
            <select data-chg="filter" data-key="level"><option value="">Any risk level</option>${d.levels.map(l => `<option ${l === f.level ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>
            <label class="pv-check"><input type="checkbox" data-chg="filter" data-key="overdue" ${f.overdue ? "checked" : ""}> Overdue</label>
            <label class="pv-check"><input type="checkbox" data-chg="filter" data-key="needs_review" ${f.needs_review ? "checked" : ""}> Needs re-assessment</label>
            <button class="pv-link" data-act="clearFilters">Clear</button></div>`;
        const cols = [["title", "Title"], ["kind", "Kind"], [null, "Questionnaire"], ["status", "Status"], ["owner", "Owner"],
            ["due_date", "Due"], [null, "Progress"], ["score", "Risk score"], ["open_risks", "Open risks"], ["updated_at", "Updated"]];
        const arrow = (k) => (pv.sort.key === k ? (pv.sort.order === "asc" ? " ▲" : " ▼") : "");
        let t = `<div class="pv-table-wrap"><table class="pv-table" id="pv-list"><thead><tr>${cols.map(([k, l]) =>
            k ? `<th class="sort" data-act="sort" data-key="${k}">${l}${arrow(k)}</th>` : `<th>${l}</th>`).join("")}</tr></thead><tbody>`;
        for (const i of d.items) {
            t += `<tr class="pv-click" data-act="openA" data-id="${i.id}">
                <td><b>${esc(i.title)}</b>${i.needs_review ? ` <span class="pv-tag" style="color:#d97706;border-color:#f59e0b88">re-assess</span>` : ""}</td>
                <td>${esc(i.kind_label)}</td><td class="pv-muted">${esc(i.template)}</td><td>${pill(i.status, i.status_label)}</td>
                <td>${esc(i.owner)}</td><td class="${i.overdue ? "pv-red" : ""}">${day(i.due_date)}${i.overdue ? " (overdue)" : ""}</td>
                <td style="min-width:90px">${i.progress.answered}/${i.progress.total}<div class="pv-bar"><div style="width:${i.progress.percent}%"></div></div></td>
                <td>${i.score == null ? `<span class="pv-muted">-</span>` : `${i.score} ${lvl(i.score_level, i.score_color)}`}</td>
                <td>${i.open_risks ? `${i.open_risks} ${lvl(i.worst_open_risk, i.worst_open_color)}` : `<span class="pv-muted">0</span>`}</td>
                <td class="pv-muted">${fmt(i.updated_at)}</td></tr>`;
        }
        if (!d.items.length) t += `<tr><td colspan="10" class="pv-muted">${o.mine ? "Nothing is assigned to you." : "Nothing matches."}</td></tr>`;
        t += `</tbody></table></div>`;
        h += `<div class="pv-card"><div class="pv-card-h"><span>${head} <span class="pv-muted">(${d.items.length})</span></span>
              <span class="pv-actions">${newBtns}</span></div>${filt}${t}</div>`;
        return h;
    }
    C.filter = (el) => { pv.filters[el.dataset.key] = el.type === "checkbox" ? el.checked : el.value; renderView(); };
    A.clearFilters = () => { pv.filters = {}; renderView(); };
    A.sort = (el) => {
        const k = el.dataset.key;
        pv.sort = { key: k, order: pv.sort.key === k && pv.sort.order === "asc" ? "desc" : "asc" };
        renderView();
    };

    // ── new assessment ───────────────────────────────────────────────────────
    function linksPicker(reg, selected) {
        const sel = new Set(selected || []);
        return `<div class="pv-links">${Object.entries(reg.kinds).map(([k, label]) => {
            const items = reg.items.filter(x => x.kind === k);
            return `<div class="pv-linkgrp"><div class="pv-h">${esc(REG_PLURAL[k] || label)}</div>${items.map(x =>
                `<label class="pv-check"><input type="checkbox" class="pv-linkchk" value="${x.id}" ${sel.has(x.id) ? "checked" : ""}> ${esc(x.name)}</label>`).join("")
                || `<span class="pv-muted pv-small">None yet.</span>`}
                ${k === "process" ? `<div class="pv-row" style="margin-top:4px"><input id="pv-quick-proc" placeholder="Add a process" style="flex:1"><button class="pv-btn small" data-act="quickProcess">Add</button></div>` : ""}</div>`;
        }).join("")}</div>`;
    }
    const checkedIds = (sel) => $$(`${sel} .pv-linkchk`).filter(x => x.checked).map(x => Number(x.value));
    function revRow(u, role) {
        return `<div class="pv-rev"><select class="pv-rev-u">${userOptions(u || "")}</select><input class="pv-rev-r" placeholder="Role, e.g. DPO" value="${esc(role || "")}">
            <button class="pv-link danger" data-act="rmRow">Remove</button></div>`;
    }
    A.addRevRow = (el) => document.getElementById(el.dataset.target).insertAdjacentHTML("beforeend", revRow());
    A.rmRow = (el) => el.closest(".pv-rev").remove();
    const readRevs = (id) => $$(`#${id} .pv-rev`).map(r => ({ username: r.querySelector(".pv-rev-u").value, role: r.querySelector(".pv-rev-r").value.trim() || "Reviewer" })).filter(x => x.username);

    A.newAssessment = async (el) => {
        const kind = el.dataset.kind || "";
        const [t, reg, list] = await Promise.all([call("GET", "/templates"), call("GET", "/registers"), call("GET", "/assessments")]);
        const usable = t.templates.filter(x => x.version > 0 && (!kind || x.kind === kind));
        if (!usable.length) throw new Error("No published questionnaire: publish one under Questionnaires first.");
        pv._new = { templates: usable, list: list.items, reg };
        const preset = el.dataset.link ? [Number(el.dataset.link)] : [];
        const body = `<div class="pv-form">
            <label>Questionnaire<select id="pvn-tpl" data-chg="newTpl">${usable.map(x => `<option value="${x.id}" data-kind="${x.kind}" ${el.dataset.code === x.code ? "selected" : ""}>${esc(x.name)} - v${x.version} (${esc(x.kind_label)}, ${x.questions} questions)</option>`).join("")}</select></label>
            <label>Title<input id="pvn-title" value="${esc(el.dataset.title || "")}" placeholder="e.g. Retail loans - DPDP readiness FY 2026-27"></label>
            <div class="pv-grid2">
                <label>Owner<select id="pvn-owner">${userOptions(pv.me, null)}</select></label>
                <label>Approver<select id="pvn-approver">${userOptions("", "(none: any auditor or admin)")}</select></label>
                <label>Due date<input type="date" id="pvn-due"></label>
                <label>Repeat<select id="pvn-rec">${options(RECURRENCE, "none")}</select></label>
            </div>
            <div><div class="pv-h">Reviewers (each approves in their role)</div><div id="pvn-revs" style="margin-top:6px"></div>
                <button class="pv-link" data-act="addRevRow" data-target="pvn-revs">+ Add reviewer</button></div>
            <label>Pre-fill the answers from<select id="pvn-prefill"></select></label>
            <label>Consent reference (optional)<input id="pvn-consent" placeholder="e.g. the consent notice or artefact ID"></label>
            <div><div class="pv-h">What it covers</div><div class="pv-muted" id="pvn-note"></div><div id="pvn-links" style="margin-top:6px">${linksPicker(reg, preset)}</div></div>
        </div>`;
        modal(kind === "dpia" ? "New DPIA" : "New assessment", body, {
            wide: true, foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="createAssessment" id="pvn-create">Create</button>`
        });
        C.newTpl();
    };
    C.newTpl = () => {
        const sel = document.getElementById("pvn-tpl");
        if (!sel || !pv._new) return;
        const tid = Number(sel.value);
        const kind = sel.selectedOptions[0] ? sel.selectedOptions[0].dataset.kind : "";
        const prev = pv._new.list.filter(x => x.template_id === tid);
        document.getElementById("pvn-prefill").innerHTML = `<option value="">(start empty)</option>` + prev.map(x =>
            `<option value="${x.id}">#${x.id} ${esc(x.title)} - ${esc(x.status_label)}</option>`).join("");
        document.getElementById("pvn-note").textContent = kind === "dpia"
            ? "A DPIA is tagged with the business process it assesses: tick at least one. Link the personal data, Data Processors and purposes too."
            : "Optional: link business processes, personal data, Data Processors and purposes.";
    };
    A.quickProcess = async () => {
        const name = val("pv-quick-proc");
        if (name.length < 2) throw new Error("Name the business process.");
        const r = await call("POST", "/registers", { kind: "process", name });
        const keep = checkedIds("#pvn-links").concat([r.id]);
        const reg = await call("GET", "/registers");
        if (pv._new) pv._new.reg = reg;
        document.getElementById("pvn-links").innerHTML = linksPicker(reg, keep);
        toast(`Process "${name}" added`);
    };
    A.createAssessment = async () => {
        const body = {
            template_id: Number(val("pvn-tpl")), title: val("pvn-title"), owner: val("pvn-owner") || null,
            approver: val("pvn-approver") || null, reviewers: readRevs("pvn-revs"), due_date: val("pvn-due") || null,
            recurrence: val("pvn-rec") || "none", prefill_from: Number(val("pvn-prefill")) || null,
            link_ids: checkedIds("#pvn-links"), consent_ref: val("pvn-consent") || null,
        };
        if (body.title.length < 2) throw new Error("Give it a title.");
        const d = await call("POST", "/assessments", body);
        closeModal();
        toast(`${d.kind_label} #${d.id} created`);
        openAssessment(d.id, "questions");
    };

    // ── one assessment ───────────────────────────────────────────────────────
    function openAssessment(id, tab) {
        pv.view = "assessment";
        pv.aid = id;
        pv.tab = tab || "questions";
        pv.openComments = {};
        pv.current = null;
        return render();
    }
    A.openA = (el) => openAssessment(Number(el.dataset.id));
    function showAssessment(d) { pv.current = d; pv.fresh = true; return renderView(); }

    VIEWS.assessment = async () => {
        let d = pv.current;
        if (!pv.fresh || !d || d.id !== pv.aid) d = await call("GET", `/assessments/${pv.aid}`);
        pv.fresh = false;
        pv.current = d;
        let events = null;
        if (pv.tab === "history") events = (await call("GET", `/assessments/${pv.aid}/events`)).events;
        return assessmentHtml(d, events);
    };

    function assessmentHtml(d, events) {
        const p = d.permissions;
        const needed = d.reviewers.map(r => r.username).concat(d.approver && !d.reviewers.some(r => r.username === d.approver) ? [d.approver] : []);
        const done = new Set(d.approvals.map(a => a.username));
        let h = `<div><button class="pv-link" data-act="nav" data-view="${parentView()}">&larr; Back</button></div>
        <div class="pv-card"><div class="pv-headrow"><h2 class="pv-title">${esc(d.title)}</h2>${pill(d.status, d.status_label)}
            <span class="pv-tag">${esc(d.kind_label)} #${d.id}</span>${d.recurrence !== "none" ? `<span class="pv-tag">${esc(d.recurrence_label)}</span>` : ""}</div>
            <div class="pv-muted">${esc(d.template.name)} - version ${d.template.version}${d.template.latest > d.template.version ? ` (the questionnaire is now at v${d.template.latest})` : ""}
            &middot; Owner ${esc(d.owner)}${d.due_date ? ` &middot; Due <span class="${d.overdue ? "pv-red" : ""}">${day(d.due_date)}${d.overdue ? " (overdue)" : ""}</span>` : ""}
            ${d.next_run_at ? ` &middot; Next run ${fmt(d.next_run_at, false)}` : ""}${d.consent_ref ? ` &middot; Consent ref ${esc(d.consent_ref)}` : ""}</div>
            <div class="pv-kpis">
                <div class="pv-kpi"><b>${d.progress.answered}/${d.progress.total}</b><span>Answered (${d.progress.percent}%)</span><div class="pv-bar"><div style="width:${d.progress.percent}%"></div></div></div>
                <div class="pv-kpi"><b>${d.score == null ? "-" : d.score}</b><span>Risk score (0-100) ${d.score_level ? lvl(d.score_level, d.score_color) : ""}</span></div>
                <div class="pv-kpi"><b>${d.risks.length}</b><span>Risks${d.risk_summary.max_residual_level ? ` - highest after treatment: ${esc(d.risk_summary.max_residual_level)}` : ""}</span></div>
                <div class="pv-kpi"><b>${d.approvals.length}/${needed.length || 1}</b><span>Approvals${needed.length ? ": " + needed.map(u => `${esc(u)}${done.has(u) ? " ✓" : ""}`).join(", ") : " (any auditor or admin)"}</span></div>
            </div>`;
        if (d.needs_review) h += `<div class="pv-banner warn"><b>Needs re-assessment.</b> ${esc(d.review_reason)} ${p.reassess ? `<button class="pv-btn small" data-act="wf" data-step="reassess">Re-assess now</button>` : ""}</div>`;
        if (d.maker_checker_note) h += `<div class="pv-banner info">${esc(d.maker_checker_note)}</div>`;
        if (d.parent_id) h += `<div class="pv-banner info">Started from <button class="pv-link" data-act="openA" data-id="${d.parent_id}">#${d.parent_id}</button>: ${esc(d.trigger_reason)}</div>`;
        if (d.previous_id) h += `<div class="pv-banner info">Follows <button class="pv-link" data-act="openA" data-id="${d.previous_id}">#${d.previous_id}</button>: its answers were copied in where they still fit (marked pre-filled).</div>`;
        if (d.children.length) h += `<div class="pv-banner info">Follow-up assessments: ${d.children.map(c => `<button class="pv-link" data-act="openA" data-id="${c.id}">#${c.id} ${esc(c.title)}</button> ${pill(c.status, c.status)}`).join(" ")}</div>`;
        h += actionsHtml(d) + `</div>`;
        const tabs = [["questions", "Questions"]].concat(pv.staff ? [["assign", "Respondents"]] : [])
            .concat([["risks", `Risks (${d.risks.length})`], ["files", `Links & files (${d.links.length + d.attachments.length})`], ["history", "History"]]);
        h += `<div class="pv-subtabs">${tabs.map(([k, l]) => `<button class="${pv.tab === k ? "on" : ""}" data-act="aTab" data-tab="${k}">${l}</button>`).join("")}</div>`;
        if (pv.tab === "assign" && pv.staff) h += assignHtml(d);
        else if (pv.tab === "risks") h += risksHtml(d);
        else if (pv.tab === "files") h += filesHtml(d);
        else if (pv.tab === "history") h += historyHtml(d, events || []);
        else h += questionsHtml(d);
        return h;
    }
    A.aTab = (el) => { pv.tab = el.dataset.tab; pv.fresh = true; renderView(); };

    function actionsHtml(d) {
        const p = d.permissions, b = [];
        if (p.send) b.push(`<button class="pv-btn primary" data-act="wf" data-step="send">Send to respondents</button>`);
        if (p.submit) b.push(`<button class="pv-btn primary" data-act="wf" data-step="submit">Submit</button>`);
        if (p.start_review) b.push(`<button class="pv-btn" data-act="wf" data-step="start-review">Start review</button>`);
        if (p.approve) b.push(`<button class="pv-btn primary" data-act="wf" data-step="approve">Approve</button>`);
        if (p.return) b.push(`<button class="pv-btn" data-act="returnA">Return to respondents</button>`);
        if (p.reassess) b.push(`<button class="pv-btn" data-act="wf" data-step="reassess">Re-assess</button>`);
        if (pv.staff && d.status !== "cancelled") b.push(`<button class="pv-btn" data-act="followUp">Start a follow-up assessment</button>`);
        if (p.manage) b.push(`<button class="pv-btn" data-act="editA">Edit details</button>`);
        b.push(`<span class="pv-sep"></span><span class="pv-muted">Export</span>
            <button class="pv-btn small" data-act="exportA" data-fmt="pdf">PDF</button><button class="pv-btn small" data-act="exportA" data-fmt="docx">Word</button>
            <button class="pv-btn small" data-act="exportA" data-fmt="csv">CSV</button>`);
        if (p.cancel) b.push(`<button class="pv-btn small danger" data-act="wf" data-step="cancel">Cancel</button>`);
        return `<div class="pv-actions">${b.join("")}</div>`;
    }

    A.wf = async (el) => {
        const step = el.dataset.step;
        if (step === "cancel" && !confirm("Cancel this assessment? It stays in the list as cancelled.")) return;
        await pv.saving;
        const d = await call("POST", `/assessments/${pv.aid}/${step}`);
        const msg = {
            send: "Sent: the respondents are told", submit: "Submitted for review", "start-review": "Review started",
            approve: d.status === "approved" ? "Approved" : "Your approval is recorded; the others are told",
            reassess: `Re-assessment #${d.id} started, pre-filled`, cancel: "Cancelled",
        }[step];
        toast(msg || "Done");
        if (step === "reassess") return openAssessment(d.id);
        if (step === "submit" && d.children && d.children.length) toast(`The answers started ${d.children.length} follow-up assessment(s)`, "info");
        showAssessment(d);
    };
    A.returnA = async () => {
        const reason = await ask("Return to the respondents", "What needs to change? The respondents see this as a comment.", { ok: "Return" });
        if (!reason) return;
        showAssessment(await call("POST", `/assessments/${pv.aid}/return`, { reason }));
        toast("Returned to the respondents");
    };
    A.exportA = (el) => download(`/assessments/${pv.aid}/export?format=${el.dataset.fmt}`);

    A.editA = async () => {
        const d = pv.current;
        const body = `<div class="pv-form"><label>Title<input id="pve-title" value="${esc(d.title)}"></label>
            <div class="pv-grid2"><label>Owner<select id="pve-owner">${userOptions(d.owner, null)}</select></label>
            <label>Approver<select id="pve-approver">${userOptions(d.approver, "(none: any auditor or admin)")}</select></label>
            <label>Due date<input type="date" id="pve-due" value="${esc(d.due_date)}"></label>
            <label>Repeat<select id="pve-rec">${options(RECURRENCE, d.recurrence)}</select></label></div>
            <div><div class="pv-h">Reviewers</div><div id="pve-revs" style="margin-top:6px">${d.reviewers.map(r => revRow(r.username, r.role)).join("")}</div>
            <button class="pv-link" data-act="addRevRow" data-target="pve-revs">+ Add reviewer</button></div>
            <label>Consent reference<input id="pve-consent" value="${esc(d.consent_ref)}"></label></div>`;
        modal("Edit details", body, { foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="saveA">Save</button>` });
    };
    A.saveA = async () => {
        const body = { title: val("pve-title"), owner: val("pve-owner"), approver: val("pve-approver"), reviewers: readRevs("pve-revs"),
            due_date: val("pve-due"), recurrence: val("pve-rec"), consent_ref: val("pve-consent") };
        const d = await call("PUT", `/assessments/${pv.aid}`, body);
        closeModal();
        toast("Saved");
        showAssessment(d);
    };

    A.followUp = async () => {
        const t = await call("GET", "/templates");
        const usable = t.templates.filter(x => x.version > 0);
        modal("Start a follow-up assessment", `<div class="pv-form">
            <label>Questionnaire<select id="pvf-tpl">${usable.map(x => `<option value="${x.id}">${esc(x.name)} (${esc(x.kind_label)})</option>`).join("")}</select></label>
            <label>Title (optional)<input id="pvf-title" placeholder="Defaults to the questionnaire's name, for this assessment"></label>
            <label>Why<input id="pvf-reason" value="Started from the review"></label></div>`,
            { foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="doFollowUp">Start</button>` });
    };
    A.doFollowUp = async () => {
        const d = await call("POST", `/assessments/${pv.aid}/trigger`, { template_id: Number(val("pvf-tpl")), title: val("pvf-title") || null, reason: val("pvf-reason") || "Started by hand" });
        closeModal();
        toast(`#${d.id} started`);
        openAssessment(d.id);
    };

    // questions
    function questionsHtml(d) {
        const vis = new Set(d.visible);
        const can = d.permissions.answer;
        const canKey = (k) => can === "all" || (Array.isArray(can) && can.includes(k));
        const files = {};
        for (const f of d.attachments) (files[f.question_key || "_"] = files[f.question_key || "_"] || []).push(f);
        let h = "";
        const anyEdit = can === "all" || (Array.isArray(can) && can.length);
        if (anyEdit && d.missing.length) h += `<div class="pv-banner info">${d.missing.length} required question(s) still to answer (marked with a dot). Answers save as you go.</div>`;
        if (!anyEdit && ["draft", "sent", "in_progress", "returned"].includes(d.status) && !pv.staff) h += `<div class="pv-banner info">No question here is assigned to you; you can read and comment.</div>`;
        for (const s of d.content.sections) {
            const qs = s.questions.filter(q => vis.has(q.key));
            const hidden = s.questions.length - qs.length;
            h += `<div class="pv-card"><div class="pv-card-h">${esc(s.title)}</div>${s.description ? `<div class="pv-muted">${esc(s.description)}</div>` : ""}`;
            for (const q of qs) h += questionHtml(d, q, canKey(q.key), files[q.key] || []);
            if (hidden) h += `<div class="pv-muted pv-small">${hidden} question(s) not shown for these answers.</div>`;
            h += `</div>`;
        }
        return h;
    }
    const fileChip = (f) => `<button class="pv-file" data-act="dlFile" data-id="${f.id}" title="${esc(f.uploaded_by)}, ${fmt(f.uploaded_at)}">${esc(f.filename)}</button>`;
    function questionHtml(d, q, editable, files) {
        const a = d.answers[q.key] || {};
        const v = a.value;
        const dis = editable ? "" : "disabled";
        const name = `pva-${q.key}`;
        let input = "";
        if (q.type === "yes_no" || q.type === "single") {
            input = q.options.map(o => `<label class="pv-opt"><input type="radio" name="${name}" value="${esc(o.value)}" data-chg="ans" data-key="${esc(q.key)}" ${String(v) === o.value ? "checked" : ""} ${dis}> ${esc(o.label)}</label>`).join("");
        } else if (q.type === "multi") {
            const vs = Array.isArray(v) ? v : [];
            input = q.options.map(o => `<label class="pv-opt"><input type="checkbox" value="${esc(o.value)}" data-chg="ansMulti" data-key="${esc(q.key)}" ${vs.includes(o.value) ? "checked" : ""} ${dis}> ${esc(o.label)}</label>`).join("");
        } else if (q.type === "text") {
            input = `<textarea rows="2" data-chg="ans" data-key="${esc(q.key)}" ${dis} placeholder="${editable ? "Type the answer" : ""}">${esc(v || "")}</textarea>`;
        } else if (q.type === "number") {
            input = `<input type="number" data-chg="ans" data-key="${esc(q.key)}" value="${v == null ? "" : esc(v)}" ${q.min != null ? `min="${q.min}"` : ""} ${q.max != null ? `max="${q.max}"` : ""} ${dis}>`;
        } else if (q.type === "date") {
            input = `<input type="date" data-chg="ans" data-key="${esc(q.key)}" value="${esc(v || "")}" ${dis}>`;
        } else if (q.type === "file") {
            input = `<div class="pv-files">${files.map(fileChip).join("") || `<span class="pv-muted">No file yet.</span>`}
                ${editable && d.permissions.attach ? `<input type="file" data-chg="upload" data-key="${esc(q.key)}">` : ""}</div>`;
        }
        const extraFiles = q.type !== "file" && files.length ? `<div class="pv-files">${files.map(fileChip).join("")}</div>` : "";
        const attach = q.type !== "file" && editable && d.permissions.attach
            ? `<label class="pv-link" style="cursor:pointer">Attach a file<input type="file" hidden data-chg="upload" data-key="${esc(q.key)}"></label>` : "";
        const who = (d.assignees[q.key] || []).join(", ");
        const meta = [who ? `Assigned to ${esc(who)}` : "",
            a.answered_by ? `Answered by ${esc(a.answered_by)}${a.source === "previous" ? " (pre-filled)" : ""}, ${fmt(a.answered_at)}` : "",
            a.reviewed_by ? `<span class="pv-ok">Reviewed by ${esc(a.reviewed_by)}</span>` : ""].filter(Boolean).join(" &middot; ");
        const reviewed = d.permissions.review_items && d.answers[q.key]
            ? `<label class="pv-check"><input type="checkbox" data-chg="reviewed" data-key="${esc(q.key)}" ${a.reviewed_by ? "checked" : ""}> Reviewed</label>` : "";
        const nC = d.comment_counts[q.key] || 0;
        return `<div class="pv-q ${d.missing.includes(q.key) ? "missing" : ""}" id="pvq-${esc(q.key)}" data-qkey="${esc(q.key)}">
            <div class="pv-q-text">${esc(q.text)}${q.required ? ` <span class="pv-req" title="Required">*</span>` : ""}${q.reference ? `<span class="pv-ref">${esc(q.reference)}</span>` : ""}</div>
            ${q.help ? `<div class="pv-muted pv-small">${esc(q.help)}</div>` : ""}
            <div class="pv-q-in">${input}</div>${extraFiles}
            <div class="pv-q-meta">${meta}${attach}${reviewed}<button class="pv-link" data-act="toggleComments" data-key="${esc(q.key)}">Comments (${nC})</button></div>
            <div class="pv-comments" id="pvc-${esc(q.key)}" ${pv.openComments[q.key] ? "" : "hidden"}></div></div>`;
    }

    async function saveAnswers(answers) {
        const job = call("POST", `/assessments/${pv.aid}/answers`, { answers });
        pv.saving = job.catch(() => null);
        const d = await job;
        await showAssessment(d);
    }
    C.ans = (el) => {
        let v = el.value;
        if (el.type === "number") v = v === "" ? null : Number(v);
        else if (v === "") v = null;
        return saveAnswers({ [el.dataset.key]: v });
    };
    C.ansMulti = (el) => {
        const key = el.dataset.key;
        const vals = $$(`input[data-chg="ansMulti"]`).filter(x => x.dataset.key === key && x.checked).map(x => x.value);
        return saveAnswers({ [key]: vals.length ? vals : null });
    };
    C.upload = async (el) => {
        const f = el.files && el.files[0];
        if (!f) return;
        const fd = new FormData();
        fd.append("file", f);
        if (el.dataset.key) fd.append("question_key", el.dataset.key);
        const d = await call("POST", `/assessments/${pv.aid}/attachments`, fd);
        toast(`${f.name} attached`);
        showAssessment(d);
    };
    C.reviewed = async (el) => showAssessment(await call("POST", `/assessments/${pv.aid}/review-items`, { keys: [el.dataset.key], reviewed: el.checked }));
    A.dlFile = (el) => download(`/attachments/${el.dataset.id}`);
    A.rmFile = async (el) => {
        if (!confirm("Remove this file?")) return;
        showAssessment(await call("DELETE", `/attachments/${el.dataset.id}`));
    };

    A.toggleComments = async (el) => {
        const key = el.dataset.key;
        const box = document.getElementById("pvc-" + key);
        if (!box) return;
        if (!box.hidden) { box.hidden = true; delete pv.openComments[key]; return; }
        pv.openComments[key] = true;
        box.hidden = false;
        await loadComments(key);
    };
    async function loadComments(key) {
        const box = document.getElementById("pvc-" + key);
        if (!box || !pv.current) return;
        const r = await call("GET", `/assessments/${pv.aid}/comments?question_key=${encodeURIComponent(key)}`);
        box.innerHTML = (r.comments.map(c => `<div class="pv-cmt"><b>${esc(c.author)}</b> <span class="pv-muted pv-small">${fmt(c.created_at)}</span><div>${esc(c.body)}</div></div>`).join("")
            || `<div class="pv-muted pv-small">No comments yet.</div>`)
            + (pv.current.permissions.comment ? `<div class="pv-cmt-new"><textarea rows="2" id="pvcn-${esc(key)}" placeholder="Write a comment"></textarea>
               <button class="pv-btn small" data-act="postComment" data-key="${esc(key)}">Post</button></div>` : "");
    }
    A.postComment = async (el) => {
        const key = el.dataset.key;
        const t = document.getElementById("pvcn-" + key);
        const body = t ? t.value.trim() : "";
        if (!body) throw new Error("Write the comment first.");
        await call("POST", `/assessments/${pv.aid}/comments`, { question_key: key === "_" ? null : key, body });
        pv.openComments[key] = true;
        showAssessment(await call("GET", `/assessments/${pv.aid}`));
        toast("Comment added");
    };

    // respondents
    function assignHtml(d) {
        const closed = ["approved", "cancelled"].includes(d.status);
        const bySec = {}, byQ = {};
        for (const x of d.assignments) (x.scope === "section" ? bySec : byQ)[x.key] = x.assignee;
        let h = `<div class="pv-card"><div class="pv-muted">Give each section to the person who answers it, and a single question to someone else where needed:
            several respondents answer one questionnaire together. They are told when it is sent, and reminded before the due date.</div>
            <div class="pv-table-wrap"><table class="pv-table"><thead><tr><th>Section / question</th><th style="width:260px">Respondent</th></tr></thead><tbody>`;
        for (const s of d.content.sections) {
            h += `<tr><td><b>${esc(s.title)}</b></td><td><select class="pv-asg" data-scope="section" data-key="${esc(s.key)}" ${closed ? "disabled" : ""}>${userOptions(bySec[s.key] || "", "(nobody)")}</select></td></tr>`;
            for (const q of s.questions) h += `<tr><td class="pv-indent">${esc(q.text)}</td><td><select class="pv-asg" data-scope="question" data-key="${esc(q.key)}" ${closed ? "disabled" : ""}>${userOptions(byQ[q.key] || "", "(as the section)")}</select></td></tr>`;
        }
        h += `</tbody></table></div>${closed ? "" : `<div class="pv-actions"><button class="pv-btn primary" data-act="saveAssign">Save respondents</button></div>`}</div>`;
        return h;
    }
    A.saveAssign = async () => {
        const list = $$(".pv-asg").filter(s => s.value).map(s => ({ scope: s.dataset.scope, key: s.dataset.key, assignee: s.value }));
        await showAssessment(await call("PUT", `/assessments/${pv.aid}/assignments`, { assignments: list }));
        toast("Respondents saved");
    };

    // risks
    function heatGrid(risks, residual) {
        const g = [0, 1, 2, 3, 4].map(() => [0, 0, 0, 0, 0]);
        for (const r of risks) {
            const l = residual ? (r.residual_likelihood || r.likelihood) : r.likelihood;
            const i = residual ? (r.residual_impact || r.impact) : r.impact;
            g[Math.min(5, Math.max(1, i)) - 1][Math.min(5, Math.max(1, l)) - 1] += 1;
        }
        return g;
    }
    function heatHtml(grid, cfg, title) {
        let h = `<div class="pv-heat"><div class="pv-h">${esc(title)}</div><table><tbody>`;
        for (let i = 5; i >= 1; i--) {
            h += `<tr><th class="pv-heat-y">${i} ${esc(cfg.impact_labels[i - 1])}</th>`;
            for (let l = 1; l <= 5; l++) {
                const n = grid[i - 1][l - 1], lv = levelOf(l * i, cfg);
                h += `<td style="background:${lv.color}${n ? "" : "40"}" title="Likelihood ${l} x impact ${i} = ${l * i} (${esc(lv.name)})" data-cell="${l}x${i}">${n || ""}</td>`;
            }
            h += `</tr>`;
        }
        h += `<tr><th></th>${[1, 2, 3, 4, 5].map(l => `<th class="pv-heat-x">${l}<br>${esc(cfg.likelihood_labels[l - 1])}</th>`).join("")}</tr></tbody></table>
            <div class="pv-muted pv-small">Rows: impact. Columns: likelihood. The number is how many risks sit in the cell.</div></div>`;
        return h;
    }
    function riskRows(risks, withAssessment) {
        let h = `<div class="pv-table-wrap"><table class="pv-table" id="pv-risk-table"><thead><tr><th>Risk</th>${withAssessment ? "<th>Assessment</th>" : ""}<th>Category</th><th>Inherent</th>
            <th>Treatment</th><th>Owner / due</th><th>Residual</th><th>Status</th><th></th></tr></thead><tbody>`;
        for (const r of risks) {
            h += `<tr><td><b>${esc(r.title)}</b>${r.auto ? ` <span class="pv-tag" title="${esc(r.description)}">from an answer</span>` : ""}</td>
                ${withAssessment ? `<td><button class="pv-link" data-act="openA" data-id="${r.assessment_id}">${esc(r.assessment_title)}</button></td>` : ""}
                <td>${esc(r.category || "-")}</td><td>L${r.likelihood} x I${r.impact} = ${r.inherent} ${lvl(r.inherent_level, r.inherent_color)}</td>
                <td>${esc(r.mitigation || "-")}</td><td>${esc(r.owner || "-")}${r.due_date ? `<div class="pv-muted">${day(r.due_date)}</div>` : ""}</td>
                <td>${r.residual ? `${r.residual} ${lvl(r.residual_level, r.residual_color)}` : `<span class="pv-muted">not set</span>`}</td>
                <td>${pill(r.status, r.status_label)}</td><td>${pv.staff ? `<button class="pv-link" data-act="editRisk" data-id="${r.id}">Treat / edit</button>` : ""}</td></tr>`;
        }
        if (!risks.length) h += `<tr><td colspan="9" class="pv-muted">No risks recorded. Answers with a risk raise theirs when the assessment is submitted.</td></tr>`;
        return h + `</tbody></table></div>`;
    }
    function risksHtml(d) {
        pv.risks = d.risks;
        const cfg = d.config;
        return `<div class="pv-card"><div class="pv-card-h"><span>Risk register of this assessment</span>
            ${d.permissions.risks ? `<button class="pv-btn" data-act="addRisk">Add a risk</button>` : ""}</div>${riskRows(d.risks, false)}</div>
            <div class="pv-card"><div class="pv-heats">${heatHtml(heatGrid(d.risks, false), cfg, "Inherent risk (before treatment)")}
            ${heatHtml(heatGrid(d.risks, true), cfg, "Residual risk (after treatment)")}</div></div>`;
    }
    function riskForm(r) {
        const cfg = pv.settings.risk;
        const sc = (labels, sel, blank) => (blank ? `<option value="">(not set)</option>` : "") + labels.map((l, i) => `<option value="${i + 1}" ${Number(sel) === i + 1 ? "selected" : ""}>${i + 1} - ${esc(l)}</option>`).join("");
        return `<div class="pv-form"><label>Risk<input id="pvr-title" value="${esc(r.title || "")}"></label>
            <div class="pv-grid2"><label>Category<input id="pvr-cat" value="${esc(r.category || "")}"></label>
            <label>Status<select id="pvr-status">${options(RISK_STATUS, r.status || "open")}</select></label>
            <label>Likelihood<select id="pvr-l">${sc(cfg.likelihood_labels, r.likelihood || 3)}</select></label>
            <label>Impact<select id="pvr-i">${sc(cfg.impact_labels, r.impact || 3)}</select></label></div>
            <label>Description<textarea id="pvr-desc" rows="2">${esc(r.description || "")}</textarea></label>
            <div class="pv-h">Treatment</div>
            <label>Mitigation<textarea id="pvr-mit" rows="2" placeholder="What is done to reduce it">${esc(r.mitigation || "")}</textarea></label>
            <div class="pv-grid2"><label>Risk owner<select id="pvr-owner">${userOptions(r.owner || "")}</select></label>
            <label>Due date<input type="date" id="pvr-due" value="${esc(r.due_date || "")}"></label>
            <label>Residual likelihood<select id="pvr-rl">${sc(cfg.likelihood_labels, r.residual_likelihood, true)}</select></label>
            <label>Residual impact<select id="pvr-ri">${sc(cfg.impact_labels, r.residual_impact, true)}</select></label></div>
            <label>Why it is accepted (needed to accept a risk)<textarea id="pvr-note" rows="2">${esc(r.acceptance_note || "")}</textarea></label></div>`;
    }
    A.addRisk = () => modal("Add a risk", riskForm({}), { foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="saveRisk">Add</button>` });
    A.editRisk = (el) => {
        const r = pv.risks.find(x => x.id === Number(el.dataset.id));
        if (!r) return;
        modal(`Risk #${r.id}`, riskForm(r) + (r.auto ? `<div class="pv-muted">${esc(r.description)}</div>` : ""),
            { foot: `${r.auto ? "" : `<button class="pv-btn danger" data-act="delRisk" data-id="${r.id}">Remove</button><span class="pv-sep"></span>`}
                <button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="saveRisk" data-id="${r.id}">Save</button>` });
    };
    A.saveRisk = async (el) => {
        const id = Number(el.dataset.id || 0);
        const rl = val("pvr-rl"), ri = val("pvr-ri");
        const body = { title: val("pvr-title"), category: val("pvr-cat"), likelihood: Number(val("pvr-l")), impact: Number(val("pvr-i")),
            description: val("pvr-desc"), mitigation: val("pvr-mit"), owner: val("pvr-owner"), due_date: val("pvr-due"), acceptance_note: val("pvr-note") };
        if (rl || ri) { body.residual_likelihood = Number(rl || val("pvr-l")); body.residual_impact = Number(ri || val("pvr-i")); }
        else body.clear_residual = true;
        const status = val("pvr-status");
        if (id) body.status = status;
        if (id) await call("PUT", `/risks/${id}`, body);
        else {
            const r = await call("POST", `/assessments/${pv.aid}/risks`, body);
            if (status !== "open") await call("PUT", `/risks/${r.id}`, { status });
        }
        closeModal();
        toast(id ? "Risk saved" : "Risk added");
        if (pv.view === "assessment") showAssessment(await call("GET", `/assessments/${pv.aid}`)); else renderView();
    };
    A.delRisk = async (el) => {
        if (!confirm("Remove this risk?")) return;
        await call("DELETE", `/risks/${el.dataset.id}`);
        closeModal();
        if (pv.view === "assessment") showAssessment(await call("GET", `/assessments/${pv.aid}`)); else renderView();
    };

    // links and files
    function filesHtml(d) {
        const groups = {};
        for (const l of d.links) (groups[l.kind_label] = groups[l.kind_label] || []).push(l.name);
        const closed = ["approved", "cancelled"].includes(d.status);
        const qtext = {};
        for (const s of d.content.sections) for (const q of s.questions) qtext[q.key] = q.text;
        let h = `<div class="pv-card"><div class="pv-card-h"><span>What it covers</span>${pv.staff && !closed ? `<button class="pv-btn" data-act="editLinks">Change links</button>` : ""}</div>
            ${Object.keys(groups).length ? `<table class="pv-table"><tbody>${Object.entries(groups).map(([k, n]) => `<tr><td style="width:200px"><b>${esc(k)}</b></td><td>${n.map(esc).join("; ")}</td></tr>`).join("")}</tbody></table>`
            : `<div class="pv-muted">Not linked to any business process, personal data, Data Processor or purpose.</div>`}</div>`;
        h += `<div class="pv-card"><div class="pv-card-h"><span>Supporting documents</span>
            ${d.permissions.attach ? `<label class="pv-btn" style="cursor:pointer">Upload a document<input type="file" hidden data-chg="upload"></label>` : ""}</div>
            <div class="pv-muted">Architecture diagrams, policies, contracts, screenshots - up to 20 MB each.</div>
            <div class="pv-table-wrap"><table class="pv-table" id="pv-file-table"><thead><tr><th>File</th><th>For</th><th>Added by</th><th>Size</th><th></th></tr></thead><tbody>
            ${d.attachments.map(f => `<tr><td>${fileChip(f)}</td><td class="pv-muted">${f.question_key ? esc(qtext[f.question_key] || f.question_key) : "The whole assessment"}</td>
                <td>${esc(f.uploaded_by)}<div class="pv-muted">${fmt(f.uploaded_at)}</div></td><td>${kb(f.size)}</td>
                <td>${d.permissions.attach && (pv.staff || f.uploaded_by === pv.me) ? `<button class="pv-link danger" data-act="rmFile" data-id="${f.id}">Remove</button>` : ""}</td></tr>`).join("")
            || `<tr><td colspan="5" class="pv-muted">No documents yet.</td></tr>`}</tbody></table></div></div>`;
        return h;
    }
    A.editLinks = async () => {
        const reg = await call("GET", "/registers");
        modal("What this assessment covers", `<div id="pvl-links">${linksPicker(reg, pv.current.links.map(l => l.id))}</div>`,
            { wide: true, foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="saveLinks">Save</button>` });
        pv._new = { reg, list: [] };
    };
    A.saveLinks = async () => {
        const d = await call("PUT", `/assessments/${pv.aid}/links`, { register_ids: checkedIds("#pvl-links") });
        closeModal();
        toast("Links saved");
        showAssessment(d);
    };

    // history
    function answerText(d, key, value) {
        let q = null;
        for (const s of d.content.sections) for (const x of s.questions) if (x.key === key) q = x;
        if (!q || value == null) return esc(value);
        if (q.options) {
            const lab = Object.fromEntries(q.options.map(o => [o.value, o.label]));
            return esc((Array.isArray(value) ? value : [value]).map(v => lab[v] || v).join("; "));
        }
        return esc(value);
    }
    function historyHtml(d, events) {
        return `<div class="pv-card"><div class="pv-card-h">Comments on the whole assessment (${d.comment_counts["_"] || 0})
                <button class="pv-link" data-act="toggleComments" data-key="_">Show</button></div><div class="pv-comments" id="pvc-_" ${pv.openComments["_"] ? "" : "hidden"}></div></div>
            <div class="pv-card"><div class="pv-card-h">Frozen copies (taken at each submission and approval)</div>
            <table class="pv-table"><thead><tr><th>Version</th><th>Status then</th><th>By</th><th>When</th><th></th></tr></thead><tbody>
            ${d.versions.map(v => `<tr><td>${v.version}</td><td>${esc(v.status)}</td><td>${esc(v.created_by)}</td><td>${fmt(v.created_at)}</td>
                <td><button class="pv-link" data-act="viewVersion" data-v="${v.version}">View</button></td></tr>`).join("") || `<tr><td colspan="5" class="pv-muted">None yet.</td></tr>`}</tbody></table></div>
            <div class="pv-card"><div class="pv-card-h">Audit trail</div><table class="pv-table" id="pv-events"><thead><tr><th style="width:170px">When</th><th style="width:120px">Who</th><th>What</th></tr></thead><tbody>
            ${events.map(e => `<tr><td>${fmt(e.at)}</td><td>${esc(e.actor || "-")}</td><td>${esc(e.text)}</td></tr>`).join("")}</tbody></table></div>`;
    }
    A.viewVersion = async (el) => {
        const v = await call("GET", `/assessments/${pv.aid}/versions/${el.dataset.v}`);
        const d = pv.current;
        let rows = "";
        for (const s of d.content.sections) for (const q of s.questions) if (v.answers[q.key] !== undefined) rows += `<tr><td>${esc(q.text)}</td><td>${answerText(d, q.key, v.answers[q.key])}</td></tr>`;
        modal(`Version ${v.version} - ${v.status}, ${fmt(v.created_at)} by ${v.created_by}`,
            `<table class="pv-table"><thead><tr><th>Question</th><th>Answer</th></tr></thead><tbody>${rows}</tbody></table>
             <div class="pv-h">Risks then</div><table class="pv-table"><tbody>${v.risks.map(r => `<tr><td>${esc(r.title)}</td><td>${r.inherent} ${esc(r.inherent_level)}</td><td>${esc(r.status_label)}</td></tr>`).join("") || `<tr><td class="pv-muted">None</td></tr>`}</tbody></table>`, { wide: true });
    };

    // ── DPIA ─────────────────────────────────────────────────────────────────
    const REC_LABEL = { needed: "DPIA needed - none started", in_progress: "DPIA in progress", covered: "Covered by an approved DPIA", not_needed: "Not needed" };
    VIEWS.dpia = async () => {
        const [rec, m] = await Promise.all([call("GET", "/dpia/recommendations"), call("GET", "/dpia/metrics")]);
        const t = m.time_to_complete_days, mi = m.mitigation;
        const n = (x) => (x == null ? "-" : x);
        let h = `<div class="pv-kpis">${[["DPIAs", m.dpias], ["Approved", t.approved], ["Average days to complete", n(t.average)],
            ["Median days to complete", n(t.median)], ["Average days to submit", n(m.time_to_submit_days.average)],
            ["Risk reduced by mitigation", mi.reduction_percent == null ? "-" : `${mi.reduction_percent}%`],
            ["Risks brought down a level", `${mi.reduced_a_level}/${mi.treated}`]].map(([l, v]) => `<div class="pv-kpi"><b>${v}</b><span>${l}</span></div>`).join("")}</div>`;
        h += `<div class="pv-card"><div class="pv-card-h"><span>Which purposes need a DPIA</span><span class="pv-actions">
            <button class="pv-btn" data-act="nav" data-view="registers">Manage purposes</button>
            <button class="pv-btn" data-act="flagLaw">A law or rule changed: flag DPIAs for re-assessment</button></span></div>
            <div class="pv-muted">Recommended where a purpose involves sensitive personal data, profiling or children, or two other signs (large scale, new technology,
            transfer outside India, tracking); and for every purpose of a Significant Data Fiduciary (Section 10(2)(c), Rule 13). Covered when an approved DPIA from the last 12 months is linked to it.</div>
            <div class="pv-table-wrap"><table class="pv-table" id="pv-rec"><thead><tr><th>Purpose</th><th>DPIA</th><th>Why</th><th>DPIAs linked</th><th>Consent ref</th><th></th></tr></thead><tbody>
            ${rec.items.map(r => `<tr><td><b>${esc(r.purpose)}</b></td><td>${pill(r.state, REC_LABEL[r.state])}</td>
                <td class="pv-muted">${r.reasons.map(esc).join("<br>") || "No high-risk sign."}</td>
                <td>${r.dpias.map(x => `<button class="pv-link" data-act="openA" data-id="${x.id}">#${x.id} ${esc(x.title)}</button> ${pill(x.status, x.status)}`).join("<br>") || "-"}</td>
                <td>${esc(r.consent_ref || "-")}</td>
                <td>${r.state === "needed" ? `<button class="pv-btn small primary" data-act="newAssessment" data-kind="dpia" data-code="dpia-dpdp" data-title="DPIA - ${esc(r.purpose)}" data-link="${r.purpose_id}">Start DPIA</button>` : ""}
                    <button class="pv-link" data-act="traceReg" data-id="${r.purpose_id}">Trace</button></td></tr>`).join("")
            || `<tr><td colspan="6" class="pv-muted">No purposes yet: add them under Registers.</td></tr>`}</tbody></table></div></div>`;
        h += `<div class="pv-card"><div class="pv-card-h">Top risk domains (DPIA risks)</div><table class="pv-table" id="pv-domains"><thead><tr><th>Domain</th><th>Risks</th>
            <th>Average inherent</th><th>Average residual</th><th>Highest level now</th></tr></thead><tbody>
            ${m.top_risk_domains.map(x => `<tr><td>${esc(x.domain)}</td><td>${x.risks}</td><td>${x.avg_inherent}</td><td>${x.avg_residual}</td><td>${esc(x.top_level)}</td></tr>`).join("")
            || `<tr><td colspan="5" class="pv-muted">No DPIA risks yet.</td></tr>`}</tbody></table>
            <div class="pv-muted">Mitigation: ${mi.treated} of ${mi.risks} risks treated; average score ${n(mi.avg_inherent)} before, ${n(mi.avg_residual)} after; ${mi.closed_or_accepted} closed or accepted.</div></div>`;
        h += await listView({ kind: "dpia" });
        return h;
    };
    A.flagLaw = async () => {
        const reason = await ask("Flag approved DPIAs for re-assessment", "What changed (law, rule, regulator's direction)?", { placeholder: "e.g. DPDP Rules amended on ...", ok: "Flag" });
        if (!reason) return;
        const r = await call("POST", "/dpia/flag-review", { reason, kind: "dpia" });
        toast(`${r.flagged} approved DPIA(s) flagged for re-assessment`);
        renderView();
    };

    // ── risk register ────────────────────────────────────────────────────────
    VIEWS.risks = async () => {
        const f = pv.rf;
        const qs = new URLSearchParams();
        for (const [k, v] of Object.entries(f)) if (v) qs.set(k, v);
        const r = await call("GET", "/risks?" + qs.toString());
        pv.risks = r.risks;
        const cfg = r.config;
        const sum = (o) => Object.entries(o).map(([k, v]) => `${esc(k)} ${v}`).join(", ");
        return `<div class="pv-card"><div class="pv-card-h">Risk heat maps</div><div class="pv-filters">
            <select data-chg="rfilter" data-key="status"><option value="">All statuses</option>${options(RISK_STATUS, f.status || "")}</select>
            <select data-chg="rfilter" data-key="level"><option value="">Any level</option>${cfg.levels.map(l => `<option ${l.name === f.level ? "selected" : ""}>${esc(l.name)}</option>`).join("")}</select>
            <select data-chg="rfilter" data-key="category"><option value="">Any category</option>${r.categories.map(c => `<option ${c === f.category ? "selected" : ""}>${esc(c)}</option>`).join("")}</select>
            <select data-chg="rfilter" data-key="kind"><option value="">Assessments and DPIAs</option>${options(KIND_LABELS, f.kind || "")}</select></div>
            <div class="pv-heats">${heatHtml(r.heat_inherent, cfg, "Inherent risk (before treatment)")}${heatHtml(r.heat_residual, cfg, "Residual risk (after treatment)")}</div>
            <div class="pv-muted">Before treatment: ${sum(r.summary.inherent)}. After: ${sum(r.summary.residual)}. Labels and levels are set under Settings.</div></div>
            <div class="pv-card"><div class="pv-card-h">All risks (${r.risks.length})</div>${riskRows(r.risks, true)}</div>`;
    };
    C.rfilter = (el) => { pv.rf[el.dataset.key] = el.value; renderView(); };

    // ── questionnaires (templates) ───────────────────────────────────────────
    VIEWS.templates = async () => {
        const t = await call("GET", "/templates");
        return `<div class="pv-card"><div class="pv-card-h"><span>Questionnaires (${t.templates.length})</span><span class="pv-actions">
            <button class="pv-btn" data-act="importTemplate">Import (Excel, CSV, JSON)</button><button class="pv-btn primary" data-act="newTemplate">New questionnaire</button></span></div>
            <div class="pv-muted">The ones marked "ships" map to the law (DPDP Act and Rules, EU GDPR) and cannot be changed: copy one to adapt it. An assessment keeps the version it started on.</div>
            <div class="pv-table-wrap"><table class="pv-table" id="pv-templates"><thead><tr><th>Name</th><th>Kind</th><th>Law</th><th>Version</th><th>Questions</th><th>Used by</th><th>Changed</th><th></th></tr></thead><tbody>
            ${t.templates.map(x => `<tr><td><button class="pv-link" data-act="openTemplate" data-id="${x.id}">${esc(x.name)}</button> ${x.built_in ? `<span class="pv-tag">ships</span>` : ""}
                ${x.unpublished_changes ? `<span class="pv-tag" style="color:#d97706">unpublished changes</span>` : ""}</td><td>${esc(x.kind_label)}</td><td>${esc(x.regulation)}</td>
                <td>${x.version ? `v${x.version}` : `<span class="pv-muted">not published</span>`}</td><td>${x.questions}</td><td>${x.in_use}</td><td class="pv-muted">${fmt(x.updated_at)}</td>
                <td style="white-space:nowrap"><button class="pv-link" data-act="copyTemplate" data-id="${x.id}" data-name="${esc(x.name)}">Copy</button>
                &middot; <button class="pv-link" data-act="exportTemplate" data-id="${x.id}" data-fmt="xlsx" data-v="${x.version}">Excel</button>
                &middot; <button class="pv-link" data-act="exportTemplate" data-id="${x.id}" data-fmt="json" data-v="${x.version}">JSON</button>
                ${x.built_in ? "" : `&middot; <button class="pv-link danger" data-act="delTemplate" data-id="${x.id}">Remove</button>`}</td></tr>`).join("")}</tbody></table></div></div>`;
    };
    A.openTemplate = (el) => { pv.view = "designer"; pv.tid = Number(el.dataset.id); pv.designer = null; render(); };
    A.exportTemplate = (el) => download(`/templates/${el.dataset.id}/export?format=${el.dataset.fmt}&version=${el.dataset.v || 0}`);
    A.newTemplate = () => modal("New questionnaire", `<div class="pv-form"><label>Name<input id="pvt-name" placeholder="e.g. Branch CCTV privacy check"></label>
        <div class="pv-grid2"><label>Kind<select id="pvt-kind">${options(KIND_LABELS, "assessment")}</select></label><label>Law / standard<input id="pvt-reg" value="Custom"></label></div>
        <label>Description<textarea id="pvt-desc" rows="2"></textarea></label></div>`,
        { foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="createTemplate">Create and open</button>` });
    A.createTemplate = async () => {
        const t = await call("POST", "/templates", { name: val("pvt-name"), kind: val("pvt-kind"), regulation: val("pvt-reg") || "Custom", description: val("pvt-desc") });
        closeModal();
        pv.view = "designer"; pv.tid = t.id; pv.designer = null;
        render();
    };
    A.importTemplate = () => modal("Import a questionnaire", `<div class="pv-form">
        <label>File (Excel .xlsx, CSV or JSON)<input type="file" id="pvi-file" accept=".xlsx,.xlsm,.csv,.json"></label>
        <div class="pv-grid2"><label>Name (optional)<input id="pvi-name" placeholder="Defaults to the file's name"></label><label>Kind<select id="pvi-kind">${options(KIND_LABELS, "assessment")}</select></label></div>
        <div class="pv-muted">One row per question. Only a "Question" column is needed; also read: Section, Type (Yes/No, one choice, several choices, text, number, date, file),
        Options ("Yes [0]; Partly [3]; No [6]" - the number is the answer's risk weight), Required, Show if ("q3 = yes"), Reference, Category, Help. Export any questionnaire to see the layout.</div></div>`,
        { foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="doImportTemplate">Import</button>` });
    A.doImportTemplate = async () => {
        const f = document.getElementById("pvi-file").files[0];
        if (!f) throw new Error("Choose the file.");
        const fd = new FormData();
        fd.append("file", f);
        fd.append("name", val("pvi-name"));
        fd.append("kind", val("pvi-kind"));
        const t = await call("POST", "/templates/import", fd);
        closeModal();
        toast(`Imported "${t.name}": ${t.questions} questions in ${t.sections} sections, published as v1`);
        pv.view = "designer"; pv.tid = t.id; pv.designer = null;
        render();
    };
    A.copyTemplate = async (el) => {
        const name = await ask("Copy questionnaire", "Name of the copy", { value: `${el.dataset.name} - copy`, multiline: false, ok: "Copy" });
        if (!name) return;
        const t = await call("POST", `/templates/${el.dataset.id}/copy`, { name });
        toast("Copied");
        pv.view = "designer"; pv.tid = t.id; pv.designer = null;
        render();
    };
    A.delTemplate = async (el) => {
        if (!confirm("Remove this questionnaire? Assessments already started from it keep their copy.")) return;
        await call("DELETE", `/templates/${el.dataset.id}`);
        renderView();
    };

    // designer
    const QTYPES = { yes_no: "Yes / No", single: "One choice", multi: "Several choices", text: "Text", number: "Number", date: "Date", file: "File upload" };
    const OPT_TYPES = ["yes_no", "single", "multi"];
    VIEWS.designer = async () => {
        if (!pv.designer || pv.designer.id !== pv.tid) {
            const t = await call("GET", `/templates/${pv.tid}`);
            pv.designer = { id: t.id, meta: t, content: JSON.parse(JSON.stringify(t.draft)), dirty: false };
        }
        if (!pv._codes) pv._codes = (await call("GET", "/templates")).templates.map(x => ({ code: x.code, name: x.name }));
        return designerHtml(pv.designer);
    };
    function renderDesigner() { const v = document.getElementById("pv-view"); if (v && pv.view === "designer") { const box = scroller(); const top = box ? box.scrollTop : 0; v.innerHTML = designerHtml(pv.designer); if (box) box.scrollTop = top; } }
    function getPath(o, path) { return path.split(".").reduce((x, k) => (x == null ? x : x[k]), o); }
    function setPath(o, path, v) {
        const ks = path.split(".");
        let x = o;
        for (let i = 0; i < ks.length - 1; i++) { if (x[ks[i]] == null) x[ks[i]] = {}; x = x[ks[i]]; }
        x[ks[ks.length - 1]] = v;
    }
    function designerHtml(dz) {
        const m = dz.meta, ro = m.built_in, dis = ro ? "disabled" : "";
        const c = dz.content;
        const optionQs = [];
        let n = 0;
        let h = `<div><button class="pv-link" data-act="nav" data-view="templates">&larr; Questionnaires</button></div>
            <div class="pv-card"><div class="pv-headrow"><h2 class="pv-title">${esc(m.name)}</h2><span class="pv-tag">${esc(m.kind_label)}</span>
            <span class="pv-tag">${m.version ? `published v${m.version}` : "not published"}</span>${ro ? `<span class="pv-tag">ships - read only</span>` : ""}
            ${m.unpublished_changes || dz.dirty ? `<span class="pv-tag" style="color:#d97706">changes not yet published</span>` : ""}</div>
            ${ro ? `<div class="pv-banner info">This questionnaire ships with the product and maps to the law. Copy it to change it.
                <button class="pv-btn small" data-act="copyTemplate" data-id="${m.id}" data-name="${esc(m.name)}">Copy to edit</button></div>`
                : `<div class="pv-grid3"><label class="pv-muted">Name<input id="pvd-name" value="${esc(m.name)}" style="width:100%"></label>
                <label class="pv-muted">Law / standard<input id="pvd-reg" value="${esc(m.regulation)}" style="width:100%"></label>
                <label class="pv-muted">Description<input id="pvd-desc" value="${esc(m.description)}" style="width:100%"></label></div>`}
            <div class="pv-actions">${ro ? "" : `<button class="pv-btn" data-act="dzSave">Save draft</button><button class="pv-btn primary" data-act="dzPublish">Publish</button>`}
            <span class="pv-sep"></span><button class="pv-btn small" data-act="exportTemplate" data-id="${m.id}" data-fmt="xlsx" data-v="0">Excel</button>
            <button class="pv-btn small" data-act="exportTemplate" data-id="${m.id}" data-fmt="json" data-v="0">JSON</button></div></div>`;
        c.sections.forEach((s, si) => {
            const sp = `sections.${si}`;
            h += `<div class="pv-card pv-dsec"><div class="pv-row"><b>Section ${si + 1}</b><input class="grow" data-chg="dz" data-path="${sp}.title" value="${esc(s.title)}" ${dis} placeholder="Section title">
                <span>key</span><input data-chg="dz" data-path="${sp}.key" value="${esc(s.key)}" size="8" ${dis}>
                ${ro ? "" : `<button class="pv-link" data-act="dzMove" data-list="sections" data-i="${si}" data-d="-1">Up</button><button class="pv-link" data-act="dzMove" data-list="sections" data-i="${si}" data-d="1">Down</button>
                <button class="pv-link danger" data-act="dzRemove" data-list="sections" data-i="${si}">Remove section</button>`}</div>
                <input data-chg="dz" data-path="${sp}.description" value="${esc(s.description || "")}" ${dis} placeholder="Description (optional)" style="width:100%">`;
            s.questions.forEach((q, qi) => {
                n += 1;
                const qp = `${sp}.questions.${qi}`;
                h += `<div class="pv-dq" data-qkey="${esc(q.key)}"><div class="pv-row"><b>${n}.</b><input class="grow" data-chg="dz" data-path="${qp}.text" value="${esc(q.text)}" ${dis} placeholder="The question">
                    <select data-chg="dzType" data-path="${qp}.type" ${dis}>${options(QTYPES, q.type)}</select>
                    <label class="pv-check"><input type="checkbox" data-chg="dzBool" data-path="${qp}.required" ${q.required !== false ? "checked" : ""} ${dis}> Required</label>
                    ${ro ? "" : `<button class="pv-link" data-act="dzMove" data-list="${sp}.questions" data-i="${qi}" data-d="-1">Up</button><button class="pv-link" data-act="dzMove" data-list="${sp}.questions" data-i="${qi}" data-d="1">Down</button>
                    <button class="pv-link danger" data-act="dzRemove" data-list="${sp}.questions" data-i="${qi}">Remove</button>`}</div>
                    <div class="pv-row"><span>key</span><input data-chg="dz" data-path="${qp}.key" value="${esc(q.key)}" size="9" ${dis}>
                    <span>reference</span><input data-chg="dz" data-path="${qp}.reference" value="${esc(q.reference || "")}" size="16" ${dis} placeholder="e.g. Section 6">
                    <span>category</span><input data-chg="dz" data-path="${qp}.category" value="${esc(q.category || "")}" size="14" ${dis}>
                    <span>help</span><input class="grow" data-chg="dz" data-path="${qp}.help" value="${esc(q.help || "")}" ${dis}></div>`;
                if (OPT_TYPES.includes(q.type)) {
                    h += `<table class="pv-table pv-otable"><thead><tr><th style="width:110px">Value</th><th>Answer</th><th style="width:70px">Risk weight</th><th>Raises the risk</th>
                        <th style="width:110px">Risk category</th><th style="width:50px">L</th><th style="width:50px">I</th><th style="width:150px">Starts</th><th></th></tr></thead><tbody>`;
                    (q.options || []).forEach((o, oi) => {
                        const op = `${qp}.options.${oi}`, r = o.risk || {};
                        h += `<tr><td><input data-chg="dz" data-path="${op}.value" value="${esc(o.value || "")}" ${dis} placeholder="auto"></td>
                            <td><input data-chg="dz" data-path="${op}.label" value="${esc(o.label || "")}" ${dis}></td>
                            <td><input type="number" min="0" max="100" data-chg="dzNum" data-path="${op}.weight" value="${o.weight == null ? 0 : o.weight}" ${dis}></td>
                            <td><input data-chg="dz" data-path="${op}.risk.title" value="${esc(r.title || "")}" ${dis} placeholder="(none)"></td>
                            <td><input data-chg="dz" data-path="${op}.risk.category" value="${esc(r.category || "")}" ${dis}></td>
                            <td><input type="number" min="1" max="5" data-chg="dzNum" data-path="${op}.risk.likelihood" value="${r.likelihood || ""}" ${dis}></td>
                            <td><input type="number" min="1" max="5" data-chg="dzNum" data-path="${op}.risk.impact" value="${r.impact || ""}" ${dis}></td>
                            <td><select data-chg="dz" data-path="${op}.trigger" ${dis}><option value="">(nothing)</option>${(pv._codes || []).map(x => `<option value="${esc(x.code)}" ${o.trigger === x.code ? "selected" : ""}>${esc(x.name)}</option>`).join("")}</select></td>
                            <td>${ro ? "" : `<button class="pv-link danger" data-act="dzRemove" data-list="${qp}.options" data-i="${oi}">x</button>`}</td></tr>`;
                    });
                    h += `</tbody></table>${ro ? "" : `<div><button class="pv-link" data-act="dzAddOpt" data-path="${qp}">+ Add answer</button></div>`}`;
                }
                if (q.type === "number") h += `<div class="pv-row"><span>min</span><input type="number" data-chg="dzNum" data-path="${qp}.min" value="${q.min == null ? "" : q.min}" ${dis}><span>max</span><input type="number" data-chg="dzNum" data-path="${qp}.max" value="${q.max == null ? "" : q.max}" ${dis}></div>`;
                const cond = q.show_if;
                const refQ = cond ? optionQs.find(x => x.key === cond.question) : null;
                h += `<div class="pv-row"><span>Show only if</span><select data-chg="dzShowQ" data-path="${qp}" ${dis}><option value="">(always shown)</option>
                    ${optionQs.map(x => `<option value="${esc(x.key)}" ${cond && cond.question === x.key ? "selected" : ""}>${esc(x.key)}: ${esc(x.text.slice(0, 60))}</option>`).join("")}</select>
                    ${refQ ? `<span>is</span>${(refQ.options || []).filter(o => o.value).map(o => `<label class="pv-check"><input type="checkbox" data-chg="dzShowV" data-path="${qp}" value="${esc(o.value)}" ${cond.in.includes(o.value) ? "checked" : ""} ${dis}> ${esc(o.label)}</label>`).join("")}` : ""}</div></div>`;
                if (OPT_TYPES.includes(q.type)) optionQs.push(q);
            });
            h += ro ? "" : `<div><button class="pv-btn small" data-act="dzAddQ" data-path="${sp}">+ Add question</button></div>`;
            h += `</div>`;
        });
        if (!ro) h += `<div><button class="pv-btn" data-act="dzAddS">+ Add section</button></div>`;
        if ((c.derived_risks || []).length) h += `<div class="pv-muted">${c.derived_risks.length} risk(s) take their likelihood and impact from two answers (${c.derived_risks.map(d => esc(d.title)).join("; ")}); kept as they are.</div>`;
        h += `<div class="pv-card"><div class="pv-card-h">Versions</div><table class="pv-table"><thead><tr><th>Version</th><th>Note</th><th>By</th><th>When</th><th></th></tr></thead><tbody>
            ${(m.versions || []).map(v => `<tr><td>v${v.version}</td><td>${esc(v.note)}</td><td>${esc(v.created_by)}</td><td>${fmt(v.created_at)}</td>
                <td><button class="pv-link" data-act="exportTemplate" data-id="${m.id}" data-fmt="xlsx" data-v="${v.version}">Excel</button></td></tr>`).join("") || `<tr><td colspan="5" class="pv-muted">Not published yet.</td></tr>`}</tbody></table>
            <div class="pv-h" style="margin-top:6px">Changes</div><table class="pv-table"><tbody>${(m.events || []).slice(0, 20).map(e => `<tr><td style="width:170px">${fmt(e.at)}</td><td style="width:120px">${esc(e.actor)}</td><td>${esc(e.text)}</td></tr>`).join("")}</tbody></table></div>`;
        return h;
    }
    function dzDirty() { if (pv.designer) pv.designer.dirty = true; }
    C.dz = (el) => { setPath(pv.designer.content, el.dataset.path, el.value); dzDirty(); };
    C.dzNum = (el) => { setPath(pv.designer.content, el.dataset.path, el.value === "" ? "" : Number(el.value)); dzDirty(); };
    C.dzBool = (el) => { setPath(pv.designer.content, el.dataset.path, el.checked); dzDirty(); };
    C.dzType = (el) => {
        const q = getPath(pv.designer.content, el.dataset.path.replace(/\.type$/, ""));
        q.type = el.value;
        if (OPT_TYPES.includes(q.type)) {
            if (q.type === "yes_no") q.options = [{ value: "yes", label: "Yes", weight: 0 }, { value: "no", label: "No", weight: 0 }];
            else if (!q.options || !q.options.length || q.options.length < 2) q.options = [{ value: "", label: "Option 1", weight: 0 }, { value: "", label: "Option 2", weight: 0 }];
        } else delete q.options;
        dzDirty();
        renderDesigner();
    };
    C.dzShowQ = (el) => {
        const q = getPath(pv.designer.content, el.dataset.path);
        if (el.value) q.show_if = { question: el.value, in: [] }; else delete q.show_if;
        dzDirty();
        renderDesigner();
    };
    C.dzShowV = (el) => {
        const q = getPath(pv.designer.content, el.dataset.path);
        const set = new Set(q.show_if.in);
        if (el.checked) set.add(el.value); else set.delete(el.value);
        q.show_if.in = Array.from(set);
        dzDirty();
    };
    function nextKey(prefix) {
        const used = new Set();
        for (const s of pv.designer.content.sections) { used.add(s.key); for (const q of s.questions) used.add(q.key); }
        let i = 1;
        while (used.has(`${prefix}${i}`)) i += 1;
        return `${prefix}${i}`;
    }
    A.dzAddQ = (el) => {
        getPath(pv.designer.content, el.dataset.path).questions.push({ key: nextKey("q"), text: "", type: "yes_no", required: true,
            options: [{ value: "yes", label: "Yes", weight: 0 }, { value: "no", label: "No", weight: 0 }] });
        dzDirty(); renderDesigner();
    };
    A.dzAddS = () => {
        pv.designer.content.sections.push({ key: nextKey("s"), title: "New section", description: "", questions: [{ key: nextKey("q"), text: "", type: "yes_no", required: true }] });
        dzDirty(); renderDesigner();
    };
    A.dzAddOpt = (el) => {
        const q = getPath(pv.designer.content, el.dataset.path);
        q.options = q.options || [];
        q.options.push({ value: "", label: `Option ${q.options.length + 1}`, weight: 0 });
        dzDirty(); renderDesigner();
    };
    A.dzRemove = (el) => {
        const list = getPath(pv.designer.content, el.dataset.list);
        list.splice(Number(el.dataset.i), 1);
        dzDirty(); renderDesigner();
    };
    A.dzMove = (el) => {
        const list = getPath(pv.designer.content, el.dataset.list);
        const i = Number(el.dataset.i), j = i + Number(el.dataset.d);
        if (j < 0 || j >= list.length) return;
        [list[i], list[j]] = [list[j], list[i]];
        dzDirty(); renderDesigner();
    };
    function cleanContent(c) {
        const x = JSON.parse(JSON.stringify(c));
        for (const s of x.sections) for (const q of s.questions) {
            for (const k of ["help", "reference", "category"]) if (!q[k]) delete q[k];
            if (q.options) for (const o of q.options) {
                if (o.risk && !String(o.risk.title || "").trim()) delete o.risk;
                if (o.risk) { o.risk.likelihood = o.risk.likelihood || 3; o.risk.impact = o.risk.impact || 3; }
                if (!o.trigger) delete o.trigger;
                if (!o.value) delete o.value;
                if (o.weight === "" || o.weight == null) o.weight = 0;
            }
            if (q.show_if && !(q.show_if.in || []).length) delete q.show_if;
            for (const b of ["min", "max"]) if (q[b] === "" || q[b] == null) delete q[b];
        }
        return x;
    }
    async function dzSave(quiet) {
        const dz = pv.designer;
        const t = await call("PUT", `/templates/${dz.id}`, { name: val("pvd-name") || dz.meta.name, regulation: val("pvd-reg") || dz.meta.regulation,
            description: val("pvd-desc"), content: cleanContent(dz.content) });
        pv.designer = { id: t.id, meta: t, content: JSON.parse(JSON.stringify(t.draft)), dirty: false };
        pv._codes = null;
        if (!quiet) toast("Draft saved. Publish it to use it in new assessments.");
        await renderView();
        return t;
    }
    A.dzSave = () => dzSave(false);
    A.dzPublish = async () => {
        await dzSave(true);
        const note = await ask("Publish a new version", "What changed (kept in the version history)?", { multiline: false, ok: "Publish", allowEmpty: true, placeholder: "e.g. Added the vendor questions" });
        if (note === null) return;
        const t = await call("POST", `/templates/${pv.designer.id}/publish`, { note });
        pv.designer = { id: t.id, meta: t, content: JSON.parse(JSON.stringify(t.draft)), dirty: false };
        toast(`Version ${t.version} published`);
        renderView();
    };

    // ── notices and policies ─────────────────────────────────────────────────
    function openPolicy(id) { pv.view = "policy"; pv.pid = id; return render(); }
    A.openP = (el) => openPolicy(Number(el.dataset.id));
    VIEWS.policies = async () => {
        const p = await call("GET", "/policies");
        pv._kinds = p.kinds;
        return `<div class="pv-card"><div class="pv-card-h"><span>Privacy notices and policies (${p.items.length})</span><span class="pv-actions">
            <button class="pv-btn" data-act="importPolicy">Import (Word, PDF, HTML, text)</button><button class="pv-btn" data-act="newPolicyBlank">Blank</button>
            <button class="pv-btn primary" data-act="policyLibrary">From the template library</button></span></div>
            <div class="pv-muted">Each one is written, approved by someone other than its author, then published: as HTML, PDF and Word, and at a link for the bank's websites and apps.
            Every version is kept; the people listed are told when a new one is published.</div>
            <div class="pv-table-wrap"><table class="pv-table" id="pv-policies"><thead><tr><th>Title</th><th>Kind</th><th>Status</th><th>Live version</th><th>Latest</th><th>Next review</th><th>Website link</th><th>Changed</th></tr></thead><tbody>
            ${p.items.map(x => `<tr class="pv-click" data-act="openP" data-id="${x.id}"><td><b>${esc(x.title)}</b></td><td>${esc(x.kind_label)}</td><td>${pill(x.status, x.status.replace("_", " "))}</td>
                <td>${x.published_version ? `v${x.published_version}<div class="pv-muted">${fmt(x.published_at, false)}</div>` : `<span class="pv-muted">not published</span>`}</td>
                <td>${x.latest_version ? `v${x.latest_version} (${esc(x.latest_status.replace("_", " "))})` : ""}</td>
                <td class="${x.review_due ? "pv-red" : ""}">${day(x.next_review_date)}</td><td>${x.public_enabled ? "on" : "off"}</td><td class="pv-muted">${fmt(x.updated_at)}</td></tr>`).join("")
            || `<tr><td colspan="8" class="pv-muted">None yet: start from the template library or import the bank's own.</td></tr>`}</tbody></table></div></div>`;
    };
    A.policyLibrary = async () => {
        const lib = await call("GET", "/policy-templates");
        pv._lib = lib.templates;
        modal("Template library", `<div class="pv-muted">${esc(lib.note)} Placeholders such as {{organisation}} are filled from Settings &gt; Organisation.</div>
            ${lib.templates.map((t, i) => `<div class="pv-card"><div class="pv-card-h"><span>${esc(t.title)} <span class="pv-tag">${esc(lib.kinds[t.kind] || t.kind)}</span></span>
                <span class="pv-actions"><button class="pv-link" data-act="libPreview" data-i="${i}">Preview</button><button class="pv-btn small primary" data-act="useTemplate" data-i="${i}">Use this</button></span></div>
                <div class="pv-doc" id="pv-lib-${i}" hidden></div></div>`).join("")}`, { wide: true });
    };
    A.libPreview = (el) => {
        const box = document.getElementById(`pv-lib-${el.dataset.i}`);
        box.hidden = !box.hidden;
        if (!box.hidden) box.innerHTML = policyPreview(pv._lib[Number(el.dataset.i)].body);
    };
    A.useTemplate = async (el) => {
        const t = pv._lib[Number(el.dataset.i)];
        const title = await ask("New from the template library", "Title", { value: t.title, multiline: false, ok: "Create" });
        if (!title) return;
        const p = await call("POST", "/policies", { title, template_code: t.code });
        toast("Created as a draft");
        openPolicy(p.id);
    };
    A.newPolicyBlank = () => modal("New notice or policy", `<div class="pv-form"><label>Title<input id="pvp-ntitle"></label>
        <label>Kind<select id="pvp-nkind">${options(pv._kinds || {}, "privacy_policy")}</select></label></div>`,
        { foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="createPolicyBlank">Create</button>` });
    A.createPolicyBlank = async () => {
        const title = val("pvp-ntitle");
        const p = await call("POST", "/policies", { title, kind: val("pvp-nkind"), body: `# ${title}\n\n` });
        closeModal();
        openPolicy(p.id);
    };
    A.importPolicy = () => modal("Import a notice or policy", `<div class="pv-form"><label>File (.docx, .pdf, .html, .txt, .md)<input type="file" id="pvp-ifile" accept=".docx,.pdf,.html,.htm,.txt,.md"></label>
        <div class="pv-grid2"><label>Kind<select id="pvp-ikind">${options(pv._kinds || {}, "privacy_policy")}</select></label><label>Title (optional)<input id="pvp-ititle" placeholder="Defaults to the file's name"></label></div>
        <div class="pv-muted">Headings, lists and paragraphs are kept. It becomes version 1, maintained here from then on.</div></div>`,
        { foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="doImportPolicy">Import</button>` });
    A.doImportPolicy = async () => {
        const f = document.getElementById("pvp-ifile").files[0];
        if (!f) throw new Error("Choose the file.");
        const fd = new FormData();
        fd.append("file", f);
        fd.append("kind", val("pvp-ikind"));
        fd.append("title", val("pvp-ititle"));
        const p = await call("POST", "/policies/import", fd);
        closeModal();
        toast(`Imported "${p.title}"`);
        openPolicy(p.id);
    };

    function policyPreview(body) {
        let h = "", list = false;
        const para = [];
        const flush = () => { if (para.length) { h += `<p>${esc(para.join(" "))}</p>`; para.length = 0; } };
        for (const raw of String(body || "").split("\n")) {
            const line = raw.trim();
            const isLi = line.startsWith("- ") || line.startsWith("* ");
            if (!isLi && list) { h += "</ul>"; list = false; }
            if (!line) { flush(); continue; }
            if (line.startsWith("## ")) { flush(); h += `<h2>${esc(line.slice(3))}</h2>`; }
            else if (line.startsWith("# ")) { flush(); h += `<h1>${esc(line.slice(2))}</h1>`; }
            else if (isLi) { flush(); if (!list) { h += "<ul>"; list = true; } h += `<li>${esc(line.slice(2))}</li>`; }
            else para.push(line);
        }
        flush();
        if (list) h += "</ul>";
        return h;
    }

    const CHANNELS = ["Website", "Mobile app", "Internet banking", "Branches", "Email", "SMS"];
    VIEWS.policy = async () => {
        const p = await call("GET", `/policies/${pv.pid}`);
        pv.policy = p;
        const latest = p.versions[0];
        const st = latest ? latest.status : "draft";
        const editable = latest && ["draft", "published", "superseded"].includes(st) && p.status !== "retired";
        const url = p.public_path ? `${location.origin}${p.public_path}` : "";
        const flow = [];
        if (p.status !== "retired") {
            if (st === "draft") flow.push(`<button class="pv-btn primary" data-act="pStep" data-step="submit">Submit for approval</button>`);
            if (st === "in_review") flow.push(`<button class="pv-btn primary" data-act="pStep" data-step="approve">Approve</button>`);
            if (st === "approved") flow.push(`<button class="pv-btn primary" data-act="pStep" data-step="publish">Publish</button>`);
            if (st === "in_review" || st === "approved") flow.push(`<button class="pv-btn" data-act="pReturn">Return to draft</button>`);
            flow.push(`<button class="pv-btn small danger" data-act="pStep" data-step="retire">Retire</button>`);
        }
        const chans = new Set(p.channels), subs = new Set(p.subscribers);
        const otherCh = p.channels.filter(c => !CHANNELS.includes(c)).join(", ");
        let h = `<div><button class="pv-link" data-act="nav" data-view="policies">&larr; Notices & policies</button></div>
            <div class="pv-card"><div class="pv-headrow"><h2 class="pv-title">${esc(p.title)}</h2>${pill(p.status, p.status.replace("_", " "))}<span class="pv-tag">${esc(p.kind_label)}</span>
            ${p.published_version ? `<span class="pv-tag">live: v${p.published_version}, ${fmt(p.published_at, false)}</span>` : ""}</div>
            ${p.public_enabled && url ? `<div class="pv-banner info">Published at <a href="${esc(url)}" target="_blank" rel="noopener">${esc(url)}</a> - link it from the bank's websites and apps.</div>` : ""}
            ${latest && pv.policy.placeholders.length ? `<div class="pv-banner warn">Fill in before submitting: ${pv.policy.placeholders.map(x => `{{${esc(x)}}}`).join(", ")} (Settings &gt; Organisation fills them in new drafts).</div>` : ""}
            <div class="pv-actions">${flow.join("")}<span class="pv-sep"></span><span class="pv-muted">Export the ${p.published_version ? "live" : "latest"} version</span>
            <button class="pv-btn small" data-act="pExport" data-fmt="html">HTML</button><button class="pv-btn small" data-act="pExport" data-fmt="pdf">PDF</button>
            <button class="pv-btn small" data-act="pExport" data-fmt="docx">Word</button></div></div>`;
        h += `<div class="pv-card"><div class="pv-card-h"><span>Text - version ${latest ? latest.version : 1} (${esc(st.replace("_", " "))})</span>
            <span class="pv-actions"><button class="pv-link" data-act="pPreview">Preview</button></span></div>
            ${editable ? `<div class="pv-muted">${st === "draft" ? "Editing the draft." : "Saving starts a new draft version; the live one stays until the new one is approved and published."}
                Marks: "# " heading, "## " sub-heading, "- " list item; a blank line ends a paragraph.</div>` : `<div class="pv-muted">Version ${latest.version} is ${esc(st.replace("_", " "))}: return it to draft to change the text.</div>`}
            <textarea id="pvp-body" class="pv-editor" ${editable ? "" : "readonly"}>${esc(latest ? latest.body : "")}</textarea>
            <div id="pvp-prev" class="pv-doc" hidden></div>
            ${editable ? `<div class="pv-row"><input id="pvp-sum" class="grow" placeholder="Summary of the change (shown in the change notice)" value="${st === "draft" ? esc(latest.change_summary) : ""}">
                <button class="pv-btn primary" data-act="pSave">${st === "draft" ? "Save draft" : "Save as a new draft version"}</button></div>` : ""}</div>`;
        h += `<div class="pv-card"><div class="pv-card-h">Where it is published and who is told</div><div class="pv-form">
            <div class="pv-grid3"><label>Title<input id="pvp-title" value="${esc(p.title)}"></label><label>Owner<select id="pvp-owner">${userOptions(p.owner, null)}</select></label>
            <label>Next review<input type="date" id="pvp-review" value="${esc(p.next_review_date)}"></label></div>
            <div><div class="pv-h">Channels</div><div class="pv-row">${CHANNELS.map(c => `<label class="pv-check"><input type="checkbox" class="pvp-ch" value="${esc(c)}" ${chans.has(c) ? "checked" : ""}> ${esc(c)}</label>`).join("")}
                <input id="pvp-chother" placeholder="Other channels, comma-separated" value="${esc(otherCh)}" class="grow"></div></div>
            <div><div class="pv-h">Told when a new version is published</div><div class="pv-row">${pv.users.map(u => `<label class="pv-check"><input type="checkbox" class="pvp-sub" value="${esc(u.username)}" ${subs.has(u.username) ? "checked" : ""}> ${esc(u.username)}</label>`).join("")}</div></div>
            <label class="pv-check"><input type="checkbox" id="pvp-public" ${p.public_enabled ? "checked" : ""} ${p.published_version ? "" : "disabled"}> Serve the live version at a link (no sign-in) for websites and apps${p.published_version ? "" : " - after the first publication"}</label>
            <div><button class="pv-btn" data-act="pMeta">Save these settings</button></div></div></div>`;
        const who = (label, name, at) => (name ? `<div><span class="pv-muted">${label}</span> ${esc(name)} <span class="pv-muted">${fmt(at)}</span></div>` : "");
        h += `<div class="pv-card"><div class="pv-card-h">Version history</div><div class="pv-table-wrap"><table class="pv-table" id="pv-pversions"><thead><tr><th>Version</th><th>Status</th><th style="min-width:180px">Change</th>
            <th>Source</th><th>Who and when</th><th style="min-width:150px"></th></tr></thead><tbody>
            ${p.versions.map((v, i) => `<tr><td>v${v.version}</td><td>${pill(v.status, v.status.replace("_", " "))}</td><td>${esc(v.change_summary)}</td>
                <td>${esc(v.source)}${v.source_filename ? `<div class="pv-muted">${esc(v.source_filename)}</div>` : ""}</td>
                <td>${who("Written", v.created_by, v.created_at)}${who("Approved", v.approved_by, v.approved_at)}${who("Published", v.published_by, v.published_at)}</td>
                <td><button class="pv-link" data-act="pView" data-i="${i}">View</button>
                ${i < p.versions.length - 1 ? `&middot; <button class="pv-link" data-act="pDiff" data-a="${p.versions[i + 1].version}" data-b="${v.version}">Changes</button>` : ""}
                &middot; <button class="pv-link" data-act="pExport" data-fmt="pdf" data-v="${v.version}">PDF</button>
                ${["published", "superseded"].includes(v.status) ? `<br><button class="pv-link" data-act="pNotice" data-v="${v.version}" data-fmt="html">Change notice</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div>
            <div class="pv-card"><div class="pv-card-h">History</div><table class="pv-table"><tbody>${p.events.map(e => `<tr><td style="width:170px">${fmt(e.at)}</td><td style="width:120px">${esc(e.actor)}</td><td>${esc(e.text)}</td></tr>`).join("")}</tbody></table></div>`;
        return h;
    };
    A.pPreview = () => {
        const box = document.getElementById("pvp-prev");
        box.hidden = !box.hidden;
        if (!box.hidden) box.innerHTML = policyPreview(document.getElementById("pvp-body").value);
    };
    A.pSave = async () => {
        await call("POST", `/policies/${pv.pid}/versions`, { body: document.getElementById("pvp-body").value, change_summary: val("pvp-sum") });
        toast("Draft saved");
        renderView();
    };
    A.pStep = async (el) => {
        const step = el.dataset.step;
        if (step === "retire" && !confirm("Retire this policy? Its link stops working; its versions are kept.")) return;
        if (step === "publish" && !confirm("Publish this version? The people listed are told.")) return;
        await call("POST", `/policies/${pv.pid}/${step}`, step === "publish" ? {} : undefined);
        toast({ submit: "Submitted for approval", approve: "Approved", publish: "Published; the people listed are told", retire: "Retired" }[step]);
        renderView();
    };
    A.pReturn = async () => {
        const reason = await ask("Return to draft", "What needs to change?", { ok: "Return" });
        if (!reason) return;
        await call("POST", `/policies/${pv.pid}/return`, { reason });
        renderView();
    };
    A.pMeta = async () => {
        const channels = $$(".pvp-ch").filter(x => x.checked).map(x => x.value).concat(val("pvp-chother").split(",").map(s => s.trim()).filter(Boolean));
        await call("PUT", `/policies/${pv.pid}`, { title: val("pvp-title"), owner: val("pvp-owner"), next_review_date: val("pvp-review"), channels,
            subscribers: $$(".pvp-sub").filter(x => x.checked).map(x => x.value), public_enabled: document.getElementById("pvp-public").checked });
        toast("Saved");
        renderView();
    };
    A.pExport = (el) => download(`/policies/${pv.pid}/export?format=${el.dataset.fmt}${el.dataset.v ? `&version=${el.dataset.v}` : ""}`);
    A.pNotice = (el) => download(`/policies/${pv.pid}/change-notice?version=${el.dataset.v}&format=${el.dataset.fmt || "html"}`);
    A.pView = (el) => {
        const v = pv.policy.versions[Number(el.dataset.i)];
        modal(`${pv.policy.title} - version ${v.version} (${v.status.replace("_", " ")})`, `<div class="pv-doc">${policyPreview(v.body)}</div>`, { wide: true });
    };
    A.pDiff = async (el) => {
        const d = await call("GET", `/policies/${pv.pid}/diff?a=${el.dataset.a}&b=${el.dataset.b}`);
        let rows = "";
        for (const b of d.blocks) {
            if (b.op === "equal") {
                const ls = b.old;
                const show = ls.length > 6 ? ls.slice(0, 2).concat([`... ${ls.length - 4} unchanged lines ...`]).concat(ls.slice(-2)) : ls;
                rows += show.map(l => `<tr><td>${esc(l)}</td><td>${esc(l)}</td></tr>`).join("");
            } else {
                const n = Math.max(b.old.length, b.new.length);
                for (let i = 0; i < n; i++) rows += `<tr><td class="${i < b.old.length ? "del" : ""}">${esc(b.old[i] || "")}</td><td class="${i < b.new.length ? "ins" : ""}">${esc(b.new[i] || "")}</td></tr>`;
            }
        }
        modal(`Changes from version ${d.old} to version ${d.new}`, `<div class="pv-muted">${d.added} line(s) added or changed, ${d.removed} removed or replaced.</div>
            <table class="pv-diff"><thead><tr><th>Version ${d.old}</th><th>Version ${d.new}</th></tr></thead><tbody>${rows}</tbody></table>`, { wide: true });
    };

    // ── registers ────────────────────────────────────────────────────────────
    const CATEGORY_LABELS = { identity: "Identity", contact: "Contact", gov_id: "Government ID", financial: "Financial", credit: "Credit",
        biometric: "Biometric", health: "Health", location: "Location", online: "Online identifiers", other: "Other" };
    const GROUND_LABELS = { consent: "Consent", legitimate_use: "Legitimate use (Section 7)", other: "Other" };
    function regDetails(x, flags) {
        const a = x.attrs || {};
        if (x.kind === "process") return [a.owner && `Owner: ${a.owner}`, a.department && `Department: ${a.department}`].filter(Boolean).map(esc).join("; ");
        if (x.kind === "data_element") return esc(`${CATEGORY_LABELS[a.category] || a.category || ""}${a.sensitivity === "sensitive" ? ", sensitive" : ""}`);
        if (x.kind === "processor") return [a.country && `Country: ${a.country}`, a.contract_ref && `Contract: ${a.contract_ref}`, a.contact && `Contact: ${a.contact}`].filter(Boolean).map(esc).join("; ");
        const f = Object.keys(flags).filter(k => a[k]).map(k => k.replace(/_/g, " "));
        return esc([GROUND_LABELS[a.lawful_ground] || "", a.consent_ref ? `consent ref ${a.consent_ref}` : "", f.length ? `risk signs: ${f.join(", ")}` : ""].filter(Boolean).join("; "));
    }
    VIEWS.registers = async () => {
        const r = await call("GET", "/registers");
        pv.registers = r;
        return Object.entries(r.kinds).map(([k, label]) => {
            const items = r.items.filter(x => x.kind === k);
            return `<div class="pv-card"><div class="pv-card-h"><span>${esc(REG_PLURAL[k] || label)} (${items.length})</span><button class="pv-btn" data-act="addReg" data-kind="${k}">Add</button></div>
                <div class="pv-table-wrap"><table class="pv-table" data-reg="${k}"><thead><tr><th>Name</th><th>Details</th><th>Description</th><th>Linked</th><th></th></tr></thead><tbody>
                ${items.map(x => `<tr><td><b>${esc(x.name)}</b></td><td>${regDetails(x, r.purpose_flags)}</td><td class="pv-muted">${esc(x.description)}</td><td>${x.linked}</td>
                    <td style="white-space:nowrap"><button class="pv-link" data-act="editReg" data-id="${x.id}">Edit</button> &middot; <button class="pv-link" data-act="traceReg" data-id="${x.id}">Trace</button>
                    &middot; <button class="pv-link danger" data-act="delReg" data-id="${x.id}">Remove</button></td></tr>`).join("") || `<tr><td colspan="5" class="pv-muted">None yet.</td></tr>`}</tbody></table></div></div>`;
        }).join("");
    };
    function regForm(kind, x) {
        const a = (x && x.attrs) || {};
        const flags = pv.registers.purpose_flags;
        let extra = "";
        if (kind === "process") extra = `<div class="pv-grid2"><label>Owner<input id="pvg-owner" value="${esc(a.owner || "")}"></label><label>Department<input id="pvg-dept" value="${esc(a.department || "")}"></label></div>`;
        else if (kind === "data_element") extra = `<div class="pv-grid2"><label>Category<select id="pvg-cat">${options(CATEGORY_LABELS, a.category || "other")}</select></label>
            <label>Sensitivity<select id="pvg-sens">${options({ normal: "Normal", sensitive: "Sensitive" }, a.sensitivity || "normal")}</select></label></div>`;
        else if (kind === "processor") extra = `<div class="pv-grid3"><label>Contact<input id="pvg-contact" value="${esc(a.contact || "")}"></label>
            <label>Country<input id="pvg-country" value="${esc(a.country || "")}"></label><label>Contract reference<input id="pvg-contract" value="${esc(a.contract_ref || "")}"></label></div>`;
        else extra = `<div class="pv-grid2"><label>Lawful ground<select id="pvg-ground">${options(GROUND_LABELS, a.lawful_ground || "consent")}</select></label>
            <label>Consent reference<input id="pvg-consent" value="${esc(a.consent_ref || "")}" placeholder="e.g. the consent notice or artefact ID"></label></div>
            <div class="pv-h">Risk signs (decide whether a DPIA is recommended)</div>${Object.entries(flags).map(([k, t]) =>
                `<label class="pv-check"><input type="checkbox" class="pvg-flag" value="${k}" ${a[k] ? "checked" : ""}> It ${esc(t)}</label>`).join("")}`;
        return `<div class="pv-form"><label>Name<input id="pvg-name" value="${esc(x ? x.name : "")}"></label>
            <label>Description<textarea id="pvg-desc" rows="2">${esc(x ? x.description : "")}</textarea></label>${extra}</div>`;
    }
    A.addReg = (el) => modal(`Add: ${pv.registers.kinds[el.dataset.kind]}`, regForm(el.dataset.kind, null),
        { foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="saveReg" data-kind="${el.dataset.kind}">Add</button>` });
    A.editReg = (el) => {
        const x = pv.registers.items.find(i => i.id === Number(el.dataset.id));
        modal(`Edit: ${x.name}`, regForm(x.kind, x) + (x.linked ? `<div class="pv-banner warn">Linked to ${x.linked} assessment(s): a change flags the approved ones for re-assessment.</div>` : ""),
            { foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="saveReg" data-kind="${x.kind}" data-id="${x.id}">Save</button>` });
    };
    A.saveReg = async (el) => {
        const kind = el.dataset.kind, id = Number(el.dataset.id || 0);
        let attrs = {};
        if (kind === "process") attrs = { owner: val("pvg-owner"), department: val("pvg-dept") };
        else if (kind === "data_element") attrs = { category: val("pvg-cat"), sensitivity: val("pvg-sens") };
        else if (kind === "processor") attrs = { contact: val("pvg-contact"), country: val("pvg-country"), contract_ref: val("pvg-contract") };
        else { attrs = { lawful_ground: val("pvg-ground"), consent_ref: val("pvg-consent") }; $$(".pvg-flag").forEach(c => { attrs[c.value] = c.checked; }); }
        const body = { kind, name: val("pvg-name"), description: val("pvg-desc"), attrs };
        const r = id ? await call("PUT", `/registers/${id}`, body) : await call("POST", "/registers", body);
        closeModal();
        toast(r.flagged_for_review ? `Saved. ${r.flagged_for_review} approved assessment(s) flagged for re-assessment.` : "Saved", r.flagged_for_review ? "warning" : "success");
        renderView();
    };
    A.delReg = async (el) => {
        if (!confirm("Remove this entry? Assessments keep their history.")) return;
        await call("DELETE", `/registers/${el.dataset.id}`);
        renderView();
    };
    A.traceReg = async (el) => {
        const t = await call("GET", `/registers/${el.dataset.id}/trace`);
        modal(`Trace: ${t.entry.name}`, `<div class="pv-muted">${esc(t.entry.kind_label)}${t.consent_ref ? ` &middot; consent reference <b>${esc(t.consent_ref)}</b>` : ""}</div>
            <table class="pv-table"><thead><tr><th>Assessment</th><th>Kind</th><th>Status</th><th>Approved</th><th>Highest risk after treatment</th><th>Consent ref</th></tr></thead><tbody>
            ${t.assessments.map(a => `<tr class="pv-click" data-act="traceOpen" data-id="${a.id}"><td><b>#${a.id} ${esc(a.title)}</b>${a.needs_review ? ` <span class="pv-tag" style="color:#d97706">re-assess</span>` : ""}</td>
                <td>${esc(a.kind_label)}</td><td>${pill(a.status, a.status_label)}</td><td>${fmt(a.approved_at, false)}</td><td>${esc(a.residual_level || "-")}</td><td>${esc(a.consent_ref || "-")}</td></tr>`).join("")
            || `<tr><td colspan="6" class="pv-muted">Nothing linked yet.</td></tr>`}</tbody></table>`, { wide: true });
    };
    A.traceOpen = (el) => { closeModal(); openAssessment(Number(el.dataset.id)); };

    // ── settings and API ─────────────────────────────────────────────────────
    const ORG_LABELS = { organisation: "Organisation name", address: "Address", website: "Website", contact_person: "Contact person", contact_email: "Contact email",
        contact_phone: "Contact phone", grievance_officer: "Grievance officer", grievance_email: "Grievance email", dpo_name: "Data Protection Officer" };
    function levelRows(id, levels) {
        return `<table class="pv-table" id="${id}"><thead><tr><th>Name</th><th>Up to (score)</th><th>Colour</th><th></th></tr></thead><tbody>
            ${levels.map(l => levelRow(l)).join("")}</tbody></table><button class="pv-link" data-act="addLevel" data-t="${id}">+ Add level</button>`;
    }
    const levelRow = (l) => `<tr><td><input class="pvs-ln" value="${esc(l.name)}"></td><td><input type="number" class="pvs-lm" value="${l.max}" style="width:90px"></td>
        <td><input type="color" class="pvs-lc" value="${esc(l.color)}"></td><td><button class="pv-link danger" data-act="rmLevel">Remove</button></td></tr>`;
    A.addLevel = (el) => document.querySelector(`#${el.dataset.t} tbody`).insertAdjacentHTML("beforeend", levelRow({ name: "", max: "", color: "#94a3b8" }));
    A.rmLevel = (el) => el.closest("tr").remove();
    const readLevels = (id) => $$(`#${id} tbody tr`).map(tr => ({ name: tr.querySelector(".pvs-ln").value.trim(), max: Number(tr.querySelector(".pvs-lm").value), color: tr.querySelector(".pvs-lc").value }));

    VIEWS.settings = async () => {
        const s = await call("GET", "/settings");
        pv.settings = s;
        const r = s.risk, o = s.org || {};
        let api = "";
        try {
            const spec = await call("GET", "/openapi.json");
            const ops = [];
            for (const [path, methods] of Object.entries(spec.paths)) for (const [m, op] of Object.entries(methods))
                ops.push({ m: m.toUpperCase(), path: "/api" + path, text: (op.description || op.summary || "").split("\n")[0].replace(/^Api /, "") });
            api = `<div class="pv-muted">${ops.length} operations. Send the sign-in token the app uses: <code>Authorization: Bearer &lt;token&gt;</code>.</div>
                <div class="pv-table-wrap" style="max-height:360px;overflow-y:auto"><table class="pv-table" id="pv-api"><thead><tr><th>Method</th><th>Path</th><th>What it does</th></tr></thead><tbody>
                ${ops.map(x => `<tr><td><b>${x.m}</b></td><td><code>${esc(x.path)}</code></td><td class="pv-muted">${esc(x.text)}</td></tr>`).join("")}</tbody></table></div>`;
        } catch (e) { api = `<div class="pv-err">${esc(e.message)}</div>`; }
        return `<div class="pv-card"><div class="pv-card-h">Organisation</div><div class="pv-muted">Fills the placeholders of the notice and policy templates.</div>
            <div class="pv-form"><div class="pv-grid3">${s.org_fields.map(k => `<label>${esc(ORG_LABELS[k] || k)}<input id="pvo-${k}" value="${esc(o[k] || "")}"></label>`).join("")}</div>
            <label class="pv-check"><input type="checkbox" id="pvo-sdf" ${o.sdf ? "checked" : ""}> The Government has notified the bank as a Significant Data Fiduciary (a DPIA every 12 months for each purpose)</label>
            <div><button class="pv-btn primary" data-act="saveOrg">Save organisation</button></div></div></div>
            <div class="pv-card"><div class="pv-card-h">Risk scoring</div><div class="pv-muted">Risk = likelihood x impact (1-25). Each level runs up to its score; the last ends at 25.
                The questionnaire score (0-100) has its own bands. Answer weights are set per answer in each questionnaire.</div>
            <div class="pv-grid2"><div><div class="pv-h">Likelihood labels (1 to 5)</div>${r.likelihood_labels.map((l, i) => `<div class="pv-row"><span>${i + 1}</span><input class="pvs-ll grow" value="${esc(l)}"></div>`).join("")}</div>
            <div><div class="pv-h">Impact / severity labels (1 to 5)</div>${r.impact_labels.map((l, i) => `<div class="pv-row"><span>${i + 1}</span><input class="pvs-il grow" value="${esc(l)}"></div>`).join("")}</div>
            <div><div class="pv-h">Risk levels (score 1-25)</div>${levelRows("pvs-levels", r.levels)}</div>
            <div><div class="pv-h">Questionnaire score bands (0-100)</div>${levelRows("pvs-bands", r.score_levels)}</div></div>
            <div class="pv-row"><span>Remind respondents</span><input type="number" id="pvs-rem" value="${r.reminder_days}" min="0" max="60" style="width:70px"><span>days before the due date; escalate</span>
                <input type="number" id="pvs-esc" value="${r.escalate_after_days}" min="0" max="60" style="width:70px"><span>day(s) after it to the owner, approver and reviewers.</span></div>
            <div class="pv-actions"><button class="pv-btn primary" data-act="saveRiskCfg">Save risk scoring</button><button class="pv-btn" data-act="resetRiskCfg">Back to the defaults</button>
            <span class="pv-sep"></span><button class="pv-btn" data-act="tick">Run schedules and reminders now</button></div></div>
            <div class="pv-card"><div class="pv-card-h"><span>API for assessments, DPIAs and policies</span><button class="pv-btn" data-act="dlSpec">Download OpenAPI (JSON)</button></div>${api}</div>`;
    };
    A.saveOrg = async () => {
        const body = { sdf: document.getElementById("pvo-sdf").checked };
        for (const k of pv.settings.org_fields) body[k] = val(`pvo-${k}`);
        await call("PUT", "/settings/org", body);
        toast("Organisation saved");
    };
    A.saveRiskCfg = async () => {
        const body = { likelihood_labels: $$(".pvs-ll").map(x => x.value.trim()), impact_labels: $$(".pvs-il").map(x => x.value.trim()),
            levels: readLevels("pvs-levels"), score_levels: readLevels("pvs-bands"), reminder_days: Number(val("pvs-rem")), escalate_after_days: Number(val("pvs-esc")) };
        const r = await call("PUT", "/settings/risk", body);
        pv.settings.risk = r.risk;
        toast("Risk scoring saved");
    };
    A.resetRiskCfg = async () => {
        if (!confirm("Go back to the default labels, levels and reminders?")) return;
        const r = await call("PUT", "/settings/risk", pv.settings.defaults);
        pv.settings.risk = r.risk;
        toast("Defaults restored");
        renderView();
    };
    A.tick = async () => {
        const r = await call("POST", "/tick");
        toast(`Started ${r.started} scheduled run(s), sent ${r.reminded} reminder(s), ${r.escalated} escalation(s), ${r.policy_reviews} policy review notice(s)`);
        refreshBell();
    };
    A.dlSpec = async () => {
        const spec = await call("GET", "/openapi.json");
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([JSON.stringify(spec, null, 2)], { type: "application/json" }));
        a.download = "privacy-api-openapi.json";
        document.body.appendChild(a);
        a.click();
        a.remove();
    };

    // ── Data discovery: where personal data sits (api/privacy_discovery.py) ───────────
    // A source (database, server folder, share) is signed in to read-only; the filter, set before
    // the scan, says what to look for (Aadhaar, PAN ...), where (tables, folders) and how much
    // (rows per table, files). Only counts, places and masked samples come back.
    const PD_STATE = { "Not met": "#ef4444", "Partly met": "#f59e0b", "Needs review": "#0ea5e9", "Met": "#16a34a", "Not checked": "#94a3b8" };
    const PD_PROT = (p) => (p === "Plain text" ? "#ef4444" : "#16a34a");
    const pdPill = (text, color) => `<span class="pv-pill" style="color:${color};border-color:${color}66;background:${color}18">${esc(text)}</span>`;
    const n0 = (x) => (x === null || x === undefined || x === "" ? "-" : Number(x).toLocaleString());

    async function pdMeta() {
        if (!pv.pdMeta) pv.pdMeta = await call("GET", "/discovery/kinds");
        return pv.pdMeta;
    }

    VIEWS.discovery = async () => {
        const [meta, list, ov] = await Promise.all([pdMeta(), call("GET", "/discovery/sources"), call("GET", "/discovery/overview")]);
        pv.pdSources = list.sources;
        const running = list.sources.some(s => s.last_scan && s.last_scan.status === "running");
        pdPollLater(running);
        let h = `<div class="pv-card"><div class="pv-card-h"><span>Data discovery: where personal data is kept</span>
            <span class="pv-actions"><button class="pv-btn primary" data-act="pdAdd" id="pd-add">Add data source</button>
            <button class="pv-btn" data-act="pdTypes" id="pd-types">Personal data types</button>
            <button class="pv-btn" data-act="pdExport" id="pd-export">Download inventory (CSV)</button></span></div>
            <div class="pv-muted">Sign in to a database or a server folder with a read-only account, choose what to look for and where,
            then scan. A column is recognised by its values (an Aadhaar number by its check digit), whatever it is called.
            Only the place, the counts and a masked sample are kept: never the personal data itself.</div></div>`;

        h += `<div class="pv-card"><div class="pv-card-h"><span>Data sources (${list.sources.length})</span></div>
            <div class="pv-table-wrap"><table class="pv-table" id="pd-sources"><thead><tr><th>Name</th><th>Kind</th><th>Where</th>
            <th>Looking for</th><th>Last scan</th><th>Found</th><th></th></tr></thead><tbody>`;
        for (const s of list.sources) {
            const ls = s.last_scan;
            let scan = `<span class="pv-muted">Not scanned</span>`;
            if (ls && ls.status === "running") scan = `${pdPill("Scanning " + ls.progress + "%", "#2563eb")}<div class="pv-muted">${esc(ls.message)}</div>`;
            else if (ls && ls.status === "failed") scan = `${pdPill("Failed", "#ef4444")}<div class="pv-muted" style="max-width:320px">${esc(ls.message)}</div>`;
            else if (ls) scan = `${fmt(ls.finished_at)}<div class="pv-muted">${n0(ls.stats.containers || 0)} tables, ${n0(ls.stats.files || 0)} files read</div>`;
            const where = s.host ? `${esc(s.host)}:${esc(s.port)}${s.database ? " / " + esc(s.database) : ""}${s.path ? " " + esc(s.path) : ""}` : esc(s.path);
            const types = (s.filter.types || []).length;
            const found = s.last_done ? (s.found.findings ? `${s.found.findings} places${s.found.in_clear ? `<br>${pdPill(s.found.in_clear + " sensitive in clear", "#ef4444")}` : ""}` : "None") : "-";
            h += `<tr data-sid="${s.id}"><td><b>${esc(s.name)}</b>${s.owner ? `<div class="pv-muted">Owner: ${esc(s.owner)}</div>` : ""}</td><td>${esc(s.kind_label)}</td>
                <td>${where}${s.username ? `<div class="pv-muted">as ${esc(s.username)}</div>` : ""}</td>
                <td>${types} types${(s.filter.include || []).length ? `<div class="pv-muted">only ${esc(s.filter.include.join(", ")).slice(0, 80)}</div>` : ""}
                <div class="pv-muted">${n0(s.filter.sample_rows)} rows / table</div></td><td>${scan}</td><td>${found}</td>
                <td class="pv-actions"><button class="pv-btn small primary" data-act="pdScan" data-id="${s.id}" ${ls && ls.status === "running" ? "disabled" : ""}>Scan</button>
                ${s.last_done ? `<button class="pv-btn small" data-act="pdResults" data-id="${s.id}">Results</button>` : ""}
                <button class="pv-link" data-act="pdEdit" data-id="${s.id}">Edit</button>
                <button class="pv-link danger" data-act="pdDel" data-id="${s.id}">Remove</button></td></tr>`;
        }
        if (!list.sources.length) h += `<tr><td colspan="7" class="pv-muted">No data source yet: add a database or a folder.</td></tr>`;
        h += `</tbody></table></div></div>`;

        h += `<div class="pv-card"><div class="pv-card-h"><span>Personal data found (${ov.findings} places)</span></div>
            <div class="pv-table-wrap"><table class="pv-table" id="pd-bytype"><thead><tr><th>Personal data</th><th>Places</th><th>Records (estimated)</th><th>In clear text</th></tr></thead><tbody>
            ${ov.by_type.map(b => `<tr><td>${esc(b.label)}${b.high ? " " + pdPill("sensitive", "#a855f7") : ""}</td><td>${b.places}</td><td>${n0(b.records)}</td>
                <td>${b.in_clear ? pdPill(b.in_clear + " places", "#ef4444") : pdPill("none", "#16a34a")}</td></tr>`).join("")
            || `<tr><td colspan="4" class="pv-muted">Nothing found yet: scan a source.</td></tr>`}</tbody></table></div></div>`;

        h += `<div class="pv-card"><div class="pv-card-h"><span>DPDP controls answered by the discovery</span>
            <span class="pv-row">Retention period <input id="pd-ret" type="number" min="1" max="50" style="width:70px" value="${ov.retention_years}"> years
            <button class="pv-btn small" data-act="pdRet">Save</button></span></div><div id="pd-controls">`;
        for (const c of ov.controls) {
            const list2 = (title, xs, color) => xs && xs.length ? `<div class="pv-small" style="margin-top:4px"><b style="color:${color}">${title}</b><ul style="margin:2px 0 0 18px;padding:0">${xs.map(x => `<li>${esc(x)}</li>`).join("")}</ul></div>` : "";
            h += `<div class="pd-ctl" data-ctl="${esc(c.control)}" style="border-top:1px solid var(--border-color);padding:8px 0">
                <div class="pv-row" style="color:var(--text-main)"><b>${esc(c.control)} ${esc(c.title)}</b> <span class="pv-muted">${esc(c.section)}</span> ${pdPill(c.state, PD_STATE[c.state] || "#64748b")}</div>
                <div class="pv-muted">${esc(c.summary)}</div>${list2("Gaps", c.gaps, "#ef4444")}${list2("To check", c.to_check, "#0ea5e9")}${list2("In place", c.in_place, "#16a34a")}</div>`;
        }
        h += `</div></div>`;
        return h;
    };

    function pdPollLater(running) {
        clearTimeout(pv.pdTimer);
        if (!running) return;
        pv.pdTimer = setTimeout(() => { if (pv.view === "discovery" && !document.getElementById("pv-modal-back")) renderView(); else pdPollLater(true); }, 2000);
    }

    // The add / edit form: kind and login, then the filter.
    function pdForm(s) {
        const meta = pv.pdMeta;
        const f = (s && s.filter) || meta.defaults;
        const chosen = new Set(f.types || []);
        const kinds = meta.kinds.map(k => `<option value="${k.key}" ${s && s.kind === k.key ? "selected" : ""}>${esc(k.label)}</option>`).join("");
        const cats = {};
        meta.types.forEach(t => { (cats[t.category || "Other"] = cats[t.category || "Other"] || []).push(t); });
        const typeBoxes = Object.entries(cats).map(([c, ts]) => `<div><div class="pv-small" style="font-weight:800;margin-top:4px">${esc(c)}</div>
            ${ts.map(t => `<label class="pd-chk">
            <input type="checkbox" class="pd-type" value="${esc(t.key)}" ${chosen.has(t.key) ? "checked" : ""}>${esc(t.label)}${t.custom ? " (own)" : ""}</label>`).join("")}</div>`).join("");
        return `<div class="pv-form" id="pd-form" data-id="${s ? s.id : ""}">
            <div class="pv-grid2"><label>Kind of source<select id="pd-kind" data-chg="pdKind">${kinds}</select></label>
            <label>Name<input id="pd-name" value="${esc(s ? s.name : "")}" placeholder="e.g. Core banking customers"></label></div>
            <div class="pv-grid2"><label class="pd-f pd-f-host">Server (name or IP)<input id="pd-host" value="${esc(s ? s.host : "")}"></label>
            <label class="pd-f pd-f-port">Port<input id="pd-port" type="number" value="${esc(s ? s.port : "")}"></label></div>
            <div class="pv-grid2"><label class="pd-f pd-f-database">Database<input id="pd-database" value="${esc(s ? s.database : "")}" placeholder="blank: every database the account sees"></label>
            <label class="pd-f pd-f-path">Folder path<input id="pd-path" value="${esc(s ? s.path : "")}" placeholder="/data/kyc or /mnt/share"></label></div>
            <div class="pv-grid2"><label class="pd-f pd-f-username">User ID (read-only account)<input id="pd-username" value="${esc(s ? s.username : "")}" autocomplete="off"></label>
            <label class="pd-f pd-f-username">Password<input id="pd-password" type="password" autocomplete="new-password" placeholder="${s && s.has_password ? "saved (type to change)" : ""}"></label></div>
            <label>Data owner (optional)<input id="pd-owner" value="${esc(s ? s.owner : "")}" placeholder="e.g. Retail banking head"></label>
            <div class="pv-actions"><button class="pv-btn" data-act="pdTest" id="pd-test">Test connection</button><span id="pd-test-out" class="pv-muted"></span></div>
            <div class="pv-card" style="gap:6px"><div class="pv-card-h"><span>Filter: decided before the scan</span></div>
              <div class="pv-muted">What to look for <button class="pv-link" data-act="pdAll" data-on="1">all</button> &middot; <button class="pv-link" data-act="pdAll" data-on="0">none</button></div>
              <div id="pd-typebox">${typeBoxes}</div>
              <div class="pv-muted" style="margin-top:6px">Where to look: tables / collections / sub-folders (blank: all). <code>*</code> allowed, e.g. <code>public.cust*</code>
                <button class="pv-link" data-act="pdLoad" id="pd-load">List what this source holds</button></div>
              <div id="pd-cont"></div>
              <div class="pv-grid2"><label>Only these<input id="pd-include" value="${esc((f.include || []).join(", "))}" placeholder="e.g. public.customers, kyc/*"></label>
              <label>Leave out<input id="pd-exclude" value="${esc((f.exclude || []).join(", "))}" placeholder="e.g. *_log, archive/*"></label></div>
              <div class="pv-grid2"><label>Rows read per table (sample)<input id="pd-rows" type="number" min="10" max="10000" value="${f.sample_rows}"></label>
              <label>Most tables / collections<input id="pd-maxt" type="number" min="1" max="5000" value="${f.max_tables}"></label></div>
              <div class="pv-grid2 pd-f pd-f-path"><label>Most files<input id="pd-maxf" type="number" min="1" max="50000" value="${f.max_files}"></label>
              <label>Largest file (MB)<input id="pd-maxmb" type="number" min="1" max="500" value="${f.max_file_mb}"></label></div>
              <div class="pv-grid2 pd-f pd-f-path"><label>File kinds (blank: all)<input id="pd-ext" value="${esc((f.extensions || []).join(", "))}" placeholder="e.g. csv, xlsx, pdf, docx"></label>
              <label class="pd-chk" style="margin-top:18px"><input type="checkbox" id="pd-ocr" ${f.ocr ? "checked" : ""}> Read images (OCR, slow)</label></div>
            </div></div>`;
    }

    function pdShowFields() {
        const kind = val("pd-kind");
        const k = pv.pdMeta.kinds.find(x => x.key === kind);
        $$(".pd-f").forEach(el => {
            const keys = Array.from(el.classList).filter(c => c.startsWith("pd-f-")).map(c => c.slice(5));
            el.style.display = keys.some(x => k.fields.includes(x)) ? "" : "none";
        });
        const port = document.getElementById("pd-port");
        if (port && !port.value && k.port) port.value = k.port;
    }
    C.pdKind = () => {
        const k = pv.pdMeta.kinds.find(x => x.key === val("pd-kind"));
        const port = document.getElementById("pd-port");
        if (port && k.port) port.value = k.port;
        pdShowFields();
    };

    const csvList = (id) => val(id).split(",").map(x => x.trim()).filter(Boolean);
    function pdBody() {
        const form = document.getElementById("pd-form");
        return {
            id: form && form.dataset.id ? Number(form.dataset.id) : null,
            kind: val("pd-kind"), name: val("pd-name"), host: val("pd-host"), port: Number(val("pd-port")) || null,
            database: val("pd-database"), path: val("pd-path"), username: val("pd-username"),
            password: (document.getElementById("pd-password") || {}).value || "", owner: val("pd-owner"),
            filter: {
                types: $$(".pd-type").filter(x => x.checked).map(x => x.value), include: csvList("pd-include"), exclude: csvList("pd-exclude"),
                sample_rows: Number(val("pd-rows")) || 1000, max_tables: Number(val("pd-maxt")) || 500, max_files: Number(val("pd-maxf")) || 2000,
                max_file_mb: Number(val("pd-maxmb")) || 50, extensions: csvList("pd-ext"), ocr: !!(document.getElementById("pd-ocr") || {}).checked,
            },
        };
    }

    async function pdOpenForm(s) {
        await pdMeta();
        modal(s ? "Edit data source" : "Add data source", pdForm(s), {
            wide: true, foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="pdSave" id="pd-save">Save</button>`,
        });
        pdShowFields();
    }
    A.pdAdd = () => pdOpenForm(null);
    A.pdEdit = (el) => pdOpenForm(pv.pdSources.find(s => s.id === Number(el.dataset.id)));
    A.pdAll = (el) => { $$(".pd-type").forEach(x => { x.checked = el.dataset.on === "1"; }); };

    A.pdTest = async () => {
        const out = document.getElementById("pd-test-out");
        out.innerHTML = "Testing...";
        const r = await call("POST", "/discovery/test", pdBody());
        if (r.ok) { out.innerHTML = `${pdPill("Connected", "#16a34a")} ${esc(r.message)}`; return; }
        const steps = (r.steps || []).map(s => `${s.state === "ok" ? "&#10003;" : s.state === "fail" ? "&#10007;" : "&middot;"} ${esc(s.label)}`).join(" &nbsp; ");
        out.innerHTML = `${pdPill("Failed", "#ef4444")} ${esc(r.message)}${r.fix ? `<div><b>What to do:</b> ${esc(r.fix)}</div>` : ""}${steps ? `<div>${steps}</div>` : ""}`;
    };

    A.pdLoad = async () => {
        const box = document.getElementById("pd-cont");
        box.innerHTML = `<div class="pv-muted">Listing...</div>`;
        let r;
        try { r = await call("POST", "/discovery/containers", pdBody()); } catch (e) { box.innerHTML = `<div class="pv-err">${esc(e.message)}</div>`; return; }
        const inc = new Set(csvList("pd-include"));
        box.innerHTML = `<div class="pv-muted">${r.total} found. Tick to read only those (fills "Only these").</div>
            <div style="max-height:180px;overflow-y:auto;border:1px solid var(--border-color);border-radius:8px;padding:6px" id="pd-cont-list">
            ${r.items.map(c => `<label><input type="checkbox" class="pd-cont" value="${esc(c.name)}" ${inc.has(c.name) ? "checked" : ""}>
            ${esc(c.name)} <span class="pv-muted">${c.rows === null || c.rows === undefined ? "" : n0(c.rows) + (pv.pdMeta && val("pd-kind").match(/sftp|folder/) ? " files" : " rows")}${c.readable === false ? " (no permission)" : ""}</span></label>`).join("")}</div>`;
        $$(".pd-cont", box).forEach(x => x.addEventListener("change", () => {
            document.getElementById("pd-include").value = $$(".pd-cont", box).filter(y => y.checked).map(y => y.value).join(", ");
        }));
    };

    A.pdSave = async () => {
        const b = pdBody();
        if (!b.filter.types.length) { toast("Tick at least one kind of personal data to look for.", "error"); return; }
        if (b.id) await call("PUT", `/discovery/sources/${b.id}`, b); else await call("POST", "/discovery/sources", b);
        closeModal();
        toast("Data source saved");
        renderView();
    };
    A.pdDel = async (el) => {
        const s = pv.pdSources.find(x => x.id === Number(el.dataset.id));
        if (!confirm(`Remove "${s.name}"? Its saved password is deleted; its past results stay in the audit trail.`)) return;
        await call("DELETE", `/discovery/sources/${s.id}`);
        renderView();
    };
    A.pdScan = async (el) => {
        await call("POST", `/discovery/sources/${el.dataset.id}/scan`);
        toast("Scan started");
        renderView();
    };
    A.pdRet = async () => {
        await call("PUT", "/discovery/settings", { retention_years: Number(val("pd-ret")) || 5 });
        toast("Retention period saved");
        renderView();
    };
    A.pdExport = () => download("/discovery/export?format=csv");

    A.pdResults = async (el) => {
        const r = await call("GET", `/discovery/sources/${el.dataset.id}/findings`);
        const facts = r.facts.map(x => `<tr><td>${esc(x.label)}</td><td>${esc(x.value)}</td><td>${pdPill(x.state === "good" ? "OK" : x.state === "bad" ? "Gap" : "Not known", x.state === "good" ? "#16a34a" : x.state === "bad" ? "#ef4444" : "#94a3b8")}</td><td class="pv-muted">${esc(x.detail || "")}</td></tr>`).join("");
        const rows = r.findings.map(f => `<tr class="pd-f-row"><td>${esc(f.container)}</td><td>${esc(f.field)}</td><td><b>${esc(f.label)}</b><div class="pv-muted">${esc(f.kind)}</div></td>
            <td>${esc(f.method)}<div class="pv-muted">${esc(f.confidence)}${f.sampled ? ` &middot; ${f.matched} of ${f.sampled}` : f.matched ? ` &middot; ${f.matched} times` : ""}</div></td>
            <td>${n0(f.estimated !== null && f.estimated !== undefined ? f.estimated : f.matched)}</td><td>${pdPill(f.protection, PD_PROT(f.protection))}</td>
            <td><code>${esc(f.sample)}</code></td><td class="pv-muted">${esc(f.access || "")}</td><td>${esc(f.oldest || "")}${f.minors ? `<div>${pdPill(f.minors + " under 18", "#f59e0b")}</div>` : ""}</td></tr>`).join("");
        modal(`Results: ${r.source.name}`, `<div class="pv-muted">Scanned ${fmt(r.scan.finished_at)} by ${esc(r.scan.started_by)}: ${n0(r.scan.stats.containers)} tables / collections, ${n0(r.scan.stats.files)} files, ${n0(r.scan.stats.fields)} columns / fields read.</div>
            <div class="pv-h" style="margin-top:8px">Settings that protect the data</div>
            <table class="pv-table" id="pd-facts"><tbody>${facts || `<tr><td class="pv-muted">None read.</td></tr>`}</tbody></table>
            <div class="pv-row" style="margin-top:8px"><b style="color:var(--text-main)">Personal data found (${r.findings.length})</b><span class="pv-sep"></span><input id="pd-q" placeholder="Filter rows" data-chg="pdQ"></div>
            <div class="pv-table-wrap" style="max-height:420px;overflow-y:auto"><table class="pv-table" id="pd-findings"><thead><tr><th>Table / file</th><th>Column / place</th><th>Personal data</th><th>Found by</th><th>Records</th><th>Protection</th><th>Sample (masked)</th><th>Who can read</th><th>Oldest</th></tr></thead>
            <tbody>${rows || `<tr><td colspan="9" class="pv-muted">No personal data found with this filter.</td></tr>`}</tbody></table></div>
            ${r.notes.length ? `<div class="pv-h" style="margin-top:8px">Notes (${r.notes.length})</div><ul class="pv-small" id="pd-notes" style="margin:2px 0 0 18px;max-height:140px;overflow-y:auto">${r.notes.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}`,
            { wide: true });
        const q = document.getElementById("pd-q");
        if (q) q.addEventListener("input", () => { const s = q.value.toLowerCase(); $$("#pd-findings .pd-f-row").forEach(tr => { tr.style.display = tr.textContent.toLowerCase().includes(s) ? "" : "none"; }); });
    };
    C.pdQ = () => {};

    // The organisation's own personal data types (an employee ID, a customer number ...).
    A.pdTypes = async () => {
        pv.pdMeta = null;
        const meta = await pdMeta();
        const own = meta.types.filter(t => t.custom);
        const builtin = meta.types.filter(t => !t.custom);
        const row = (t) => `<tr class="pd-own"><td><input class="pd-o-label" value="${esc(t.label || "")}" placeholder="e.g. Employee ID"></td>
            <td><input class="pd-o-pattern" value="${esc(t.pattern || "")}" placeholder="e.g. EMP[0-9]{6}"></td>
            <td><input class="pd-o-hints" value="${esc((t.hints || []).join(", "))}" placeholder="e.g. emp_id, staff_no"></td>
            <td><input class="pd-o-context" value="${esc((t.context || []).join(", "))}" placeholder="optional"></td>
            <td style="text-align:center"><input type="checkbox" class="pd-o-high" ${t.high ? "checked" : ""}></td>
            <td><button class="pv-link danger" data-act="pdOwnDel">Remove</button></td></tr>`;
        pv.pdRow = row;
        modal("Personal data types", `<div class="pv-muted">Built in (${builtin.length}): ${builtin.map(t => `${esc(t.label)} <span class="pv-muted">(by ${esc(t.by)})</span>`).join(", ")}.</div>
            <div class="pv-h" style="margin-top:8px">The organisation's own</div>
            <div class="pv-muted">A pattern is what the values look like (a regular expression); column names are looked for when there is no pattern,
            or raise the confidence when there is one. Nearby words: in documents, a match counts only next to one of them.</div>
            <table class="pv-table pv-otable" id="pd-own"><thead><tr><th>Name</th><th>Pattern</th><th>Column names</th><th>Nearby words</th><th>Sensitive</th><th></th></tr></thead>
            <tbody>${own.map(row).join("")}</tbody></table><div><button class="pv-link" data-act="pdOwnAdd" id="pd-own-add">+ Add a type</button></div>`,
            { wide: true, foot: `<button class="pv-btn" data-act="closeModal">Cancel</button><button class="pv-btn primary" data-act="pdOwnSave" id="pd-own-save">Save</button>` });
    };
    A.pdOwnAdd = () => { document.querySelector("#pd-own tbody").insertAdjacentHTML("beforeend", pv.pdRow({})); };
    A.pdOwnDel = (el) => { el.closest("tr").remove(); };
    A.pdOwnSave = async () => {
        const list = $$("#pd-own .pd-own").map(tr => ({
            label: $(".pd-o-label", tr).value.trim(), pattern: $(".pd-o-pattern", tr).value.trim(),
            hints: $(".pd-o-hints", tr).value.split(",").map(x => x.trim()).filter(Boolean),
            context: $(".pd-o-context", tr).value.split(",").map(x => x.trim()).filter(Boolean), high: $(".pd-o-high", tr).checked,
        })).filter(t => t.label || t.pattern);
        await call("PUT", "/discovery/types", { custom: list });
        pv.pdMeta = null;
        closeModal();
        toast("Personal data types saved");
        if (pv.onTypesSaved) pv.onTypesSaved();
        else if (pv.view === "discovery") renderView();
    };
})();
