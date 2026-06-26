// version: 8
// path: app/static/app.js
// project: AyFondation/AyBomVulnScan

'use strict';

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
const state = {
  file:        null,
  validation:  null,
  jobId:       null,
  results:     {},          // { scanner: { findings, status, error } }
  synthesis:   [],          // deduplicated findings across scanners
  activeTab:   null,
  activeComp:  {},          // { tabKey: componentName | '__all__' }
  sevFilters:  {},          // { tabKey: Set<string> }
  compFilter:  {},          // { tabKey: string }
  tableRows:   {},          // { tabKey: filtered findings currently rendered }
  tabFindings: {},          // { tabKey: full findings of the tab }
  meta:        null,        // scan metadata (versions, timestamp) for exports
  es:          null,        // active SSE EventSource (closed on a new upload)
};

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const SEV_RANK   = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };
const SYNTH_KEY  = '__synthesis__';

// Short, display-friendly scanner labels
const SCANNER_LABEL = { trivy: 'trivy', grype: 'grype', osv_scanner: 'osv' };

// ---------------------------------------------------------------------------
// DOM refs
// ---------------------------------------------------------------------------
const dropZone    = document.getElementById('drop-zone');
const fileInput   = document.getElementById('file-input');
const browseLink  = document.getElementById('browse-link');
const valBox      = document.getElementById('validation-box');
const btnScan     = document.getElementById('btn-scan');
const progressSec = document.getElementById('progress-section');
const resultsSec  = document.getElementById('results-section');
const tabBar      = document.getElementById('tab-bar');
const tabPanels   = document.getElementById('tab-panels');
const dbWarming   = document.getElementById('db-warming');

// ---------------------------------------------------------------------------
// DB warm-up readiness banner
// ---------------------------------------------------------------------------
async function pollReadiness() {
  if (!dbWarming) return;
  try {
    const r = await fetch('/ready');
    const data = await r.json();
    if (data.ready) {
      dbWarming.style.display = 'none';
      return;
    }
    const chips = Object.entries(data.databases || {})
      .map(([s, st]) => `<span class="db-chip db-${st}">${escHtml(SCANNER_LABEL[s] || s)}: ${escHtml(st)}</span>`)
      .join('');
    dbWarming.innerHTML =
      `<span class="db-warming-spin">⏳</span>
       <span>Preparing vulnerability databases — the first scan may wait until this completes.</span>
       <span class="db-chips">${chips}</span>`;
    dbWarming.style.display = 'flex';
  } catch {
    // /ready unreachable — hide rather than block the UI
    dbWarming.style.display = 'none';
    return;
  }
  setTimeout(pollReadiness, 2000);
}
pollReadiness();

// ---------------------------------------------------------------------------
// Upload / drag-drop
// ---------------------------------------------------------------------------
browseLink.addEventListener('click', () => fileInput.click());
dropZone.addEventListener('click', () => fileInput.click());
dropZone.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') fileInput.click(); });

dropZone.addEventListener('dragover',  e => { e.preventDefault(); dropZone.classList.add('drag-over'); });
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag-over'));
dropZone.addEventListener('drop', e => {
  e.preventDefault();
  dropZone.classList.remove('drag-over');
  const f = e.dataTransfer?.files?.[0];
  if (f) handleFile(f);
});

fileInput.addEventListener('change', () => {
  if (fileInput.files?.[0]) handleFile(fileInput.files[0]);
});

// ---------------------------------------------------------------------------
// Client-side BOM pre-validation
// ---------------------------------------------------------------------------
// Discard any previous scan (results, progress, in-flight SSE) so a new upload
// starts from a clean slate instead of showing stale findings.
function clearPreviousScan() {
  if (state.es) { state.es.close(); state.es = null; }
  state.jobId = null;
  state.results = {};
  state.synthesis = [];
  state.meta = null;
  state.activeTab = null;
  state.activeComp = {};
  state.sevFilters = {};
  state.compFilter = {};
  state.tableRows = {};
  state.tabFindings = {};
  tabBar.innerHTML = '';
  tabPanels.innerHTML = '';
  resultsSec.style.display = 'none';
  progressSec.style.display = 'none';
}

async function handleFile(file) {
  clearPreviousScan();
  state.file = file;
  valBox.style.display = 'block';
  valBox.className = '';
  valBox.innerHTML = `<div class="validation-row"><span class="validation-tag tag-info">FORMAT</span><span>Analyzing...</span></div>`;
  btnScan.style.display = 'none';

  const text = await file.text().catch(() => null);
  if (!text) {
    showValidation(false, 'Unable to read the file.', [], []);
    return;
  }

  const ext  = file.name.split('.').pop()?.toLowerCase();
  const rows = [];

  let fmt = 'Unknown';
  let valid = true;
  const errors   = [];
  const warnings = [];

  if (ext === 'spdx') {
    fmt = 'SPDX tag-value';
    if (!text.includes('SPDXVersion:'))  errors.push("Missing 'SPDXVersion' tag");
    if (!text.includes('DataLicense:'))  errors.push("Missing 'DataLicense' tag");
    if (!text.includes('SPDXID:'))       errors.push("Missing 'SPDXID' tag");
    if (!text.includes('PackageName:'))  warnings.push('No PackageName detected');

  } else if (ext === 'xml') {
    fmt = 'CycloneDX XML';
    try {
      const parser = new DOMParser();
      const doc = parser.parseFromString(text, 'application/xml');
      if (doc.querySelector('parsererror')) throw new Error('Malformed XML');
      const root = doc.documentElement;
      if (!root.tagName.toLowerCase().includes('bom')) errors.push('Unexpected root tag (expected <bom>)');
      const comps = doc.getElementsByTagNameNS('*', 'component');
      if (comps.length === 0) warnings.push('No <component> found');
      else rows.push({ tag: 'INFO', cls: 'tag-info', msg: `${comps.length} component(s) detected` });
    } catch (e) {
      errors.push(`Invalid XML: ${e.message}`);
    }

  } else if (ext === 'json') {
    try {
      const data = JSON.parse(text);
      if (data.bomFormat === 'CycloneDX' || data.components !== undefined) {
        fmt = 'CycloneDX JSON';
        if (!data.bomFormat)   errors.push("Missing 'bomFormat' field");
        if (!data.specVersion) errors.push("Missing 'specVersion' field");
        if (!data.serialNumber) warnings.push("Missing 'serialNumber' (recommended)");
        const n = (data.components || []).length;
        if (n === 0) warnings.push('No component in components[]');
        else rows.push({ tag: 'INFO', cls: 'tag-info', msg: `${n} component(s) detected` });
      } else if (data.spdxVersion !== undefined || data.SPDXID !== undefined) {
        fmt = 'SPDX JSON';
        if (!data.spdxVersion)       errors.push("Missing 'spdxVersion' field");
        if (!data.SPDXID)            errors.push("Missing 'SPDXID' field");
        if (!data.documentNamespace) errors.push("Missing 'documentNamespace' field");
        const n = (data.packages || []).length;
        if (n === 0) warnings.push('No package in packages[]');
        else rows.push({ tag: 'INFO', cls: 'tag-info', msg: `${n} package(s) detected` });
      } else {
        fmt = 'JSON — unrecognized format';
        errors.push("Neither CycloneDX nor SPDX detected in the JSON structure");
      }
    } catch (e) {
      errors.push(`Invalid JSON: ${e.message}`);
    }
  } else {
    errors.push(`Unsupported extension '.${ext}'`);
  }

  valid = errors.length === 0;
  showValidation(valid, fmt, errors, warnings, rows);
}

function showValidation(valid, fmt, errors, warnings, extraRows = []) {
  const allOk  = valid && warnings.length === 0;
  valBox.className = valid ? (warnings.length ? 'warning' : 'valid') : 'invalid';

  let html = '';
  html += row('INFO', 'tag-info', `Format: ${fmt}`);
  for (const e of errors)   html += row('ERROR', 'tag-error', e);
  for (const w of warnings) html += row('WARN', 'tag-warning', w);
  for (const r of extraRows) html += row(r.tag, r.cls, r.msg);
  if (allOk) html += row('OK', 'tag-ok', 'BOM valid — ready to scan');

  valBox.innerHTML = html;
  valBox.style.display = 'block';
  btnScan.style.display = valid ? 'inline-block' : 'none';
  state.validation = { valid, fmt };
}

function row(tag, cls, msg) {
  return `<div class="validation-row">
    <span class="validation-tag ${cls}">${tag}</span>
    <span>${escHtml(msg)}</span>
  </div>`;
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------
btnScan.addEventListener('click', startScan);

async function startScan() {
  if (!state.file || !state.validation?.valid) return;

  btnScan.disabled = true;
  resultsSec.style.display = 'none';
  progressSec.style.display = 'flex';
  resetProgress();

  const fd = new FormData();
  fd.append('file', state.file);

  let jobResp;
  try {
    const r = await fetch('/scan', { method: 'POST', body: fd });
    if (!r.ok) {
      const err = await r.json().catch(() => ({ detail: 'Server error' }));
      const detail = err.detail;
      const msgs = (detail?.errors || [detail]).join(' | ');
      showValidation(false, state.validation.fmt, [msgs], detail?.warnings || []);
      btnScan.disabled = false;
      return;
    }
    jobResp = await r.json();
  } catch (e) {
    alert(`Network error: ${e.message}`);
    btnScan.disabled = false;
    return;
  }

  state.jobId = jobResp.job_id;
  listenSSE(state.jobId);
}

// ---------------------------------------------------------------------------
// SSE progress
// ---------------------------------------------------------------------------
function resetProgress() {
  ['trivy', 'grype', 'osv_scanner'].forEach(s => updateProgressRow(s, 'pending', 'Pending...'));
}

function listenSSE(jobId) {
  if (state.es) state.es.close();
  const es = new EventSource(`/scan/${jobId}/status`);
  state.es = es;

  es.addEventListener('scanner_event', e => {
    const ev = JSON.parse(e.data);
    updateProgressRow(ev.scanner, ev.status, ev.message);
  });

  es.addEventListener('done', () => {
    es.close();
    if (state.es === es) state.es = null;
    fetchResults(jobId);
  });

  es.onerror = () => {
    es.close();
    if (state.es === es) state.es = null;
    fetchResults(jobId);
  };
}

function updateProgressRow(scanner, status, message) {
  const row = document.getElementById(`pr-${scanner}`);
  if (!row) return;
  const badge = row.querySelector('.progress-status-badge');
  const msg   = row.querySelector('.progress-message');
  badge.className = `progress-status-badge badge-${status}`;
  badge.textContent = status.toUpperCase();
  msg.textContent = message;
}

// ---------------------------------------------------------------------------
// Fetch & render results
// ---------------------------------------------------------------------------
async function fetchResults(jobId) {
  try {
    const r = await fetch(`/scan/${jobId}/results`);
    if (!r.ok) { setTimeout(() => fetchResults(jobId), 1500); return; }
    state.results = await r.json();
  } catch {
    setTimeout(() => fetchResults(jobId), 1500);
    return;
  }

  state.meta = null;   // fetched lazily on first export
  renderResults();
  resultsSec.style.display = 'flex';
  resultsSec.style.flexDirection = 'column';
  btnScan.disabled = false;
}

// Deduplicate findings across scanners. Key = cve_id + component + version.
// Each unique finding records the set of scanners that reported it and keeps the
// highest severity seen.
// Scanners name the same package differently (e.g. grype "log4j-core" vs
// trivy/osv "org.apache.logging.log4j:log4j-core"); key on the last path segment
// so the same CVE on the same package merges into one row.
function normComp(c) {
  return String(c || '').split(/[:/]/).pop().toLowerCase();
}

function buildSynthesis(results) {
  const map = new Map();
  for (const [scanner, res] of Object.entries(results)) {
    for (const f of (res.findings || [])) {
      const key = `${f.cve_id}|${normComp(f.component)}|${f.version}`;
      let e = map.get(key);
      if (!e) {
        e = { ...f, scanners: new Set() };
        map.set(key, e);
      }
      e.scanners.add(scanner);
      const sev = f.severity || 'UNKNOWN';
      if ((SEV_RANK[sev] || 0) > (SEV_RANK[e.severity] || 0)) e.severity = sev;
      if (!e.description && f.description) e.description = f.description;
      if (!e.fixed_version && f.fixed_version) e.fixed_version = f.fixed_version;
    }
  }
  return [...map.values()]
    .map(e => ({ ...e, scanners: [...e.scanners] }))
    .sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0));
}

function renderResults() {
  tabBar.innerHTML    = '';
  tabPanels.innerHTML = '';

  const scanners = Object.keys(state.results);
  state.synthesis = buildSynthesis(state.results);

  // Synthesis tab first and selected by default, then one tab per scanner.
  const tabs = [{ key: SYNTH_KEY, label: 'Synthesis', findings: state.synthesis }]
    .concat(scanners.map(s => ({ key: s, label: s, findings: state.results[s].findings || [] })));

  tabs.forEach((t, i) => {
    // Init per-tab filter state
    state.activeComp[t.key] = '__all__';
    state.sevFilters[t.key] = new Set(SEVERITIES);
    state.compFilter[t.key] = '';
    state.tabFindings[t.key] = t.findings;

    // Tab button
    const btn = document.createElement('button');
    btn.className = `tab-btn${i === 0 ? ' active' : ''}${t.key === SYNTH_KEY ? ' tab-synthesis' : ''}`;
    btn.dataset.scanner = t.key;
    btn.innerHTML = `${escHtml(t.label)} <span class="tab-badge">${t.findings.length}</span>`;
    btn.addEventListener('click', () => activateTab(t.key));
    tabBar.appendChild(btn);

    // Tab panel
    const panel = document.createElement('div');
    panel.className = `tab-panel${i === 0 ? ' active' : ''}`;
    panel.id = `panel-${t.key}`;
    panel.innerHTML = buildPanelHTML(t.key, t.findings);
    tabPanels.appendChild(panel);

    bindPanelEvents(t.key, t.findings);
    renderTree(t.key, t.findings);
    renderTable(t.key, t.findings);
  });

  state.activeTab = tabs[0]?.key || null;

  // Download button (raw scanner ZIP)
  document.getElementById('btn-download')?.addEventListener('click', () => {
    window.location.href = `/scan/${state.jobId}/download`;
  });
}

function activateTab(key) {
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.scanner === key));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === `panel-${key}`));
  state.activeTab = key;
}

// ---------------------------------------------------------------------------
// Panel HTML scaffold
// ---------------------------------------------------------------------------
function buildPanelHTML(key, findings) {
  const sevChips = SEVERITIES.map(s =>
    `<span class="sev-chip ${s} active" data-sev="${s}">${s}</span>`
  ).join('');

  const isFirst = key === SYNTH_KEY;   // download lives on the default (Synthesis) tab

  return `
    <div class="split">
      <div class="tree-pane">
        <div class="tree-header">COMPONENTS</div>
        <div class="tree-list" id="tree-${key}"></div>
      </div>
      <div class="cve-pane">
        <div class="cve-toolbar">
          <span class="filter-label">SEVERITY</span>
          <div class="sev-filter-group" id="sev-filter-${key}">${sevChips}</div>
          <span class="filter-label">COMPONENT</span>
          <input type="text" class="filter-input" id="comp-filter-${key}" placeholder="Filter..." style="width:160px" />
          <span class="toolbar-spacer"></span>
          <select class="export-fmt" id="export-fmt-${key}" title="Export format">
            <option value="cyclonedx">CycloneDX VDR</option>
            <option value="json">JSON</option>
            <option value="sarif">SARIF</option>
          </select>
          <button class="export-btn" data-key="${key}" data-scope="filtered">Export filtered</button>
          <button class="export-btn" data-key="${key}" data-scope="all">Export all</button>
          ${isFirst ? '<button id="btn-download">⬇ Raw data ZIP</button>' : ''}
        </div>
        <div class="cve-table-wrap" id="table-wrap-${key}"></div>
      </div>
    </div>`;
}

// ---------------------------------------------------------------------------
// Filter predicates
// ---------------------------------------------------------------------------
// Severity + free-text component filters (component-tree selection excluded, so
// tree counts can be computed across every component).
function passesSevText(key, f) {
  const sevSet  = state.sevFilters[key] || new Set(SEVERITIES);
  const compTxt = (state.compFilter[key] || '').toLowerCase();
  const sev = f.severity || 'UNKNOWN';
  if (!sevSet.has(sev)) return false;
  if (compTxt && !(f.component || '').toLowerCase().includes(compTxt)) return false;
  return true;
}

// Full table predicate: severity + text + selected component.
function passesAll(key, f) {
  const selComp = state.activeComp[key] || '__all__';
  if (selComp !== '__all__' && f.component !== selComp) return false;
  return passesSevText(key, f);
}

// ---------------------------------------------------------------------------
// Panel events
// ---------------------------------------------------------------------------
function bindPanelEvents(key, findings) {
  // Severity chips
  document.getElementById(`sev-filter-${key}`)?.addEventListener('click', e => {
    const chip = e.target.closest('.sev-chip');
    if (!chip) return;
    const sev = chip.dataset.sev;
    if (state.sevFilters[key].has(sev)) {
      state.sevFilters[key].delete(sev);
      chip.classList.remove('active');
    } else {
      state.sevFilters[key].add(sev);
      chip.classList.add('active');
    }
    renderTree(key, findings);   // counts depend on the severity filter
    renderTable(key, findings);
  });

  // Component free-text filter
  document.getElementById(`comp-filter-${key}`)?.addEventListener('input', e => {
    state.compFilter[key] = e.target.value.toLowerCase();
    renderTree(key, findings);
    renderTable(key, findings);
  });

  // Component tree (event delegation — bound once per tab)
  document.getElementById(`tree-${key}`)?.addEventListener('click', e => {
    const item = e.target.closest('.tree-item');
    if (!item) return;
    const comp = item.dataset.comp;
    state.activeComp[key] = comp;
    document.getElementById(`tree-${key}`)
      .querySelectorAll('.tree-item')
      .forEach(el => el.classList.toggle('active', el.dataset.comp === comp));
    renderTable(key, findings);
  });

  // CVE row -> detail modal (event delegation — bound once per tab)
  document.getElementById(`table-wrap-${key}`)?.addEventListener('click', e => {
    const tr = e.target.closest('tr.cve-row');
    if (!tr) return;
    const f = (state.tableRows[key] || [])[Number(tr.dataset.idx)];
    if (f) openCveModal(f);
  });
}

// ---------------------------------------------------------------------------
// Tree — shows "shown/total" per component for the active sev+text filter.
// By construction: root.shown === Σ component.shown (coherence).
// ---------------------------------------------------------------------------
function renderTree(key, findings) {
  const tree = document.getElementById(`tree-${key}`);
  if (!tree) return;

  const total = {};  // component -> total findings
  const shown = {};  // component -> findings passing sev+text filter
  for (const f of findings) {
    total[f.component] = (total[f.component] || 0) + 1;
    if (passesSevText(key, f)) shown[f.component] = (shown[f.component] || 0) + 1;
  }

  const comps      = Object.keys(total).sort((a, b) => total[b] - total[a]);
  const current    = state.activeComp[key] || '__all__';
  const totalAll   = findings.length;
  const shownAll   = Object.values(shown).reduce((a, b) => a + b, 0);

  // Dev coherence check: Σ component.shown must equal root.shown.
  const sumShown = comps.reduce((a, c) => a + (shown[c] || 0), 0);
  if (sumShown !== shownAll) console.warn(`[tree] incoherent counts: Σ=${sumShown} root=${shownAll}`);

  let html = `<div class="tree-item${current === '__all__' ? ' active' : ''}" data-comp="__all__">
    <span class="tree-item-name">⬛ All</span>
    <span class="tree-count">${shownAll}/${totalAll}</span>
  </div>`;

  for (const comp of comps) {
    const s = shown[comp] || 0;
    html += `<div class="tree-item${current === comp ? ' active' : ''}${s === 0 ? ' tree-item-empty' : ''}" data-comp="${escHtml(comp)}">
      <span class="tree-item-name" title="${escHtml(comp)}">${escHtml(comp)}</span>
      <span class="tree-count">${s}/${total[comp]}</span>
    </div>`;
  }

  tree.innerHTML = html;
}

// ---------------------------------------------------------------------------
// Table
// ---------------------------------------------------------------------------
function renderTable(key, findings) {
  const wrap = document.getElementById(`table-wrap-${key}`);
  if (!wrap) return;

  const isSynth  = key === SYNTH_KEY;
  const filtered = findings.filter(f => passesAll(key, f));
  state.tableRows[key] = filtered;   // looked up on row click for the detail modal

  if (filtered.length === 0) {
    wrap.innerHTML = `<div class="empty-state">No vulnerability for this selection.</div>`;
    return;
  }

  let rows = '';
  filtered.forEach((f, i) => {
    const sev = f.severity || 'UNKNOWN';
    const scannerCell = isSynth
      ? `<td>${(f.scanners || []).map(s =>
            `<span class="scanner-tag scanner-${escHtml(s)}">${escHtml(SCANNER_LABEL[s] || s)}</span>`).join(' ')}</td>`
      : '';
    rows += `<tr class="cve-row" data-idx="${i}">
      <td><span class="cve-id">${escHtml(f.cve_id)}</span></td>
      <td><span class="sev-badge sev-${sev}">${sev}</span></td>
      <td>${escHtml(f.component)}</td>
      <td style="font-family:var(--font-ui);font-size:11px">${escHtml(f.version)}</td>
      <td style="font-family:var(--font-ui);font-size:11px;color:var(--sev-low)">${escHtml(f.fixed_version || '—')}</td>
      ${scannerCell}
      <td class="cve-desc" title="${escHtml(f.description)}">${escHtml(f.description)}</td>
    </tr>`;
  });

  wrap.innerHTML = `<table class="cve-table">
    <thead>
      <tr>
        <th>CVE</th>
        <th>SEVERITY</th>
        <th>COMPONENT</th>
        <th>VERSION</th>
        <th>FIXED IN</th>
        ${isSynth ? '<th>SCANNERS</th>' : ''}
        <th>DESCRIPTION</th>
      </tr>
    </thead>
    <tbody>${rows}</tbody>
  </table>`;
}

// ---------------------------------------------------------------------------
// Export — filtered view or full tab, in CycloneDX VDR / flat JSON / SARIF
// ---------------------------------------------------------------------------

// Export buttons are (re)rendered per tab; delegate once on the panels container.
tabPanels.addEventListener('click', e => {
  const btn = e.target.closest('.export-btn');
  if (!btn) return;
  const key = btn.dataset.key;
  const scope = btn.dataset.scope;                       // 'filtered' | 'all'
  const fmt = document.getElementById(`export-fmt-${key}`)?.value || 'json';
  exportFindings(key, scope, fmt);
});

async function fetchMeta() {
  if (state.meta) return state.meta;
  try {
    const r = await fetch(`/scan/${state.jobId}/meta`);
    state.meta = r.ok ? await r.json() : {};
  } catch {
    state.meta = {};
  }
  return state.meta;
}

function findingScanners(f) {
  return f.scanners ? f.scanners : (f.scanner ? [f.scanner] : []);
}

async function exportFindings(key, scope, fmt) {
  const findings = scope === 'filtered'
    ? (state.tableRows[key] || [])
    : (state.tabFindings[key] || []);
  const meta = await fetchMeta();
  const tab = key === SYNTH_KEY ? 'synthesis' : key;

  let text, ext;
  if (fmt === 'cyclonedx')  { text = toCycloneDxVdr(findings, meta);     ext = 'cdx.json'; }
  else if (fmt === 'sarif') { text = toSarif(findings, meta);            ext = 'sarif.json'; }
  else                      { text = toFlatJson(findings, meta, tab, scope); ext = 'json'; }

  downloadText(`aybom-${tab}-${scope}.${ext}`, text);
}

function toFlatJson(findings, meta, tab, scope) {
  return JSON.stringify({
    tool: meta.tool || 'AyBomVulnScan',
    extracted_at: meta.extracted_at || null,
    bom_format: meta.bom_format || null,
    component_count: meta.component_count ?? null,
    scanners: meta.scanners || {},            // { name: { version, db_version } }
    export: { tab, scope, count: findings.length },
    findings: findings.map(f => ({
      cve_id: f.cve_id,
      severity: f.severity,
      component: f.component,
      version: f.version,
      fixed_version: f.fixed_version || '',
      sources: findingScanners(f),
      description: f.description,
    })),
  }, null, 2);
}

function toCycloneDxVdr(findings, meta) {
  const tools = Object.entries(meta.scanners || {}).map(([name, info]) => ({
    type: 'application',
    name,
    version: info.version || 'unknown',
    properties: [{ name: 'aybom:db_version', value: info.db_version || 'unknown' }],
  }));
  return JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    metadata: {
      timestamp: meta.extracted_at || null,
      tools: { components: tools },
    },
    vulnerabilities: findings.map(f => ({
      id: f.cve_id,
      ratings: [{ severity: (f.severity || 'unknown').toLowerCase() }],
      description: f.description || '',
      recommendation: f.fixed_version ? `Upgrade to ${f.fixed_version}` : '',
      affects: [{ ref: `${f.component}@${f.version}` }],
      properties: [
        { name: 'aybom:component', value: f.component },
        { name: 'aybom:version', value: f.version },
        { name: 'aybom:sources', value: findingScanners(f).join(',') },
      ],
    })),
  }, null, 2);
}

function sarifLevel(sev) {
  return { CRITICAL: 'error', HIGH: 'error', MEDIUM: 'warning', LOW: 'note', UNKNOWN: 'none' }[sev] || 'none';
}

function toSarif(findings, meta) {
  const rules = {};
  const results = findings.map(f => {
    if (!rules[f.cve_id]) {
      rules[f.cve_id] = {
        id: f.cve_id,
        shortDescription: { text: f.cve_id },
        fullDescription: { text: f.description || f.cve_id },
        properties: { severity: f.severity },
      };
    }
    return {
      ruleId: f.cve_id,
      level: sarifLevel(f.severity),
      message: { text: `${f.cve_id} in ${f.component}@${f.version}${f.fixed_version ? ` (fixed in ${f.fixed_version})` : ''}` },
      properties: {
        component: f.component,
        version: f.version,
        fixed_version: f.fixed_version || '',
        sources: findingScanners(f),
      },
    };
  });
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: {
        name: 'AyBomVulnScan',
        rules: Object.values(rules),
        properties: { scanners: meta.scanners || {}, extracted_at: meta.extracted_at || null },
      }},
      results,
    }],
  }, null, 2);
}

function downloadText(filename, text, mime = 'application/json') {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------------------
// CVE detail modal
// ---------------------------------------------------------------------------
const cveModal     = document.getElementById('cve-modal');
const cveModalBody = document.getElementById('cve-modal-body');

document.getElementById('cve-modal-close')?.addEventListener('click', closeCveModal);
cveModal?.addEventListener('click', e => { if (e.target === cveModal) closeCveModal(); });
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && cveModal?.style.display === 'flex') closeCveModal();
});

// External reference links derived from the vulnerability id.
function cveRefs(id) {
  const links = [];
  if (/^CVE-/i.test(id)) {
    links.push(['NVD', `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`]);
    links.push(['OSV.dev', `https://osv.dev/vulnerability/${encodeURIComponent(id)}`]);
  } else if (/^GHSA-/i.test(id)) {
    links.push(['GitHub Advisory', `https://github.com/advisories/${encodeURIComponent(id)}`]);
    links.push(['OSV.dev', `https://osv.dev/vulnerability/${encodeURIComponent(id)}`]);
  }
  return links.map(([label, href]) =>
    `<a href="${escHtml(href)}" target="_blank" rel="noopener noreferrer">${escHtml(label)} ↗</a>`
  ).join('<span class="ref-sep">·</span>');
}

function openCveModal(f) {
  const sev = f.severity || 'UNKNOWN';
  const scanners = f.scanners ? f.scanners : (f.scanner ? [f.scanner] : []);
  const scannerTags = scanners
    .map(s => `<span class="scanner-tag scanner-${escHtml(s)}">${escHtml(SCANNER_LABEL[s] || s)}</span>`)
    .join(' ') || '—';
  const refs = cveRefs(f.cve_id);

  cveModalBody.innerHTML = `
    <div class="modal-head">
      <span class="cve-id modal-cve">${escHtml(f.cve_id)}</span>
      <span class="sev-badge sev-${sev}">${sev}</span>
    </div>
    ${refs ? `<div class="modal-links">${refs}</div>` : ''}
    <dl class="modal-dl">
      <dt>Component</dt><dd>${escHtml(f.component) || '—'}</dd>
      <dt>Affected version</dt><dd>${escHtml(f.version) || '—'}</dd>
      <dt>Fixed in</dt><dd>${escHtml(f.fixed_version) || '—'}</dd>
      <dt>Found by</dt><dd>${scannerTags}</dd>
    </dl>
    <div class="modal-desc-label">DESCRIPTION</div>
    <div class="modal-desc">${escHtml(f.description) || 'No description provided.'}</div>`;

  cveModal.style.display = 'flex';
}

function closeCveModal() {
  if (cveModal) cveModal.style.display = 'none';
}

// ---------------------------------------------------------------------------
// Configuration view (read-only)
// ---------------------------------------------------------------------------
const btnConfigToggle = document.getElementById('btn-config-toggle');
const mainContent     = document.getElementById('main-content');
const configView      = document.getElementById('config-view');
const configContent   = document.getElementById('config-content');

let configLoaded = false;

btnConfigToggle.addEventListener('click', () => {
  const showConfig = configView.style.display !== 'block';
  configView.style.display = showConfig ? 'block' : 'none';
  mainContent.style.display = showConfig ? 'none' : '';  // '' restores CSS flex
  btnConfigToggle.classList.toggle('active', showConfig);
  if (showConfig && !configLoaded) loadConfig();
});

document.getElementById('btn-config-close')?.addEventListener('click', () => {
  configView.style.display = 'none';
  mainContent.style.display = '';
  btnConfigToggle.classList.remove('active');
});

async function loadConfig() {
  configContent.innerHTML = `<div class="empty-state">Loading configuration...</div>`;
  let cfg;
  try {
    const r = await fetch('/config');
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    cfg = await r.json();
  } catch (e) {
    configContent.innerHTML = `<div class="empty-state">Loading error: ${escHtml(e.message)}</div>`;
    return;
  }
  renderConfig(cfg);
  configLoaded = true;
}

function renderConfig(cfg) {
  const yn = b => (b ? 'yes' : 'no');

  const scannerRows = (cfg.scanners || []).map(s => `
    <tr>
      <td><span class="cve-id">${escHtml(s.name)}</span></td>
      <td>${s.local_version
            ? `<span class="cfg-version">${escHtml(s.local_version)}</span>`
            : '<span class="cfg-muted">unknown</span>'}</td>
      <td>${s.db_version
            ? `<span class="cfg-version">${escHtml(s.db_version)}</span>`
            : '<span class="cfg-muted">—</span>'}</td>
      <td><span class="cfg-flag ${s.enabled ? 'on' : 'off'}">${yn(s.enabled)}</span></td>
      <td><span class="cfg-flag ${s.update_check ? 'on' : 'off'}">${yn(s.update_check)}</span></td>
      <td style="font-family:var(--font-ui);font-size:11px">${escHtml(s.binary)}</td>
      <td>${s.update_url
            ? `<a class="cfg-link" href="${escHtml(s.update_url)}" target="_blank" rel="noopener noreferrer">${escHtml(s.github_repo)}</a>`
            : '—'}</td>
      <td style="font-family:var(--font-ui);font-size:11px;color:var(--text-muted)">${escHtml(s.release_asset_pattern || '—')}</td>
    </tr>`).join('');

  const formats = (cfg.bom?.supported_formats || []).join(', ');

  configContent.innerHTML = `
    <div class="cfg-section">
      <h2 class="cfg-title">Scanners</h2>
      <div class="cve-table-wrap">
        <table class="cve-table">
          <thead>
            <tr>
              <th>SCANNER</th><th>BINARY VERSION</th><th>DB VERSION</th><th>ENABLED</th>
              <th>UPDATE-CHECK</th><th>BINARY</th><th>UPDATE SOURCE</th><th>ASSET</th>
            </tr>
          </thead>
          <tbody>${scannerRows}</tbody>
        </table>
      </div>
    </div>

    <div class="cfg-grid">
      <div class="cfg-section">
        <h2 class="cfg-title">Server</h2>
        <dl class="cfg-dl">
          <dt>Host</dt><dd>${escHtml(cfg.server?.host)}</dd>
          <dt>Port</dt><dd>${escHtml(cfg.server?.port)}</dd>
        </dl>
      </div>
      <div class="cfg-section">
        <h2 class="cfg-title">BOM</h2>
        <dl class="cfg-dl">
          <dt>Formats</dt><dd>${escHtml(formats)}</dd>
          <dt>Max size</dt><dd>${escHtml(cfg.bom?.max_size_mb)} MB</dd>
        </dl>
      </div>
      <div class="cfg-section">
        <h2 class="cfg-title">Scan</h2>
        <dl class="cfg-dl">
          <dt>Timeout</dt><dd>${escHtml(cfg.scan?.timeout_seconds)} s</dd>
          <dt>Parallel</dt><dd>${cfg.scan?.parallel ? 'yes' : 'no'}</dd>
        </dl>
      </div>
      <div class="cfg-section">
        <h2 class="cfg-title">GitHub</h2>
        <dl class="cfg-dl">
          <dt>API base</dt><dd style="font-family:var(--font-ui);font-size:11px">${escHtml(cfg.github?.api_base || '—')}</dd>
        </dl>
      </div>
    </div>`;
}

// ---------------------------------------------------------------------------
// Utils
// ---------------------------------------------------------------------------
function escHtml(str) {
  if (str === 0) return '0';
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
