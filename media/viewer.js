/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'items',
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const m = s.meta || {};
    const errChip = s.findingErrors > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.findingErrors}</span>` : '<span class="chip"><b>Errors:</b> 0</span>';
    const warnChip = s.findingWarnings > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.findingWarnings}</span>` : '';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(state.name)}</span>
          <span class="kind">${esc(m.format)} · ${s.totalLines} lines · ${fmtSize(s.fileSize)} · 100% offline</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Entries:</b> ${s.rowCount}</span>
          <span class="chip"><b>Endpoints:</b> ${s.endpointCount}</span>
          <span class="chip"><b>Certs/Keys:</b> ${s.certCount}</span>
          <span class="chip"><b>Expired:</b> ${s.expiredCount}</span>
          ${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by endpoint, cert, binding, finding..." />
          <select id="kindFilter">
            <option value="">All entries</option>
            <option value="entity">Entity / Issuer</option>
            <option value="descriptor">Descriptors</option>
            <option value="endpoint">Endpoints</option>
            <option value="certificate">Certs &amp; JWKs</option>
            <option value="algorithm">Algorithms</option>
            <option value="claim">Claims &amp; Formats</option>
            <option value="findings">With Findings</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="items" type="button">SSO Entries (${s.rowCount})</button>
          <button class="tab" data-tab="certs" type="button">Certificates &amp; Keys (${s.certCount})</button>
          <button class="tab" data-tab="endpoints" type="button">Endpoints (${s.endpointCount})</button>
          <button class="tab" data-tab="findings" type="button">Security Findings (${(s.findings || []).length})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select an SSO entry, certificate or endpoint to inspect its full attributes and findings.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const kSel = document.getElementById('kindFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, kind: kSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    kSel.addEventListener('change', runFilter);

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function bindRowClicks(left) {
    left.querySelectorAll('tbody tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        left.querySelectorAll('tbody tr').forEach((row) => row.classList.toggle('sel', Number(row.dataset.idx) === idx));
        post({ type: 'detail', index: idx });
      });
    });
  }

  function renderPane() {
    const left = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    const s = state.summary;

    if (state.tab === 'certs') {
      pager.style.display = 'none';
      const rows = (s.certItems || []).map((c) => `<tr>
        <td class="num">${c.line}</td>
        <td><strong><code>${esc(c.id)}</code></strong></td>
        <td>${esc(c.use)}</td>
        <td><code>${esc(c.subject)}</code></td>
        <td>${esc(c.validTo)}</td>
        <td class="${c.status === 'expired' || c.status === 'private-leak' ? 'bad' : (c.status === 'expiring-soon' ? 'warn-text' : 'ok')}">${esc(c.status)}${c.daysLeft !== null ? ` (${c.daysLeft}d)` : ''}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>ID</th><th>Use</th><th>Subject / Key</th><th>Expires</th><th>Status</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="6" class="muted">No certificates or keys found.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'endpoints') {
      pager.style.display = 'none';
      const rows = (s.endpointItems || []).map((e) => `<tr>
        <td class="num">${e.line}</td>
        <td><strong>${esc(e.name)}</strong></td>
        <td><code>${esc(e.binding)}</code></td>
        <td><code>${esc(e.location)}</code></td>
        <td class="${e.tls === 'HTTP' ? 'bad' : 'ok'}">${esc(e.tls)}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>Endpoint</th><th>Binding</th><th>URL</th><th>TLS</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="muted">No endpoints found.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'findings') {
      pager.style.display = 'none';
      const rows = (s.findings || []).map((f) => `<tr>
        <td class="num">${f.line}</td>
        <td class="${f.severity === 'error' ? 'bad' : 'warn-text'}"><strong>${esc(f.severity.toUpperCase())}</strong></td>
        <td><code>${esc(f.rule)}</code></td>
        <td>${esc(f.target)}</td>
        <td>${esc(f.message)}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>Severity</th><th>Rule</th><th>Target</th><th>Message</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="ok">No static security findings.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    pager.style.display = 'flex';
    const rows = state.rows.map((r) => {
      const sel = state.selected === r.index ? ' class="sel"' : '';
      const cls = r.risk === 'error' ? 'bad' : (r.risk === 'warning' ? 'warn-text' : 'ok');
      return `<tr data-idx="${r.index}"${sel}>
        <td class="num">${r.line}</td>
        <td><code>${esc(r.kind)}</code></td>
        <td><strong>${esc(r.name)}</strong> <span class="badge-muted">${esc(r.badge)}</span></td>
        <td><code>${esc(r.value)}</code></td>
        <td class="${cls}">${esc(r.risk)}</td>
      </tr>`;
    }).join('');
    left.innerHTML = `<table id="grid">
      <thead><tr><th class="num">Line</th><th>Kind</th><th>Entry</th><th>Value</th><th>Status</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="5" class="muted">No matching entries.</td></tr>'}</tbody>
    </table>`;
    bindRowClicks(left);

    const start = state.total ? state.page * state.pageSize + 1 : 0;
    const end = Math.min(state.total, (state.page + 1) * state.pageSize);
    document.getElementById('pageInfo').textContent = `${start}-${end} of ${state.total}`;
    document.getElementById('prev').disabled = state.page <= 0;
    document.getElementById('next').disabled = end >= state.total;
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!d) { el.innerHTML = '<p class="muted">No detail selected.</p>'; return; }
    const fHtml = (d.findings || []).length
      ? `<h4>Findings</h4><ul>${d.findings.map((f) => `<li class="${f.severity === 'error' ? 'bad' : 'warn-text'}"><code>${esc(f.rule)}</code>: ${esc(f.message)}</li>`).join('')}</ul>`
      : '';
    const aRows = (d.attrs || []).map(([k, v]) => `<tr><th>${esc(k)}</th><td><code>${esc(v)}</code></td></tr>`).join('');
    el.innerHTML = `
      <div class="dhead"><strong>${esc(d.name)}</strong><span class="badge-muted">line ${d.line}</span></div>
      ${fHtml}
      ${aRows ? `<h4 class="attr-head">Attributes</h4><table class="splits"><tbody>${aRows}</tbody></table>` : ''}
      <h4 class="attr-head">Raw snippet</h4>
      <pre class="trace">${esc(d.raw)}</pre>
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    if (m.type === 'init') {
      if (m.error) {
        app.innerHTML = `<div class="error"><strong>Could not open ${esc(m.name)}</strong><p>${esc(m.error)}</p></div>`;
        return;
      }
      state.name = m.name;
      state.summary = m.summary;
      state.pageSize = m.pageSize || 100;
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderShell();
      renderPane();
      if (state.rows.length) {
        state.selected = state.rows[0].index;
        post({ type: 'detail', index: state.selected });
      }
    } else if (m.type === 'page') {
      state.total = m.total || 0;
      state.rows = m.rows || [];
      renderPane();
    } else if (m.type === 'detail') {
      renderDetail(m.detail);
    } else if (m.type === 'hint') {
      const h = document.getElementById('hint');
      if (h) h.textContent = m.text || '';
    }
  });

  post({ type: 'ready' });
})();
