/* Generic, evidence-first analysis workspace. */
(function (global) {
  'use strict';
  const pageSize = 25;
  let session, state = { query: '', kind: 'all', page: 1, timeline: false };
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[c]));
  const failure = (r) => /ERROR|FATAL|Exception|\b4\d\d\b|\b5\d\d\b|\bfailed\b/i.test(`${r.level} ${r.message}`);
  const kind = (r) => failure(r) ? 'failures' : /https?:\/\/|API|HTTP|webservice|endpoint/i.test(`${r.component} ${r.message}`) ? 'api' : /flexi\.|script|groovy|beanshell|javascript/i.test(`${r.component} ${r.message}`) ? 'scripts' : /field|onfocus|onexit|onchange|validation/i.test(`${r.component} ${r.message}`) ? 'lifecycle' : 'events';
  const records = () => (session?.records.loggerEvents || []).filter((r) => (state.kind === 'all' || kind(r) === state.kind) && (!state.query || `${r.timestamp} ${r.level} ${r.component} ${r.message}`.toLowerCase().includes(state.query.toLowerCase())));
  const chips = (all) => ['all', 'failures', 'api', 'scripts', 'lifecycle', 'events'].map((name) => `<button class="lri-filter-chip ${state.kind === name ? 'is-active' : ''}" data-kind="${name}">${name === 'all' ? 'All events' : name} <b>${name === 'all' ? all.length : all.filter((r) => kind(r) === name).length}</b></button>`).join('');
  const table = (items) => !items.length ? '<div class="lri-empty">No records match the active filters.</div>' : `<div class="lri-table-wrap"><table class="lri-table"><thead><tr><th>Time</th><th>Level</th><th>Component</th><th>Type</th><th>Message</th><th>Evidence</th></tr></thead><tbody>${items.map((r) => `<tr><td>${esc(r.timestamp || '—')}</td><td><span class="lri-level">${esc(r.level)}</span></td><td>${esc(r.component || '—')}</td><td>${kind(r)}</td><td>${esc(r.message)}</td><td>Line ${r.sourceLine ?? '—'}</td></tr>`).join('')}</tbody></table></div>`;
  const timeline = (items) => !items.length ? '<div class="lri-empty">No events match the active filters.</div>' : `<ol class="lri-timeline">${items.map((r) => `<li><time>${esc(r.timestamp || 'Unknown time')}</time> <span class="lri-level">${esc(r.level)}</span> <strong>${esc(r.component || 'Event')}</strong><p>${esc(r.message)}</p><small>Evidence: source line ${r.sourceLine ?? 'unavailable'}</small></li>`).join('')}</ol>`;
  function render() {
    const root = document.getElementById('lri-workspace'); if (!root) return;
    if (!session) { root.innerHTML = '<div class="lri-empty">Upload a log or load a sample to open the investigation workspace.</div>'; return; }
    const all = session.records.loggerEvents, filtered = records(), pages = Math.max(1, Math.ceil(filtered.length / pageSize));
    state.page = Math.min(state.page, pages); const visible = filtered.slice((state.page - 1) * pageSize, state.page * pageSize);
    const failedApi = session.records.apiCalls.filter((api) => api.status >= 400).length;
    root.innerHTML = `<section class="lri-session-card"><div><span class="lri-eyebrow">Active analysis session</span><strong>${esc(session.source.filename)}</strong><small>${all.length.toLocaleString()} events · ${session.records.apiCalls.length} API calls · ${session.records.screens.length} observed screens</small></div><div class="lri-metrics"><span><b>${all.length}</b> Events</span><span><b>${all.filter(failure).length}</b> Failures</span><span><b>${failedApi}</b> Failed APIs</span></div></section><section class="lri-results-card"><div class="lri-toolbar"><input id="lri-search" value="${esc(state.query)}" placeholder="Search messages, APIs, scripts, fields, users…"><button id="lri-table">Results table</button><button id="lri-timeline">Session timeline</button><button id="lri-export">Download JSON</button></div><div class="lri-filter-row">${chips(all)}</div>${state.timeline ? timeline(visible) : table(visible)}<footer class="lri-pagination"><span>${filtered.length} matching records</span><button data-page="${state.page - 1}" ${state.page === 1 ? 'disabled' : ''}>Previous</button><span>Page ${state.page} of ${pages}</span><button data-page="${state.page + 1}" ${state.page === pages ? 'disabled' : ''}>Next</button></footer></section>`;
    root.querySelector('#lri-search').oninput = (e) => { state.query = e.target.value; state.page = 1; render(); };
    root.querySelectorAll('[data-kind]').forEach((b) => b.onclick = () => { state.kind = b.dataset.kind; state.page = 1; render(); });
    root.querySelectorAll('[data-page]').forEach((b) => b.onclick = () => { state.page = Number(b.dataset.page); render(); });
    root.querySelector('#lri-table').onclick = () => { state.timeline = false; render(); };
    root.querySelector('#lri-timeline').onclick = () => { state.timeline = true; render(); };
    root.querySelector('#lri-export').onclick = () => { const blob = new Blob([JSON.stringify({ source: session.source, filters: state, records: filtered }, null, 2)], { type: 'application/json' }); const url = URL.createObjectURL(blob); const link = document.createElement('a'); link.href = url; link.download = 'log-radar-intelligence-filtered-events.json'; link.click(); URL.revokeObjectURL(url); };
  }
  global.addEventListener('lri:session-ready', (e) => { session = e.detail.session; state = { query: '', kind: 'all', page: 1, timeline: false }; render(); });
})(window);
