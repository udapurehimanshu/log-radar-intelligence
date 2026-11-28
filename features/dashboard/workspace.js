/* Investigation-first dashboard. Rendered from the deterministic LRI session only. */
(function investigationWorkspace() {
  'use strict';
  const root = document.getElementById('lri-workspace');
  if (!root) return;

  const state = { session: null, query: '', mode: 'all', selectedScreenId: '', selectedFieldId: '', selectedEventId: '' };
  const esc = value => String(value == null ? '' : value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const records = () => state.session?.records || { screens: [], fields: [], lifecycleEvents: [], apiCalls: [], loggerEvents: [], statusMessages: [], incidents: [], unmappedEvents: [] };
  const byTime = list => [...list].sort((a, b) => String(a.timestamp || '').localeCompare(String(b.timestamp || '')));
  const label = type => ({ load: 'Field loaded', focus: 'Field focus', blur: 'Field exit', change: 'Value changed', input: 'Value entered', select: 'Value selected', validation: 'Validation', submit: 'Submitted', api_trigger: 'API triggered', response: 'Response received' }[type] || type);
  const tone = event => /ERROR|FATAL|exception|failed/i.test(`${event.level || ''} ${event.message || ''}`) ? 'danger' : event.type === 'validation' ? 'notice' : 'normal';
  const matching = event => {
    const q = state.query.trim().toLowerCase();
    if (!q) return true;
    return [event.message, event.type, event.level, event.component, event.timestamp, event.field, event.screen].some(v => String(v || '').toLowerCase().includes(q));
  };
  function timelineEvents() {
    const r = records();
    let events = r.loggerEvents.filter(matching);
    const selectedScreen = r.screens.find(s => s.id === state.selectedScreenId);
    if (selectedScreen) events = events.filter(e => e.screen === selectedScreen.name);
    if (state.mode === 'errors') events = events.filter(e => /ERROR|FATAL|exception|failed/i.test(`${e.level} ${e.message}`));
    if (state.mode === 'api') events = events.filter(e => /https?:\/\/|webservice|api|response/i.test(e.message));
    if (state.mode === 'status') events = events.filter(e => r.statusMessages.some(s => s.loggerEventId === e.id));
    if (state.mode === 'field' && state.selectedFieldId) events = events.filter(e => e.fieldId === state.selectedFieldId);
    return byTime(events);
  }
  function visibleFields() { const r = records(); return state.selectedScreenId ? r.fields.filter(f => f.screenId === state.selectedScreenId) : r.fields; }
  function selectedField() { const fields = visibleFields(); return fields.find(f => f.id === state.selectedFieldId) || fields[0] || null; }
  function selectedEvent() { const r = records(); return r.loggerEvents.find(e => e.id === state.selectedEventId) || timelineEvents()[0] || null; }
  function selectField(id) { state.selectedFieldId = id; render(); }
  function selectEvent(id) { state.selectedEventId = id; render(); }
  function metric(kind, value, text) { return `<button class="lri-metric ${state.mode === kind ? 'is-active' : ''}" type="button" data-mode="${kind}"><strong>${esc(value)}</strong><span>${esc(text)}</span></button>`; }
  function render() {
    const r = records();
    if (!state.session) { root.innerHTML = `<section class="lri-investigation lri-empty"><h2>Investigation workspace</h2><p>Upload a log file to build an evidence-backed investigation. No sample findings are shown here.</p></section>`; return; }
    if (!state.selectedScreenId && r.screens[0]) state.selectedScreenId = r.screens[0].id;
    const fields = visibleFields();
    if (!fields.some(f => f.id === state.selectedFieldId)) state.selectedFieldId = fields[0]?.id || '';
    const field = selectedField(), events = timelineEvents(), active = selectedEvent();
    const lifecycle = field ? byTime(r.lifecycleEvents.filter(e => e.fieldId === field.id)) : [];
    const fieldLogs = field ? r.loggerEvents.filter(e => e.fieldId === field.id) : [];
    const fieldIncidents = field ? r.incidents.filter(i => i.fieldId === field.id) : [];
    const relatedApi = fieldLogs.flatMap(e => r.apiCalls.filter(a => (a.relatedEventIds || []).includes(e.id)));
    const flow = lifecycle.slice(0, 8);
    root.innerHTML = `
      <section class="lri-investigation" aria-label="Investigation workspace">
        <header class="lri-investigation-head">
          <div><p class="lri-eyebrow">Active investigation</p><h2>${esc(state.session.source.filename)}</h2><p>Evidence organized from parsed log entries. Relationships without explicit evidence remain unmapped.</p></div>
          <label class="lri-search"><span>Search evidence</span><input id="lri-investigation-search" value="${esc(state.query)}" placeholder="Search events, fields, errors…" /></label>
        </header>
        <div class="lri-metrics" aria-label="Investigation metrics">
          ${metric('all', r.screens.length, 'Screens identified')}${metric('field', r.fields.length, 'Fields identified')}${metric('api', r.apiCalls.length, 'API calls')}${metric('errors', r.incidents.length, 'Errors observed')}${metric('all', r.loggerEvents.length, 'Logger events')}${metric('status', r.statusMessages.length, 'Status messages')}
        </div>
        <section class="lri-flow-card"><div class="lri-section-heading"><div><h3>Observed execution flow</h3><p>${flow.length ? 'Only lifecycle evidence assigned to an explicit field is shown.' : 'No field lifecycle sequence was identified in this log.'}</p></div></div>
          <div class="lri-flow">${flow.length ? flow.map((e, i) => `<button type="button" data-event="${esc(e.loggerEventId)}" class="lri-flow-step ${tone(e)}"><b>${esc(label(e.type))}</b><small>${esc(e.timestamp || 'No timestamp')}</small></button>${i < flow.length - 1 ? '<span aria-hidden="true">→</span>' : ''}`).join('') : '<span class="lri-muted">Lifecycle evidence will appear when logs explicitly identify a field and event.</span>'}</div>
        </section>
        <div class="lri-investigation-grid">
          <section class="lri-panel lri-timeline-panel"><div class="lri-section-heading"><div><h3>Investigation timeline</h3><p>${events.length} matching event${events.length === 1 ? '' : 's'}</p></div></div><div class="lri-timeline-list">${events.length ? events.slice(0, 80).map(e => `<button type="button" data-event="${esc(e.id)}" class="lri-timeline-row ${e.id === active?.id ? 'selected' : ''} ${tone(e)}"><time>${esc(e.timestamp || 'Unknown time')}</time><b>${esc(e.level || 'EVENT')}</b><span>${esc(e.message || '(no message)')}</span></button>`).join('') : '<p class="lri-muted">No evidence matches the active filters.</p>'}</div></section>
          <section class="lri-panel lri-field-panel"><div class="lri-section-heading"><div><h3>Field intelligence</h3><p>Evidence-backed field lifecycle</p></div><div class="lri-context-selects">${r.screens.length ? `<label>Screen<select id="lri-screen-select" aria-label="Select screen">${r.screens.map(s => `<option value="${esc(s.id)}" ${s.id === state.selectedScreenId ? 'selected' : ''}>${esc(s.name)}</option>`).join('')}</select></label>` : ''}${fields.length ? `<label>Field<select id="lri-field-select" aria-label="Select field">${fields.map(f => `<option value="${esc(f.id)}" ${f.id === field?.id ? 'selected' : ''}>${esc(f.name)}</option>`).join('')}</select></label>` : ''}</div>
          ${field ? `<div class="lri-field-summary"><div><span>Field</span><strong>${esc(field.name)}</strong></div><div><span>Identifier</span><strong>${esc(field.identifier || 'Not recorded')}</strong></div><div><span>Screen</span><strong>${esc(r.screens.find(s => s.id === field.screenId)?.name || 'Not recorded')}</strong></div><div><span>Observed events</span><strong>${fieldLogs.length}</strong></div></div>
          <h4>Lifecycle sequence</h4><ol class="lri-lifecycle">${lifecycle.length ? lifecycle.map(e => `<li><button type="button" data-event="${esc(e.loggerEventId)}"><b>${esc(label(e.type))}</b><small>${esc(e.timestamp || 'No timestamp')} · ${esc(e.provenance || 'evidence')}</small></button></li>`).join('') : '<li class="lri-muted">No lifecycle event was confidently associated with this field.</li>'}</ol>
          <div class="lri-related"><h4>Directly correlated APIs</h4>${relatedApi.length ? relatedApi.map(a => `<p><b>${esc(a.method || 'API')} ${esc(a.endpoint || a.name)}</b>${a.status != null ? ` · HTTP ${esc(a.status)}` : ''}</p>`).join('') : '<p class="lri-muted">No API is directly correlated by an explicit transaction identifier.</p>'}</div>` : '<div class="lri-empty-inline"><h4>No fields identified</h4><p>Field intelligence requires an explicit field identifier/name in the uploaded log.</p></div>'}</section>
          <aside class="lri-panel lri-evidence-panel"><div class="lri-section-heading"><div><h3>Evidence summary</h3><p>Observed facts, not generated conclusions</p></div></div>${fieldIncidents.length ? `<div class="lri-observed-error"><b>Observed error${fieldIncidents.length > 1 ? 's' : ''}</b><p>${esc(fieldIncidents[0].summary)}</p></div>` : '<p class="lri-muted">No error is explicitly assigned to the selected field.</p>'}<h4>Unmapped events</h4><p>${r.unmappedEvents.length} event${r.unmappedEvents.length === 1 ? '' : 's'} retained because no field relationship could be established.</p><button class="lri-show-unmapped" type="button" data-mode="unmapped">Review unmapped evidence</button></aside>
        </div>
        <section class="lri-panel lri-raw-panel"><div class="lri-section-heading"><div><h3>Selected raw evidence</h3><p>${active ? `Line ${esc(active.sourceLine ?? 'unknown')} · ${esc(active.component || 'unknown source')}` : 'Select an event from the timeline.'}</p></div></div>${active ? `<pre>${esc((active.rawLines || [active.message]).join('\n'))}</pre>` : '<p class="lri-muted">No selected event.</p>'}</section>
      </section>`;
    root.querySelector('#lri-investigation-search')?.addEventListener('input', e => { state.query = e.target.value; render(); });
    root.querySelector('#lri-screen-select')?.addEventListener('change', e => { state.selectedScreenId = e.target.value; state.selectedFieldId = ''; render(); });
    root.querySelector('#lri-field-select')?.addEventListener('change', e => selectField(e.target.value));
    root.querySelectorAll('[data-event]').forEach(el => el.addEventListener('click', () => selectEvent(el.dataset.event)));
    root.querySelectorAll('[data-mode]').forEach(el => el.addEventListener('click', () => { const mode = el.dataset.mode; if (mode === 'unmapped') { state.query = ''; state.mode = 'all'; render(); document.querySelector('.lri-evidence-panel')?.scrollIntoView({ behavior: 'smooth', block: 'start' }); return; } state.mode = mode; render(); }));
  }
  window.addEventListener('lri:session-ready', event => { state.session = event.detail.session; state.query = ''; state.mode = 'all'; state.selectedScreenId = ''; state.selectedFieldId = ''; state.selectedEventId = ''; render(); });
  render();
})();
