/* Investigation-first dashboard. Rendered from the deterministic LRI session only. */
(function investigationWorkspace() {
  'use strict';
  const root = document.getElementById('lri-workspace');
  if (!root) return;

  const state = { session: null, query: '', mode: 'all', selectedScreenId: '', selectedFieldId: '', selectedEventId: '', selectedThread: '', hideNoise: false, bookmarks: new Set(), compareDiff: null, tailTimer: null, tailPath: '', inlineAiQ: '', inlineAiA: '' };
  const esc = value => String(value == null ? '' : value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const records = () => state.session?.records || { screens: [], fields: [], lifecycleEvents: [], apiCalls: [], loggerEvents: [], statusMessages: [], incidents: [], unmappedEvents: [], unreturnedApis: [], threads: [] };
  const byTime = list => [...list].sort((a, b) => String(a.timestamp || '').localeCompare(String(b.timestamp || '')));
  const label = type => ({ load: 'Field loaded', focus: 'Field focus', blur: 'Field exit', change: 'Value changed', input: 'Value entered', select: 'Value selected', validation: 'Validation', submit: 'Submitted', api_trigger: 'API triggered', response: 'Response received' }[type] || type);
  const tone = event => /ERROR|FATAL|exception|failed/i.test(`${event.level || ''} ${event.message || ''}`) ? 'danger' : event.type === 'validation' ? 'notice' : 'normal';
  const isNoiseEvent = e => e.level === 'TRACE' && /GlobalTranslation|FlexiAPI\.getObject|WebJsonRenderer|FLEXI_SKIP_RENDER/i.test(e.message || '');
  const matching = event => {
    const q = state.query.trim().toLowerCase();
    if (!q) return true;
    return [event.message, event.type, event.level, event.component, event.timestamp, event.field, event.screen, event.thread].some(v => String(v || '').toLowerCase().includes(q));
  };
  function timelineEvents() {
    const r = records();
    let events = r.loggerEvents.filter(matching);
    const selectedScreen = r.screens.find(s => s.id === state.selectedScreenId);
    if (selectedScreen) events = events.filter(e => e.screen === selectedScreen.name);
    if (state.selectedThread) events = events.filter(e => e.thread === state.selectedThread);
    if (state.hideNoise) events = events.filter(e => !isNoiseEvent(e));
    if (state.mode === 'errors') events = events.filter(e => /ERROR|FATAL|exception|failed/i.test(`${e.level} ${e.message}`));
    if (state.mode === 'api') events = events.filter(e => /https?:\/\/|webservice|api|response/i.test(e.message));
    if (state.mode === 'status') events = events.filter(e => r.statusMessages.some(s => s.loggerEventId === e.id));
    if (state.mode === 'field' && state.selectedFieldId) events = events.filter(e => e.fieldId === state.selectedFieldId);
    if (state.mode === 'bookmarks') events = events.filter(e => state.bookmarks.has(e.id));
    return byTime(events);
  }
  function visibleFields() { const r = records(); return state.selectedScreenId ? r.fields.filter(f => f.screenId === state.selectedScreenId) : r.fields; }
  function selectedField() { const fields = visibleFields(); return fields.find(f => f.id === state.selectedFieldId) || fields[0] || null; }
  function selectedEvent() { const r = records(); return r.loggerEvents.find(e => e.id === state.selectedEventId) || timelineEvents()[0] || r.loggerEvents[0] || null; }
  function selectField(id) { state.selectedFieldId = id; render(); }
  function selectEvent(id, scrollRaw) {
    if (!id) return;
    state.selectedEventId = id;
    render();
    if (scrollRaw) document.querySelector('.lri-raw-panel')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
  function traceVariableLineage(text) {
    const assigns = [];
    const pat = /\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*new\s+(?:org\.json\.)?JSON(?:Object|Array)\(\s*([A-Za-z0-9_.]+\.getRawResponse\(\)|[A-Za-z0-9_]+)\s*\)/g;
    let m;
    while ((m = pat.exec(text)) !== null) assigns.push(`${m[2]} → ${m[1]}`);
    const getPat = /\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\.getJSON(?:Array|Object|String)\(\s*["']([^"']+)["']\s*\)/g;
    while ((m = getPat.exec(text)) !== null) assigns.push(`${m[2]}.get("${m[3]}") → ${m[1]}`);
    return assigns.slice(0, 4);
  }
  const MEMORY_KEY = 'lri_ticket_memory_v1';
  function getTicketMemory() {
    try { return JSON.parse(localStorage.getItem(MEMORY_KEY) || '{}'); } catch (_) { return {}; }
  }
  function saveTicketNote(fp, note) {
    try {
      const mem = getTicketMemory();
      mem[fp] = { note, updatedAt: new Date().toISOString().slice(0, 10) };
      localStorage.setItem(MEMORY_KEY, JSON.stringify(mem));
    } catch (_) {}
  }
  function buildFingerprint(r, field, trace) {
    const scr = r.screens.find(s => s.id === field?.screenId)?.name || r.screens[0]?.name || 'ANY';
    const api = trace?.failingApi?.name || 'NONE';
    const key = (trace?.evidence?.[0] || 'ERR').replace(/[^a-zA-Z0-9_-]+/g, '_');
    return `${scr}::${api}::${key}`;
  }
  function computeBaselineDiff(currentRecords, baselineText, baselineName) {
    const lines = baselineText.split(/\r?\n/).filter(Boolean);
    const baseParsed = lines.slice(0, 20000).map((line, idx) => {
      const m = line.match(/^\[(FATAL|ERROR|WARN|INFO|DEBUG|TRACE)\s*\]\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[\.\d]*)\s+\[([^\]]+)\]\s+(.+)$/i);
      return m ? { level: m[1].toUpperCase(), timestamp: m[2], thread: m[3], message: m[4], index: idx, rawLines: [line] } : { level: 'INFO', message: line, index: idx, rawLines: [line] };
    });
    const baseSession = window.LRI?.createSession ? window.LRI.createSession({ filename: baselineName, parsed: baseParsed, analysis: {} }) : null;
    if (!baseSession) return null;
    const br = baseSession.records;
    const baseErrSet = new Set(br.incidents.map(i => i.summary.slice(0, 80)));
    const newIncidents = currentRecords.incidents.filter(i => !baseErrSet.has(i.summary.slice(0, 80)));
    const baseScreens = new Set(br.screens.map(s => s.name));
    const newScreens = currentRecords.screens.filter(s => !baseScreens.has(s.name)).map(s => s.name);
    const baseFields = new Set(br.fields.map(f => f.name));
    const missingFields = [...baseFields].filter(n => !currentRecords.fields.some(f => f.name === n));
    return { baselineName, totalBase: br.loggerEvents.length, baseErrors: br.incidents.length, currErrors: currentRecords.incidents.length, newIncidents: newIncidents.slice(0, 5), newScreens, missingFields: missingFields.slice(0, 8) };
  }
  function inspectScreenDefinition(scrDef, fieldName, serviceName) {
    if (!scrDef) return null;
    try {
      const obj = typeof scrDef === 'string' ? JSON.parse(scrDef) : scrDef;
      const hits = [];
      const scriptKeys = ['onExit', 'onExitScript', 'beforeExit', 'beforeExitScript', 'onFocus', 'onFocusScript', 'onKeyPress', 'onKeyPressScript', 'webService', 'lovStatement', 'renderedLogic'];
      const scan = (node, path) => {
        if (!node || typeof node !== 'object') return;
        if (Array.isArray(node)) { node.forEach((item, idx) => scan(item, `${path}[${idx}]`)); return; }
        const nodeId = node.id || node.name || node.fieldName || '';
        const matchesField = fieldName && String(nodeId).toUpperCase() === fieldName.toUpperCase();
        scriptKeys.forEach(k => {
          if (typeof node[k] === 'string' && node[k].trim()) {
            const val = node[k];
            if (matchesField || (serviceName && val.includes(serviceName)) || (fieldName && val.includes(fieldName))) {
              hits.push({ field: nodeId || fieldName || 'Screen', handler: k, snippet: val.trim().slice(0, 140) });
            }
          }
        });
        Object.keys(node).forEach(k => { if (typeof node[k] === 'object') scan(node[k], `${path}.${k}`); });
      };
      scan(obj, 'screen');
      if (hits.length) return hits[0];
      const rawStr = JSON.stringify(obj);
      if (fieldName && rawStr.includes(fieldName)) return { field: fieldName, handler: 'definition', snippet: `Field "${fieldName}" present in uploaded Screen JSON` };
      if (serviceName && rawStr.includes(serviceName)) return { field: serviceName, handler: 'service', snippet: `Service "${serviceName}" referenced in uploaded Screen JSON` };
    } catch (_) {}
    return null;
  }
  function traceRootCause(r, field, fieldIncidents) {
    const incident = fieldIncidents[0] || r.incidents[0] || null;
    if (!incident) return null;
    const targetEvent = r.loggerEvents.find(e => e.id === incident.loggerEventId) || null;
    const targetIdx = targetEvent ? r.loggerEvents.indexOf(targetEvent) : -1;
    const sliceStart = Math.max(0, targetIdx - 20);
    const preceding = targetIdx > 0 ? r.loggerEvents.slice(sliceStart, targetIdx) : [];
    const threadSlice = targetEvent?.thread ? preceding.filter(e => e.thread === targetEvent.thread) : preceding;
    const contextSlice = threadSlice.length ? threadSlice : preceding;

    const triggerEvent = [...contextSlice].reverse().find(e => /onExit|onBlur|onFocus|onChange|onSubmit|callWebService|invokeWebService/i.test(e.message || ''));
    const fullText = [incident.summary || '', ...contextSlice.map(e => e.message || '')].join('\n');

    const matchedApis = (r.apiCalls || []).filter(a => {
      const n = a.name && a.name !== 'Unnamed API' ? a.name : '';
      const ep = a.endpoint || '';
      return (n && fullText.includes(n)) || (ep && fullText.includes(ep)) || (a.relatedEventIds || []).includes(targetEvent?.id);
    });
    const isBlankResp = resp => !!resp && (/"items"\s*:\s*\[\s*\]|"data"\s*:\s*\[\s*\]|"count"\s*:\s*0|\[\s*\]|\{\s*\}/.test(resp));
    const failingApi = matchedApis.find(a => (a.status && a.status >= 400) || isBlankResp(a.response)) || matchedApis[0] || null;

    const oraM = fullText.match(/ORA-\d{5}/i);
    const httpM = fullText.match(/(?:Response Code|HTTP)\s*[:=]?\s*(4\d{2}|5\d{2})/i);
    const excM = fullText.match(/\b(NullPointerException|JSONException|TargetError|SQLException|ClassCastException|NumberFormatException|ArrayIndexOutOfBoundsException|IllegalArgumentException)\b/);
    const jsonKeyM = fullText.match(/getJSON(?:Array|Object|String|Int|Boolean)\(\s*["']([^"']+)["']\s*\)/);
    const exprM = fullText.match(/([A-Za-z0-9_.]+\.(?:getJSON(?:Array|Object|String)|getRawResponse|callWebService)\([^)]*\))/);
    const wsCallM = fullText.match(/\b([A-Z][A-Z0-9_]{2,})\.(?:callWebService|runScript)/);
    const timeoutM = fullText.match(/\b(SocketTimeoutException|Read timed out|Connection timed out|ETIMEDOUT)\b/i);

    const scrDef = typeof window !== 'undefined' && window.STATE?.screenDefinition;
    const screenHit = inspectScreenDefinition(scrDef, field?.name, wsCallM?.[1]);

    const hypotheses = [];
    const addHyp = (id, title, score, evidence, fix, nextCheck) => hypotheses.push({ id, title, score: Math.min(96, Math.max(30, score)), evidence, fix, nextCheck });

    if (oraM || /SQLException/i.test(fullText)) {
      const ev = [oraM ? oraM[0].toUpperCase() : 'SQLException'];
      if (threadSlice.length) ev.push('Same thread');
      addHyp('db', `Database query error (${oraM ? oraM[0].toUpperCase() : 'SQLException'}) during execution.`, 84 + (oraM ? 8 : 0), ev,
        'Validate SQL column/table names and check bound parameters for null or mismatched types before executeQuery().',
        'Inspect the SQL statement and bound parameters in the preceding log lines.');
    }
    if (httpM || (failingApi && failingApi.status >= 400)) {
      const code = httpM?.[1] || failingApi?.status;
      const ev = [`HTTP ${code}`];
      if (failingApi?.name) ev.push(failingApi.name);
      if (threadSlice.length) ev.push('Same thread');
      addHyp('http', `Downstream API${failingApi ? ` "${failingApi.name}"` : ''} returned HTTP ${code}.`, 82 + (failingApi ? 8 : 0), ev,
        `Check HTTP ${code} cause (auth/role for 401/403, endpoint/params for 404/400, upstream health for 5xx) and guard script execution on status == 200.`,
        `Replay ${failingApi?.name || 'the failing endpoint'} with the exact request payload.`);
    }
    if (failingApi && isBlankResp(failingApi.response)) {
      const ev = ['HTTP 200 Empty', failingApi.name];
      if (jsonKeyM) ev.push(`Reads "${jsonKeyM[1]}"`);
      addHyp('blank_api', `API "${failingApi.name}" returned an empty payload, causing downstream script processing to fail.`, 78 + (jsonKeyM ? 12 : 0), ev,
        `if (json != null && json.has("${jsonKeyM?.[1] || 'items'}") && json.getJSONArray("${jsonKeyM?.[1] || 'items'}").length() > 0) {\n  // safe processing\n}`,
        `Verify why "${failingApi.name}" returned 0 records for the current input parameters.`);
    }
    if (excM || jsonKeyM) {
      const ev = [];
      if (excM) ev.push(excM[1]);
      if (jsonKeyM) ev.push(`Key "${jsonKeyM[1]}"`);
      if (wsCallM) ev.push(wsCallM[1]);
      const base = 62 + (excM ? 14 : 0) + (jsonKeyM ? 12 : 0) + (threadSlice.length ? 4 : 0);
      const fixCode = jsonKeyM
        ? `String raw = ${wsCallM?.[1] || 'WS'}.getRawResponse();\nif (raw != null && !raw.isEmpty()) {\n  JSONObject json = new JSONObject(raw);\n  if (json.has("${jsonKeyM[1]}") && !json.isNull("${jsonKeyM[1]}")) {\n    // read "${jsonKeyM[1]}" safely\n  }\n}`
        : `Add null/empty guard before invoking methods inside ${wsCallM?.[1] || 'the script handler'}.`;
      addHyp('script_null', `${excM?.[1] || 'Script error'}${jsonKeyM ? ` reading JSON key "${jsonKeyM[1]}"` : ''}${wsCallM ? ` in ${wsCallM[1]}` : ''}.`, base, ev, fixCode,
        `Check whether ${wsCallM?.[1] || 'the upstream call'} returned null or omitted "${jsonKeyM?.[1] || 'expected field'}".`);
    }
    if (timeoutM || (failingApi && typeof failingApi.durationMs === 'number' && failingApi.durationMs >= 5000)) {
      const ev = [timeoutM ? timeoutM[1] : `${failingApi.durationMs}ms latency`];
      addHyp('timeout', `Upstream call timed out or exceeded latency threshold (${ev[0]}).`, 74, ev,
        'Add timeout handling/retry with fallback UI message so downstream scripts do not parse an incomplete response.',
        'Check upstream service latency and payload size.');
    }
    if (!hypotheses.length) {
      addHyp('generic', `Execution failed${wsCallM ? ` in ${wsCallM[1]}` : ''} on ${field?.name || 'this context'}.`, 45, [targetEvent?.level || 'ERROR'],
        'Inspect the raw evidence block and preceding thread events to isolate the failing input.',
        'Enable DEBUG/INFO logging around this handler if payload details are missing.');
    }

    hypotheses.sort((a, b) => b.score - a.score);
    const primary = hypotheses[0];
    const secondary = hypotheses[1] && (primary.score - hypotheses[1].score <= 18) ? hypotheses[1] : null;
    const tier = primary.score >= 80 ? 'High' : primary.score >= 60 ? 'Medium' : 'Low';
    if (screenHit) primary.evidence.push(`Screen JSON: ${screenHit.handler}`);

    const steps = [];
    if (triggerEvent) steps.push({ label: 'Trigger', detail: triggerEvent.field || triggerEvent.component || 'User/Field action', eventId: triggerEvent.id });
    if (failingApi) steps.push({ label: 'API Call', detail: `${failingApi.name}${failingApi.status ? ` (HTTP ${failingApi.status})` : ''}`, eventId: (failingApi.relatedEventIds || [])[0] || targetEvent?.id || '' });
    if (targetEvent) steps.push({ label: 'Failure', detail: excM?.[1] || oraM?.[0] || (httpM ? `HTTP ${httpM[1]}` : targetEvent.level || 'ERROR'), eventId: targetEvent.id });

    const lineage = traceVariableLineage(fullText);
    const silentHangs = (r.unreturnedApis || []).filter(u => !targetEvent?.thread || u.thread === targetEvent.thread);
    let brainExtra = null;
    if (failingApi && typeof window !== 'undefined' && window.LOGRADAR_BRAIN?.investigateAPI) {
      try {
        const br = window.LOGRADAR_BRAIN.investigateAPI({ name: failingApi.name, endpoint: failingApi.endpoint, status: failingApi.status, ms: failingApi.durationMs, response: failingApi.response, request: failingApi.request });
        if (br?.investigation) brainExtra = br.investigation;
      } catch (_) {}
    }

    return {
      cause: primary.title,
      confidence: primary.score,
      tier,
      evidence: primary.evidence,
      fix: brainExtra?.loggerSuggestion || primary.fix,
      nextCheck: brainExtra?.nextSteps || primary.nextCheck,
      brainRecs: (brainExtra?.recommendations || []).slice(0, 3),
      secondary,
      expression: exprM?.[1] || null,
      lineage,
      silentHangs,
      screenHit,
      steps,
      incident,
      targetEvent,
      failingApi
    };
  }
  function buildTicketMarkdown(r, field, trace) {
    const scrName = r.screens.find(s => s.id === field?.screenId)?.name || r.screens[0]?.name || 'Unknown';
    const lines = [
      `### Incident Root Cause Summary`,
      `- **Log File:** ${state.session?.source?.filename || 'Unknown'}`,
      `- **Screen / Field:** ${scrName} / ${field?.name || 'N/A'}`,
      `- **Root Cause (${trace.confidence}% ${trace.tier}):** ${trace.cause}`,
      `- **Evidence:** ${trace.evidence.join(', ')}`,
    ];
    if (trace.failingApi) lines.push(`- **Correlated API:** ${trace.failingApi.method || 'API'} ${trace.failingApi.endpoint || trace.failingApi.name}${trace.failingApi.status ? ` (HTTP ${trace.failingApi.status})` : ''}`);
    if (trace.screenHit) lines.push(`- **Screen JSON:** ${trace.screenHit.field} → \`${trace.screenHit.handler}\``);
    if (trace.expression) lines.push(`- **Failing Expression:** \`${trace.expression}\``);
    if (trace.fix) lines.push('', '**Suggested Fix:**', '```java', trace.fix, '```');
    lines.push('', '**Observed Error:**', '```', String(trace.incident.summary || '').slice(0, 600), '```');
    return lines.join('\n');
  }
  function renderBentoOverview(r, field, trace) {
    const apis = r.apiCalls || [];
    const failedApis = apis.filter(a => a.status >= 400).length;
    const avgMs = apis.filter(a => typeof a.durationMs === 'number').length
      ? Math.round(apis.filter(a => typeof a.durationMs === 'number').reduce((s, a) => s + a.durationMs, 0) / apis.filter(a => typeof a.durationMs === 'number').length)
      : null;
    const scrName = r.screens[0]?.name || 'No screen';
    const hasScrJson = !!(typeof window !== 'undefined' && window.STATE?.screenDefinition);
    const total = r.loggerEvents.length || 1;
    const errRate = ((r.incidents.length / total) * 100).toFixed(1);

    // 8-bar mini sparkline for Error & Event Trend
    const bCount = 8;
    const step = Math.max(1, Math.ceil(r.loggerEvents.length / bCount));
    const miniBars = Array.from({ length: bCount }, (_, i) => {
      const sl = r.loggerEvents.slice(i * step, (i + 1) * step);
      const errs = sl.filter(e => tone(e) === 'danger').length;
      const pct = Math.max(12, Math.min(100, Math.round((sl.length / Math.max(1, step)) * 100)));
      const epct = errs ? Math.max(18, Math.min(100, Math.round((errs / Math.max(1, sl.length)) * 100))) : 0;
      return `<div class="lri-mini-bar-col" style="--d:${i * 35}ms"><span class="lri-mini-bar-bg" style="height:${pct}%"></span>${epct ? `<span class="lri-mini-bar-fg" style="height:${epct}%"></span>` : ''}</div>`;
    }).join('');

    // SVG polyline for API Latency Curve
    const latVals = apis.slice(0, 10).map(a => typeof a.durationMs === 'number' ? a.durationMs : 40);
    const pts = latVals.length >= 2 ? latVals : [18, 28, 22, 40, 32, 26];
    const maxLat = Math.max(1, ...pts);
    const polyPts = pts.map((v, i) => `${Math.round((i / (pts.length - 1)) * 180)},${Math.round(38 - (v / maxLat) * 30)}`).join(' ');

    return `
      <div class="lri-bento-grid">
        <button type="button" class="lri-bento-card is-highlight" style="--stagger:0" data-nav="analyzer">
          <div class="lri-bento-label">Investigation Summary</div>
          <div class="lri-bento-copy"><b>${esc(r.incidents.length)} error${r.incidents.length === 1 ? '' : 's'}</b> and <b>${esc(apis.length)} API call${apis.length === 1 ? '' : 's'}</b> across ${esc(r.loggerEvents.length.toLocaleString())} lines. ${trace ? esc(trace.cause.slice(0, 88)) : 'No critical failures observed.'}</div>
          <div class="lri-bento-foot"><span>Open Root Cause Analysis</span><span aria-hidden="true">→</span></div>
        </button>
        <button type="button" class="lri-bento-card" style="--stagger:1" data-nav="timeline">
          <div class="lri-bento-label">Event &amp; Error Trend</div>
          <div class="lri-bento-copy">Error density is <b>${esc(errRate)}%</b> across <b>${esc(r.loggerEvents.length.toLocaleString())}</b> parsed events.</div>
          <div class="lri-mini-bars">${miniBars}</div>
          <div class="lri-bento-foot"><span>See timeline</span><span aria-hidden="true">→</span></div>
        </button>
        <button type="button" class="lri-bento-card" style="--stagger:2" data-nav="api">
          <div class="lri-bento-label">API Latency &amp; Failures</div>
          <div class="lri-bento-copy">${failedApis ? `<b>${esc(failedApis)} failing</b> out of ${esc(apis.length)} calls.` : `${esc(apis.length)} calls tracked cleanly.`}</div>
          <div class="lri-bento-stat">${avgMs != null ? `${esc(avgMs)}ms` : `${esc(apis.length)} APIs`}</div>
          <div class="lri-bento-foot"><span>Open API Tracker</span><span aria-hidden="true">→</span></div>
        </button>
        <button type="button" class="lri-bento-card" style="--stagger:3" data-nav="debugger">
          <div class="lri-bento-label">Screens &amp; Artifacts</div>
          <div class="lri-bento-copy"><b>${esc(r.screens.length)} screen${r.screens.length === 1 ? '' : 's'}</b> detected (${esc(scrName)}). Screen JSON is <b>${hasScrJson ? 'attached' : 'not loaded'}</b>.</div>
          <div class="lri-bento-foot"><span>Open Screen Debugger</span><span aria-hidden="true">→</span></div>
        </button>
        <button type="button" class="lri-bento-card" style="--stagger:4" data-mode="field">
          <div class="lri-bento-label">Field Intelligence</div>
          <div class="lri-bento-copy">Tracking lifecycle across <b>${esc(r.fields.length)}</b> identified UI fields.</div>
          <div class="lri-bento-stat">${esc(r.fields.length)}</div>
          <div class="lri-bento-foot"><span>Inspect fields</span><span aria-hidden="true">→</span></div>
        </button>
        <button type="button" class="lri-bento-card" style="--stagger:5" data-nav="flow">
          <div class="lri-bento-label">Execution &amp; Status</div>
          <div class="lri-bento-copy"><b>${esc(r.lifecycleEvents.length)}</b> lifecycle steps and <b>${esc(r.statusMessages.length)}</b> user status messages recorded.</div>
          <div class="lri-bento-foot"><span>Open Execution Flow</span><span aria-hidden="true">→</span></div>
        </button>
        <button type="button" class="lri-bento-card" style="--stagger:6" data-nav="graph">
          <div class="lri-bento-label">Threads &amp; Sessions</div>
          <div class="lri-bento-copy">Activity spans <b>${esc((r.threads || []).length)}</b> execution thread${(r.threads || []).length === 1 ? '' : 's'}${r.unreturnedApis?.length ? ` · <b>${esc(r.unreturnedApis.length)} unreturned API</b>` : ''}.</div>
          <div class="lri-bento-stat">${esc((r.threads || []).length)}</div>
          <div class="lri-bento-foot"><span>Open Investigation Graph</span><span aria-hidden="true">→</span></div>
        </button>
        <button type="button" class="lri-bento-card" style="--stagger:7" data-nav="api">
          <div class="lri-bento-label">Response Curve</div>
          <div class="lri-bento-copy">${latVals.length ? `Peak latency <b>${esc(Math.max(...latVals))}ms</b> across recent calls.` : 'Upload logs with API timings to plot response curve.'}</div>
          <svg class="lri-spark-svg" viewBox="0 0 180 42" aria-hidden="true"><polyline fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" points="${polyPts}" /></svg>
          <div class="lri-bento-foot"><span>See slowest APIs</span><span aria-hidden="true">→</span></div>
        </button>
      </div>
      <div class="lri-inline-ai-wrap">
        <div class="lri-inline-pills">
          <button type="button" class="lri-inline-pill" data-ask="Why did the request fail?">Why did it fail?</button>
          <button type="button" class="lri-inline-pill" data-ask="Find API response">Find API response</button>
          <button type="button" class="lri-inline-pill" data-ask="Show blank APIs">Blank APIs</button>
          <button type="button" class="lri-inline-pill" data-ask="Explain the database error">SQL / ORA errors</button>
          <button type="button" class="lri-inline-pill" data-ask="What is the fix?">Suggested fix</button>
        </div>
        <div class="lri-inline-prompt">
          <input id="lri-inline-ai-input" value="${esc(state.inlineAiQ)}" placeholder="I want to find an API response, trace an error, or inspect a field…" />
          <button type="button" id="lri-inline-ai-send" aria-label="Ask AI">↑</button>
        </div>
        ${state.inlineAiA ? `<div class="lri-inline-answer"><div class="lri-inline-answer-head"><span>Ask AI · Grounded in loaded log &amp; screen</span><button type="button" id="lri-inline-ai-clear">Dismiss</button></div><div class="lri-inline-answer-body">${state.inlineAiA}</div></div>` : ''}
      </div>`;
  }
  function renderTelemetryRow(r) {
    const events = r.loggerEvents || [];
    const total = events.length || 1;
    const errCount = r.incidents.length;
    const warnCount = events.filter(e => e.level === 'WARN').length;
    const errRate = ((errCount / total) * 100).toFixed(1);
    const buckets = Math.min(12, Math.max(4, events.length >= 12 ? 12 : events.length || 4));
    const step = Math.max(1, Math.ceil(events.length / buckets));
    const series = [];
    for (let i = 0; i < buckets; i++) {
      const slice = events.slice(i * step, (i + 1) * step);
      const errs = slice.filter(e => tone(e) === 'danger').length;
      const warns = slice.filter(e => e.level === 'WARN').length;
      const firstErr = slice.find(e => tone(e) === 'danger');
      const firstEv = firstErr || slice[0] || null;
      const ts = slice[0]?.timestamp ? String(slice[0].timestamp).split(' ').pop().slice(0, 8) : `#${i * step + 1}`;
      series.push({ idx: i + 1, total: slice.length, errs, warns, issues: errs + warns, label: ts, eventId: firstEv?.id || '' });
    }
    const hasIssues = series.some(s => s.issues > 0);
    const maxMetric = Math.max(1, ...series.map(s => hasIssues ? s.issues : s.total));
    const peak = [...series].sort((a, b) => (b.errs - a.errs) || (b.issues - a.issues))[0];
    const peakShare = errCount && peak?.errs ? Math.round((peak.errs / errCount) * 100) : 0;
    const insightText = errCount === 0
      ? `No errors observed across ${events.length.toLocaleString()} events${warnCount ? ` (${warnCount} warnings)` : ''}. Bars show log volume per segment.`
      : `Peak failure cluster in Segment ${peak.idx} (${peak.label}): ${peak.errs} error${peak.errs === 1 ? '' : 's'} (${peakShare}% of all errors)${peak.warns ? ` and ${peak.warns} warning${peak.warns === 1 ? '' : 's'}` : ''}. Click any bar to inspect that moment.`;

    const w = 520, h = 148, pad = 16;
    const barW = (w - pad * 2) / buckets;
    const barsSvg = series.map((s, i) => {
      const val = hasIssues ? s.issues : s.total;
      const bh = val ? Math.max(8, Math.round((val / maxMetric) * (h - 44))) : 4;
      const eh = s.errs ? Math.max(5, Math.round((s.errs / maxMetric) * (h - 44))) : 0;
      const x = Math.round(pad + i * barW + 4);
      const bw = Math.max(10, Math.round(barW - 8));
      const y = h - 24 - bh;
      const tip = `Segment ${s.idx} (${s.label}): ${s.errs} errors, ${s.warns} warnings, ${s.total} total events`;
      return `<g class="lri-chart-col" data-event="${esc(s.eventId)}" data-tooltip="${esc(tip)}" style="cursor:${s.eventId ? 'pointer' : 'default'}">` +
             `<rect x="${x}" y="${y}" width="${bw}" height="${bh}" rx="3" class="${hasIssues ? 'lri-chart-bar-warn' : 'lri-chart-bar'}" style="--d:${i * 25}ms" />` +
             (eh ? `<rect x="${x}" y="${h - 24 - eh}" width="${bw}" height="${eh}" rx="3" class="lri-chart-bar-err" style="--d:${i * 25}ms" />` : '') +
             `<text x="${x + bw / 2}" y="${h - 8}" text-anchor="middle" class="lri-chart-xlabel">${i === 0 || i === buckets - 1 || s.errs === peak?.errs && s.errs > 0 ? esc(s.label) : ''}</text>` +
             `</g>`;
    }).join('');

    const topApis = [...(r.apiCalls || [])].sort((a, b) => (b.status >= 400 ? 1 : 0) - (a.status >= 400 ? 1 : 0) || (b.durationMs || 0) - (a.durationMs || 0)).slice(0, 4);
    const apiListHtml = topApis.length
      ? topApis.map(a => `<button type="button" class="lri-top-item" data-nav="api" data-tooltip="Open ${esc(a.name)} in API Tracker"><span><b>${esc(a.name)}</b><small>${esc(a.method || 'API')} · ${a.durationMs != null ? `${esc(a.durationMs)}ms` : 'N/A'}</small></span><em class="${a.status >= 400 ? 'is-bad' : 'is-ok'}">${a.status != null ? `HTTP ${esc(a.status)}` : 'Logged'}</em></button>`).join('')
      : (r.incidents || []).slice(0, 4).map(inc => `<button type="button" class="lri-top-item" data-event="${esc(inc.loggerEventId)}" data-tooltip="Jump to this incident in Raw Evidence"><span><b>${esc(inc.issueType || 'Incident')}</b><small>${esc(inc.summary.slice(0, 64))}</small></span><em class="is-bad">${esc(inc.severity)}</em></button>`).join('') || '<p class="lri-muted">No API calls or incidents detected.</p>';
    return `
      <div class="lri-telemetry-row">
        <section class="lri-panel lri-chart-panel">
          <div class="lri-chart-head">
            <div>
              <span class="lri-eyebrow">Error &amp; warning distribution across log</span>
              <div class="lri-chart-figure"><strong>${esc(errCount)}</strong><span>incident${errCount === 1 ? '' : 's'} · ${esc(warnCount)} warning${warnCount === 1 ? '' : 's'} · ${esc(errRate)}% error rate</span></div>
            </div>
            <div class="lri-chart-legend">${hasIssues ? '<span><i class="is-warn"></i>Warnings</span><span><i class="is-err"></i>Errors</span>' : '<span><i class="is-base"></i>Events</span>'}</div>
          </div>
          <svg class="lri-chart-svg" viewBox="0 0 ${w} ${h}" role="img" aria-label="Error and warning distribution across log timeline">${barsSvg}<line x1="${pad}" y1="${h - 23}" x2="${w - pad}" y2="${h - 23}" class="lri-chart-axis" /></svg>
          <div class="lri-chart-insight"><b>Why this matters:</b> ${esc(insightText)}</div>
        </section>
        <section class="lri-panel lri-top-panel">
          <div class="lri-section-heading"><div><h3>API &amp; issue breakdown</h3><p>Click any item to inspect</p></div><button type="button" class="lri-tool-btn" data-nav="api" data-tooltip="Open full API Tracker view">API Tracker ↗</button></div>
          <div class="lri-top-list">${apiListHtml}</div>
        </section>
      </div>`;
  }
  function render() {
    const r = records();
    if (!state.session) {
      root.innerHTML = `<section class="lri-investigation lri-empty"><h2>Investigation workspace</h2><p>Upload a log file to build an evidence-backed investigation. No sample findings are shown here.</p><div style="margin-top:14px;display:flex;flex-wrap:wrap;gap:8px;"><button type="button" class="lri-tool-btn is-active" id="lri-empty-upload-btn">Upload Log File</button><button type="button" class="lri-tool-btn" id="lri-empty-menu-btn">Open Menu / Samples</button></div></section>`;
      root.querySelector('#lri-empty-upload-btn')?.addEventListener('click', () => document.getElementById('upload-btn')?.click());
      root.querySelector('#lri-empty-menu-btn')?.addEventListener('click', () => document.getElementById('sidebar-toggle')?.click());
      return;
    }
    if (!state.selectedScreenId && r.screens[0]) state.selectedScreenId = r.screens[0].id;
    const fields = visibleFields();
    if (!fields.some(f => f.id === state.selectedFieldId)) state.selectedFieldId = fields[0]?.id || '';
    const field = selectedField(), events = timelineEvents(), active = selectedEvent();
    const lifecycle = field ? byTime(r.lifecycleEvents.filter(e => e.fieldId === field.id)) : [];
    const fieldLogs = field ? r.loggerEvents.filter(e => e.fieldId === field.id) : [];
    const fieldIncidents = field ? r.incidents.filter(i => i.fieldId === field.id) : [];
    const relatedApi = fieldLogs.flatMap(e => r.apiCalls.filter(a => (a.relatedEventIds || []).includes(e.id)));
    const trace = traceRootCause(r, field, fieldIncidents);
    const fp = trace ? buildFingerprint(r, field, trace) : '';
    const savedNote = fp ? getTicketMemory()[fp] || null : null;
    const threads = r.threads || [];
    const flow = lifecycle.slice(0, 8);
    root.innerHTML = `
      <section class="lri-investigation" aria-label="Investigation workspace">
        <header class="lri-investigation-head">
          <div><p class="lri-eyebrow">Active investigation</p><h2>${esc(state.session.source.filename)}</h2><p>Evidence organized from parsed log entries. Relationships without explicit evidence remain unmapped.</p></div>
          <div class="lri-head-actions">
            <label class="lri-search"><span>Search evidence</span><input id="lri-investigation-search" value="${esc(state.query)}" placeholder="Search events, fields, errors…" /></label>
            <div class="lri-action-bar">
              ${threads.length ? `<select id="lri-thread-select" class="lri-mini-select" aria-label="Filter by thread"><option value="">All threads (${threads.length})</option>${threads.slice(0, 30).map(t => `<option value="${esc(t)}" ${t === state.selectedThread ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select>` : ''}
              <button type="button" id="lri-noise-btn" class="lri-tool-btn ${state.hideNoise ? 'is-active' : ''}">${state.hideNoise ? 'Noise hidden' : 'Hide noise'}</button>
              <button type="button" id="lri-next-err-btn" class="lri-tool-btn">Next error</button>
              <button type="button" id="lri-compare-btn" class="lri-tool-btn">${state.compareDiff ? 'Clear diff' : 'Compare baseline'}</button>
              <input type="file" id="lri-compare-input" style="display:none" accept=".log,.txt,.json" />
              <button type="button" id="lri-tail-btn" class="lri-tool-btn ${state.tailTimer ? 'is-active' : ''}">${state.tailTimer ? 'Stop tail' : 'Tail local file'}</button>
              <button type="button" id="lri-save-preset-btn" class="lri-tool-btn" data-tooltip="Save current search, thread & filter as a 1-click preset">+ Save filter</button>
              <button type="button" id="lri-export-md-btn" class="lri-tool-btn" data-tooltip="Download standalone Markdown investigation report">Export .md</button>
            </div>
            ${(() => { try { const ps = JSON.parse(localStorage.getItem('lri_filter_presets_v1') || '[]'); return ps.length ? `<div class="lri-preset-row">${ps.map((p, i) => `<button type="button" class="lri-preset-chip" data-preset-idx="${i}">${esc(p.label)}</button><button type="button" class="lri-preset-del" data-preset-del="${i}" title="Remove preset">×</button>`).join('')}</div>` : ''; } catch (_) { return ''; } })()}
          </div>
        </header>
        ${state.compareDiff ? `<section class="lri-diff-banner"><div><b>Baseline Diff vs ${esc(state.compareDiff.baselineName)}</b><span>Errors: ${state.compareDiff.baseErrors} → ${state.compareDiff.currErrors} · New incidents: ${state.compareDiff.newIncidents.length}${state.compareDiff.missingFields.length ? ` · Missing fields: ${state.compareDiff.missingFields.join(', ')}` : ''}</span></div>${state.compareDiff.newIncidents.length ? `<ul>${state.compareDiff.newIncidents.map(i => `<li>${esc(i.summary.slice(0, 140))}</li>`).join('')}</ul>` : '<p class="lri-muted">No new incident signatures compared to baseline.</p>'}</section>` : ''}
        ${renderBentoOverview(r, field, trace)}
        ${renderTelemetryRow(r)}
        <section class="lri-flow-card"><div class="lri-section-heading"><div><h3>Observed execution flow</h3><p>${flow.length ? 'Only lifecycle evidence assigned to an explicit field is shown.' : 'No field lifecycle sequence was identified in this log.'}</p></div></div>
          <div class="lri-flow">${flow.length ? flow.map((e, i) => `<button type="button" data-event="${esc(e.loggerEventId)}" class="lri-flow-step ${tone(e)}"><b>${esc(label(e.type))}</b><small>${esc(e.timestamp || 'No timestamp')}</small></button>${i < flow.length - 1 ? '<span aria-hidden="true">→</span>' : ''}`).join('') : '<span class="lri-muted">Lifecycle evidence will appear when logs explicitly identify a field and event.</span>'}</div>
        </section>
        <div class="lri-investigation-grid">
          <section class="lri-panel lri-timeline-panel"><div class="lri-section-heading"><div><h3>Investigation timeline</h3><p>${events.length} matching event${events.length === 1 ? '' : 's'}${state.selectedThread ? ` · Thread isolated` : ''}</p></div>${active?.thread ? `<button type="button" id="lri-isolate-thread-btn" class="lri-tool-btn">${state.selectedThread === active.thread ? 'Show all threads' : 'Isolate thread'}</button>` : ''}</div><div class="lri-timeline-list">${events.length ? events.slice(0, 120).map(e => `<div class="lri-timeline-item"><button type="button" data-event="${esc(e.id)}" class="lri-timeline-row ${e.id === active?.id ? 'selected' : ''} ${tone(e)}"><time>${esc(e.timestamp || 'Unknown time')}</time><b>${esc(e.level || 'EVENT')}</b><span>${esc(e.message || '(no message)')}</span></button><button type="button" class="lri-bm-btn ${state.bookmarks.has(e.id) ? 'is-active' : ''}" data-bookmark="${esc(e.id)}" title="Bookmark line">★</button></div>`).join('') : '<p class="lri-muted">No evidence matches the active filters.</p>'}</div></section>
          <section class="lri-panel lri-field-panel"><div class="lri-section-heading"><div><h3>Field intelligence</h3><p>Evidence-backed field lifecycle</p></div><div class="lri-context-selects">${r.screens.length ? `<label>Screen<select id="lri-screen-select" aria-label="Select screen">${r.screens.map(s => `<option value="${esc(s.id)}" ${s.id === state.selectedScreenId ? 'selected' : ''}>${esc(s.name)}</option>`).join('')}</select></label>` : ''}${fields.length ? `<label>Field<select id="lri-field-select" aria-label="Select field">${fields.map(f => `<option value="${esc(f.id)}" ${f.id === field?.id ? 'selected' : ''}>${esc(f.name)}</option>`).join('')}</select></label>` : ''}</div></div>
          ${field ? `<div class="lri-field-summary"><div><span>Field</span><strong>${esc(field.name)}</strong></div><div><span>Identifier</span><strong>${esc(field.identifier || 'Not recorded')}</strong></div><div><span>Screen</span><strong>${esc(r.screens.find(s => s.id === field.screenId)?.name || 'Not recorded')}</strong></div><div><span>Observed events</span><strong>${fieldLogs.length}</strong></div></div>
          <h4>Lifecycle sequence</h4><ol class="lri-lifecycle">${lifecycle.length ? lifecycle.map(e => `<li><button type="button" data-event="${esc(e.loggerEventId)}"><b>${esc(label(e.type))}</b><small>${esc(e.timestamp || 'No timestamp')} · ${esc(e.provenance || 'evidence')}</small></button></li>`).join('') : '<li class="lri-muted">No lifecycle event was confidently associated with this field.</li>'}</ol>
          <div class="lri-related"><h4>Directly correlated APIs</h4>${relatedApi.length ? relatedApi.map(a => `<p><b>${esc(a.method || 'API')} ${esc(a.endpoint || a.name)}</b>${a.status != null ? ` · HTTP ${esc(a.status)}` : ''}</p>`).join('') : '<p class="lri-muted">No API is directly correlated by an explicit transaction identifier.</p>'}</div>` : '<div class="lri-empty-inline"><h4>No fields identified</h4><p>Field intelligence requires an explicit field identifier/name in the uploaded log.</p></div>'}</section>
          <aside class="lri-panel lri-evidence-panel"><div class="lri-section-heading"><div><h3>Evidence summary</h3><p>Observed facts, not generated conclusions</p></div></div>${trace ? `<div class="lri-rca-box"><div class="lri-rca-head"><div class="lri-rca-title-wrap"><b>Root cause</b><span class="lri-conf-pill is-${trace.tier.toLowerCase()}">${trace.confidence}% ${trace.tier}</span></div><button class="lri-copy-summary" id="lri-copy-ticket-btn" type="button">Copy PR / Ticket</button></div><p>${esc(trace.cause)}</p>${trace.evidence.length ? `<div class="lri-rca-chips">${trace.evidence.map(ev => `<span class="lri-rca-chip">${esc(ev)}</span>`).join('')}</div>` : ''}${trace.steps.length ? `<div class="lri-rca-chain">${trace.steps.map((s, i) => `<button type="button" class="lri-rca-step" data-event="${esc(s.eventId)}"><small>${esc(s.label)}</small><span>${esc(s.detail)}</span></button>${i < trace.steps.length - 1 ? '<span aria-hidden="true">→</span>' : ''}`).join('')}</div>` : ''}${trace.lineage?.length ? `<div class="lri-rca-expr"><small>Variable lineage:</small><code>${esc(trace.lineage.join(' | '))}</code></div>` : ''}${trace.expression ? `<div class="lri-rca-expr"><small>Failing call:</small><code>${esc(trace.expression)}</code></div>` : ''}${trace.screenHit ? `<div class="lri-rca-screen-match">Screen JSON: <b>${esc(trace.screenHit.field)}</b> → <code>${esc(trace.screenHit.handler)}</code></div>` : ''}${trace.silentHangs?.length ? `<div class="lri-rca-hang">⚠ Unreturned API on thread: <b>${esc(trace.silentHangs[0].name)}</b></div>` : ''}<div class="lri-ticket-mem">${savedNote ? `<div class="lri-mem-hit"><b>Seen before (${esc(savedNote.updatedAt)}):</b> ${esc(savedNote.note)}</div>` : ''}<div class="lri-mem-form"><input id="lri-mem-input" placeholder="Save resolution note / PR # for future tickets…" value="${esc(savedNote?.note || '')}" /><button type="button" id="lri-mem-save">Save</button></div></div><details class="lri-rca-fix"><summary>Suggested fix &amp; next check</summary><pre>${esc(trace.fix)}</pre><p class="lri-rca-next"><b>Next check:</b> ${esc(trace.nextCheck)}</p>${trace.secondary ? `<p class="lri-rca-alt"><b>Alternative (${trace.secondary.confidence}%):</b> ${esc(trace.secondary.title)}</p>` : ''}</details></div>` : ''}${(r.issueCatalog && r.issueCatalog.length) ? `<div class="lri-catalog"><h4>All issues in log (${r.issueCatalog.length})</h4><div class="lri-catalog-list">${r.issueCatalog.slice(0, 10).map(item => `<button type="button" class="lri-catalog-item" ${item.eventId ? `data-event="${esc(item.eventId)}"` : `data-nav="api"`}><span><b>${esc(item.title)}</b><small>${esc(item.category)} · ${esc(item.detail)}</small></span><em>×${item.count}</em></button>`).join('')}</div></div>` : ''}${fieldIncidents.length ? `<div class="lri-observed-error"><b>Observed error${fieldIncidents.length > 1 ? 's' : ''}</b><p>${esc(fieldIncidents[0].summary)}</p></div>` : '<p class="lri-muted">No error is explicitly assigned to the selected field.</p>'}<h4>Unmapped events</h4><p>${r.unmappedEvents.length} event${r.unmappedEvents.length === 1 ? '' : 's'} retained because no field relationship could be established.</p><button class="lri-show-unmapped" type="button" data-mode="unmapped">Review unmapped evidence</button></aside>
        </div>
        <section class="lri-panel lri-raw-panel"><div class="lri-section-heading"><div><h3>Selected raw evidence</h3><p>${active ? `Line ${esc(active.sourceLine ?? 'unknown')} · ${esc(active.component || 'unknown source')}${active.thread ? ` · ${esc(active.thread)}` : ''}` : 'Select an event from the timeline.'}</p></div></div>${active ? `<pre>${esc((active.rawLines || [active.message]).join('\n'))}</pre>` : '<p class="lri-muted">No selected event.</p>'}</section>
      </section>`;
    root.querySelector('#lri-investigation-search')?.addEventListener('input', e => { state.query = e.target.value; render(); });
    root.querySelector('#lri-thread-select')?.addEventListener('change', e => { state.selectedThread = e.target.value; render(); });
    root.querySelector('#lri-noise-btn')?.addEventListener('click', () => { state.hideNoise = !state.hideNoise; render(); });
    root.querySelector('#lri-isolate-thread-btn')?.addEventListener('click', () => { if (!active?.thread) return; state.selectedThread = state.selectedThread === active.thread ? '' : active.thread; render(); });
    root.querySelector('#lri-next-err-btn')?.addEventListener('click', () => {
      const errs = events.filter(ev => tone(ev) === 'danger');
      if (!errs.length) return;
      const idx = errs.findIndex(ev => ev.id === active?.id);
      selectEvent(errs[(idx + 1) % errs.length].id);
    });
    root.querySelector('#lri-compare-btn')?.addEventListener('click', () => {
      if (state.compareDiff) { state.compareDiff = null; render(); return; }
      root.querySelector('#lri-compare-input')?.click();
    });
    root.querySelector('#lri-compare-input')?.addEventListener('change', e => {
      const file = e.target.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = ev => { state.compareDiff = computeBaselineDiff(r, String(ev.target.result || ''), file.name); render(); };
      reader.readAsText(file);
    });
    root.querySelector('#lri-tail-btn')?.addEventListener('click', async () => {
      if (state.tailTimer) { clearInterval(state.tailTimer); state.tailTimer = null; render(); return; }
      const p = window.prompt('Enter local log file path to tail (requires logradar-server.js):', state.tailPath || '');
      if (!p) return;
      state.tailPath = p.trim();
      const poll = async () => {
        try {
          const res = await fetch(`/api/tail?path=${encodeURIComponent(state.tailPath)}&lines=4000`);
          const data = await res.json();
          if (data.ok && typeof window.parseLog === 'function' && typeof window.analyzeAll === 'function') {
            const parsed = await window.parseLog(data.content);
            const analysis = window.analyzeAll(parsed, data.content.split(/\r?\n/));
            if (window.LRI?.createSession) {
              const s = window.LRI.createSession({ filename: `${data.filename} (live tail)`, parsed, rawLines: data.content.split(/\r?\n/), analysis });
              state.session = s; render();
            }
          }
        } catch (_) {}
      };
      await poll();
      state.tailTimer = setInterval(poll, 3000);
      render();
    });
    root.querySelector('#lri-mem-save')?.addEventListener('click', () => {
      const note = root.querySelector('#lri-mem-input')?.value?.trim();
      if (fp && note) { saveTicketNote(fp, note); render(); }
    });
    root.querySelectorAll('[data-bookmark]').forEach(el => el.addEventListener('click', e => {
      e.stopPropagation();
      const bid = el.dataset.bookmark;
      if (state.bookmarks.has(bid)) state.bookmarks.delete(bid); else state.bookmarks.add(bid);
      render();
    }));
    root.querySelector('#lri-screen-select')?.addEventListener('change', e => { state.selectedScreenId = e.target.value; state.selectedFieldId = ''; render(); });
    root.querySelector('#lri-field-select')?.addEventListener('change', e => selectField(e.target.value));
    root.querySelector('#lri-copy-ticket-btn')?.addEventListener('click', async e => {
      if (!trace) return;
      const btn = e.currentTarget;
      const md = buildTicketMarkdown(r, field, trace);
      try { await navigator.clipboard.writeText(md); btn.textContent = 'Copied!'; setTimeout(() => { btn.textContent = 'Copy PR / Ticket'; }, 1600); } catch (_) {}
    });
    root.querySelector('#lri-export-md-btn')?.addEventListener('click', () => {
      const md = trace ? buildTicketMarkdown(r, field, trace) : `# Investigation Report: ${state.session?.source?.filename || 'Log'}\n- Events: ${r.loggerEvents.length}\n- Incidents: ${r.incidents.length}`;
      const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `${(state.session?.source?.filename || 'investigation').replace(/[^a-z0-9._-]+/gi, '_')}_report.md`;
      a.click();
      URL.revokeObjectURL(a.href);
    });
    root.querySelector('#lri-save-preset-btn')?.addEventListener('click', () => {
      const label = state.query || state.selectedThread || (state.mode !== 'all' ? state.mode : 'Errors');
      const name = window.prompt('Preset name:', label);
      if (!name) return;
      try {
        const ps = JSON.parse(localStorage.getItem('lri_filter_presets_v1') || '[]');
        ps.unshift({ label: name.trim().slice(0, 24), query: state.query, mode: state.mode, thread: state.selectedThread, hideNoise: state.hideNoise });
        localStorage.setItem('lri_filter_presets_v1', JSON.stringify(ps.slice(0, 6)));
        render();
      } catch (_) {}
    });
    root.querySelectorAll('[data-preset-idx]').forEach(el => el.addEventListener('click', () => {
      try {
        const ps = JSON.parse(localStorage.getItem('lri_filter_presets_v1') || '[]');
        const p = ps[Number(el.dataset.presetIdx)];
        if (!p) return;
        state.query = p.query || ''; state.mode = p.mode || 'all'; state.selectedThread = p.thread || ''; state.hideNoise = !!p.hideNoise;
        render();
      } catch (_) {}
    }));
    root.querySelectorAll('[data-preset-del]').forEach(el => el.addEventListener('click', () => {
      try {
        const ps = JSON.parse(localStorage.getItem('lri_filter_presets_v1') || '[]');
        ps.splice(Number(el.dataset.presetDel), 1);
        localStorage.setItem('lri_filter_presets_v1', JSON.stringify(ps));
        render();
      } catch (_) {}
    }));
    root.querySelectorAll('[data-event]').forEach(el => el.addEventListener('click', () => {
      const fromFlowOrRca = el.classList.contains('lri-flow-step') || el.classList.contains('lri-rca-step') || !!el.closest('.lri-lifecycle');
      selectEvent(el.dataset.event, fromFlowOrRca);
    }));
    root.querySelectorAll('[data-nav]').forEach(el => el.addEventListener('click', () => {
      const target = el.dataset.nav;
      if (target && typeof window.switchView === 'function') window.switchView(target);
    }));
    const runInlineAi = qText => {
      const q = String(qText || '').trim();
      if (!q) return;
      state.inlineAiQ = q;
      state.inlineAiA = typeof window.generateAIAnswer === 'function' ? window.generateAIAnswer(q) : 'Ask AI engine is initializing.';
      render();
    };
    root.querySelector('#lri-inline-ai-send')?.addEventListener('click', () => runInlineAi(root.querySelector('#lri-inline-ai-input')?.value));
    root.querySelector('#lri-inline-ai-input')?.addEventListener('keydown', e => { if (e.key === 'Enter') runInlineAi(e.target.value); });
    root.querySelector('#lri-inline-ai-clear')?.addEventListener('click', () => { state.inlineAiQ = ''; state.inlineAiA = ''; render(); });
    root.querySelectorAll('[data-ask]').forEach(el => el.addEventListener('click', () => runInlineAi(el.dataset.ask)));
    root.querySelectorAll('[data-mode]').forEach(el => el.addEventListener('click', () => {
      const mode = el.dataset.mode;
      if (mode === 'unmapped') { state.query = ''; state.mode = 'all'; render(); document.querySelector('.lri-evidence-panel')?.scrollIntoView({ behavior: 'smooth', block: 'start' }); return; }
      state.mode = mode;
      render();
      if (mode === 'field') document.querySelector('.lri-field-panel')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }));
  }
  window.addEventListener('lri:session-ready', event => {
    const s = event.detail.session;
    state.session = s; state.query = ''; state.mode = 'all'; state.selectedScreenId = ''; state.selectedFieldId = '';
    state.selectedEventId = s?.records?.incidents?.[0]?.loggerEventId || s?.records?.loggerEvents?.[0]?.id || '';
    state.selectedThread = ''; state.compareDiff = null; state.bookmarks.clear(); state.inlineAiQ = ''; state.inlineAiA = '';
    render();
  });
  render();
})();
