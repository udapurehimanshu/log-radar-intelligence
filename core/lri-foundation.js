/* Browser-side domain adapter. Links are recorded only when identifiers or field names are present. */
(function attachLriFoundation(global) {
  'use strict';
  const PROVENANCE = Object.freeze({ DIRECT: 'direct_identifier', SOURCE: 'explicit_source', STRUCTURAL: 'structural', CONTEXT: 'thread_screen_context', TEMPORAL: 'inferred_temporal' });
  const FIELD_KEYS = ['field', 'fieldName', 'component', 'componentName', 'input', 'inputName'];
  const EVENT_RULES = [
    ['load', /field.{0,24}(loaded|initiali[sz]ed|created)|initiali[sz](?:e|ing).{0,20}field/i],
    ['focus', /onfocus|field.{0,20}focused|focus(?:ed|ing)?\s+(?:on\s+)?field/i],
    ['blur', /onblur|onexit|field.{0,20}(?:blurred|exited)|(?:blur|exit)(?:ed|ing)?\s+(?:from\s+)?field/i],
    ['change', /onchange|value.{0,20}changed|field.{0,20}changed/i],
    ['input', /inputdata|oninput|value.{0,20}(?:entered|scanned)|(?:entered|scanned)\s+(?:value|input)/i],
    ['select', /onselect|selected\s+(?:value|option)|selection\s+(?:changed|made)/i],
    ['validation', /validat(?:e|ion|ing)|mandatory\s+field|invalid\s+(?:field|value|input)/i],
    ['submit', /onsubmit|submit(?:ted|ting)?\s+(?:form|screen|transaction)?/i],
    ['api_trigger', /invokeWebService|callWebService|initiating\s+api|executing\s+api|http\s+request/i],
    ['response', /response\s+(?:code|received|body)|_onResponseReceived|http\s+\d{3}|response_json/i],
  ];
  function id(kind, value, index) { return `${kind}:${String(value || 'unknown').toLowerCase().replace(/[^a-z0-9]+/g, '-')}:${index}`; }
  function extractScreenEvidence(raw) {
    const explicit = raw.match(/(?:screen|page)\s*[:=]\s*([\w./-]+)/i);
    if (explicit) return { name: explicit[1], provenance: PROVENANCE.SOURCE };
    const renderPage = raw.match(/render\s+page\s+([A-Z][A-Z0-9_]{2,})/i);
    if (renderPage) return { name: renderPage[1], provenance: PROVENANCE.SOURCE };
    const pageEntered = raw.match(/_onPageEntered~([A-Z][A-Z0-9_]{2,})/);
    if (pageEntered) return { name: pageEntered[1], provenance: PROVENANCE.SOURCE };
    // Only page-entering scripts establish a screen context. Other runScript
    // entries name fields/services (TEXT_ITEM, WS_ITEM_DTLS, etc.).
    const flexiScript = raw.match(/\b([A-Z][A-Z0-9_]{2,})\.runScript:_onPageEntered~/);
    if (flexiScript) return { name: flexiScript[1], provenance: PROVENANCE.SOURCE };
    return null;
  }
  function classifyIncident(severity, raw) {
    const isErrLevel = /^(?:ERROR|FATAL)$/i.test(severity);
    const isScriptDump = /\.runScript:/.test(raw) && /^(?:TRACE|DEBUG)$/i.test(severity);
    const hasException = /\b(?:[A-Za-z0-9_]*(?:Exception|Error)|TargetError|EvalError)\b/.test(raw) && !isScriptDump;
    const hasOra = /\bORA-\d{5}\b/i.test(raw);
    const hasHttpErr = /(?:HTTP(?:\/\d\.\d)?\s+|(?:http\s+)?status(?:\s*code)?\s*[:=]\s*|response\s*code\s*[:=]\s*)(?:4\d\d|5\d\d)\b/i.test(raw);
    const hasNetworkErr = /\b(?:Connection refused|Read timed out|Connection timed out|ETIMEDOUT|ECONNREFUSED|UnknownHostException)\b/i.test(raw);
    const hasFailureWord = !isScriptDump && /\b(?:failed|failure|unauthorized|forbidden|access denied)\b/i.test(raw);
    if (!isErrLevel && !hasException && !hasOra && !hasHttpErr && !hasNetworkErr && !hasFailureWord) return null;
    if (hasOra || /SQLException|SQLSTATE/i.test(raw)) return 'Database';
    if (hasHttpErr) return 'HTTP/API';
    if (hasNetworkErr) return 'Timeout/Network';
    if (hasException) return 'Script/Runtime';
    if (/\b(?:unauthorized|forbidden|access denied|401|403|invalid|mandatory|required)\b/i.test(raw)) return 'Validation/Auth';
    return 'Application Error';
  }
  function createSession(input) {
    const parsed = Array.isArray(input.parsed) ? input.parsed : [], analysis = input.analysis || {};
    const sourceId = id('source', input.filename, 0);
    const session = { id: id('session', input.filename, Date.now()), source: { id: sourceId, filename: input.filename || 'pasted log', kind: 'log' }, rawLines: input.rawLines || [], records: { screens: [], fields: [], lifecycleEvents: [], apiCalls: [], loggerEvents: [], statusMessages: [], incidents: [], evidence: [], unmappedEvents: [], unreturnedApis: [], threads: [], issueCatalog: [] }, relationships: [] };
    const fieldMap = new Map(), screenMap = new Map(), txMap = new Map(), threadScreens = new Map(), pendingThreadApis = new Map(), threadSet = new Set();
    const getField = (name, screenName, line) => {
      const key = `${screenName || ''}::${name}`;
      if (!fieldMap.has(key)) { const field = { id: id('field', key, fieldMap.size), name, identifier: name, screenId: screenName ? (screenMap.get(screenName)?.id || null) : null }; fieldMap.set(key, field); session.records.fields.push(field); }
      return fieldMap.get(key);
    };
    parsed.forEach((row, index) => {
      const message = String(row.message || ''), raw = (row.rawLines || [message]).join('\n');
      const directScreen = extractScreenEvidence(raw);
      const thread = row.thread || null;
      if (thread) threadSet.add(thread);
      if (directScreen && thread) threadScreens.set(thread, directScreen.name);
      const screenName = directScreen?.name || (thread ? threadScreens.get(thread) || null : null);
      const screenProvenance = directScreen?.provenance || (screenName ? PROVENANCE.CONTEXT : null);
      if (screenName && !screenMap.has(screenName)) { const screen = { id: id('screen', screenName, screenMap.size), name: screenName }; screenMap.set(screenName, screen); session.records.screens.push(screen); }
      const txMatch = raw.match(/(?:transaction(?:\s*id)?|correlation(?:[-_ ]?id)?)\s*[:=]\s*([\w.-]+)/i);
      const fieldMatch = raw.match(/(?:field|fieldname|componentname|inputname)\s*[:=]\s*["']?([\w.#/-]+)/i)
        || raw.match(/(?:field|component|input)\s+["']([^"']+)["']/i)
        // In Flexi logs, field lifecycle scripts identify the component before
        // runScript. Restrict this to UI lifecycle handlers so services are not
        // misclassified as fields.
        || raw.match(/\b([A-Z][A-Z0-9_]{2,})\.runScript:_(?:onFocus|onExit|onBlur|onChange|onValueChange|onSelect|onValidate|onValidation|onSubmit)~/i);
      const candidates = session.records.fields.filter(f => f.screenId === (screenMap.get(screenName)?.id || null));
      const inlineCandidate = candidates.find(f => new RegExp(`\\b${f.name.replace(/[.*+?^${}()|[\\]\\]/g, '\\$&')}\\b`, 'i').test(raw));
      const fieldName = fieldMatch?.[1]?.trim() || inlineCandidate?.name || null;
      const eventRule = EVENT_RULES.find(([, regex]) => regex.test(raw));
      const severity = String(row.level || 'UNKNOWN').toUpperCase();
      const isStatus = /setStatusMessage|status\s*message|user\s*message|display(?:ing)?\s+(?:message|prompt)|dialog\s+prompt/i.test(raw);
      const isApi = /https?:\/\/|invokeWebService|callWebService|initiating\s+api|executing\s+api|response\s+code/i.test(raw);
      const logger = { id: id('event', `${row.timestamp}-${row.source}-${index}`, index), timestamp: row.timestamp || null, level: severity, component: row.source || null, thread, message, sourceLine: row.index ?? index, rawLines: row.rawLines || [message], transactionId: txMatch?.[1] || null, screen: screenName, screenProvenance, field: fieldName };
      session.records.loggerEvents.push(logger); session.records.evidence.push({ eventId: logger.id, sourceId, rawLines: logger.rawLines, sourceLine: logger.sourceLine });
      if (txMatch) { if (!txMap.has(txMatch[1])) txMap.set(txMatch[1], []); txMap.get(txMatch[1]).push(logger.id); }
      let field = null;
      if (fieldName) { field = getField(fieldName, screenName, row.index); logger.fieldId = field.id; }
      if (eventRule) {
        const event = { id: id('lifecycle', `${logger.id}-${eventRule[0]}`, index), type: eventRule[0], timestamp: logger.timestamp, fieldId: field?.id || null, screenId: field?.screenId || screenMap.get(screenName)?.id || null, loggerEventId: logger.id, transactionId: logger.transactionId, rawLines: logger.rawLines, sourceLine: logger.sourceLine, provenance: field ? (fieldMatch ? PROVENANCE.SOURCE : PROVENANCE.STRUCTURAL) : null };
        if (field) { session.records.lifecycleEvents.push(event); session.relationships.push({ from: field.id, to: event.id, provenance: event.provenance }); }
        else session.records.unmappedEvents.push({ ...event, reason: 'Lifecycle evidence found, but no field identifier/name was present.' });
      }
      if (eventRule && thread) {
        if (eventRule[0] === 'api_trigger') {
          const svcM = raw.match(/\b([A-Z][A-Z0-9_]{2,})\.(?:callWebService|invokeWebService)|callWebService:name:(\S+)/i);
          pendingThreadApis.set(thread, { name: svcM?.[1] || svcM?.[2] || row.source || 'API', thread, loggerEventId: logger.id, timestamp: logger.timestamp, sourceLine: logger.sourceLine });
        } else if (eventRule[0] === 'response') {
          pendingThreadApis.delete(thread);
        }
      }
      if (isStatus) session.records.statusMessages.push({ id: id('status', logger.id, index), text: message, timestamp: logger.timestamp, fieldId: field?.id || null, screenId: screenMap.get(screenName)?.id || null, loggerEventId: logger.id, rawLines: logger.rawLines });
      const issueType = classifyIncident(severity, raw);
      if (issueType) session.records.incidents.push({ id: id('incident', logger.id, index), summary: message, severity, issueType, fieldId: field?.id || null, loggerEventId: logger.id, transactionId: logger.transactionId, rawLines: logger.rawLines });
      if (!field && !eventRule && (isStatus || isApi || issueType)) session.records.unmappedEvents.push({ id: id('unmapped', logger.id, index), loggerEventId: logger.id, timestamp: logger.timestamp, type: isApi ? 'api' : isStatus ? 'status' : 'error', reason: 'No explicit field reference found.', rawLines: logger.rawLines });
    });
    (analysis.apis || []).forEach((api, index) => {
      const apiRecord = { id: id('api', api.endpoint || api.name, index), name: api.name || 'Unnamed API', endpoint: api.endpoint || null, method: api.method || null, status: api.status ?? null, durationMs: api.ms ?? null, correlationId: api.correlationId || null, request: api.request || null, response: api.response || null, headers: api.headers || {}, health: api.health || null };
      const explicit = apiRecord.correlationId && session.records.loggerEvents.filter(e => e.transactionId === apiRecord.correlationId);
      if (explicit?.length) { apiRecord.relatedEventIds = explicit.map(e => e.id); explicit.forEach(e => session.relationships.push({ from: e.id, to: apiRecord.id, provenance: PROVENANCE.DIRECT })); }
      session.records.apiCalls.push(apiRecord);
    });
    session.records.unreturnedApis = Array.from(pendingThreadApis.values());
    session.records.threads = Array.from(threadSet);

    // Deep multi-category issue catalog across the entire log (not just the first NPE)
    const catalogMap = new Map();
    const addCatalog = (key, category, title, detail, eventId, severity) => {
      if (!catalogMap.has(key)) {
        catalogMap.set(key, { key, category, title, detail, count: 0, eventId: eventId || '', severity: severity || 'MEDIUM' });
      }
      catalogMap.get(key).count++;
    };
    session.records.incidents.forEach(inc => {
      const msg = inc.summary || '';
      const excM = msg.match(/\b(NullPointerException|JSONException|TargetError|SQLException|ClassCastException|NumberFormatException|ArrayIndexOutOfBoundsException|IndexOutOfBoundsException|IllegalArgumentException|SocketTimeoutException|IOException|ParseException)\b/);
      const oraM = msg.match(/\b(ORA-\d{5})\b/i);
      const httpM = msg.match(/(?:HTTP(?:\/\d\.\d)?\s+|status(?:\s*code)?\s*[:=]\s*|response\s*code\s*[:=]\s*)(4\d\d|5\d\d)\b/i);
      if (oraM) addCatalog(`ORA:${oraM[1].toUpperCase()}`, 'Database', oraM[1].toUpperCase(), msg.slice(0, 140), inc.loggerEventId, 'HIGH');
      if (httpM) addCatalog(`HTTP:${httpM[1]}`, 'HTTP/API', `HTTP ${httpM[1]}`, msg.slice(0, 140), inc.loggerEventId, 'HIGH');
      if (excM) addCatalog(`EXC:${excM[1]}`, inc.issueType || 'Script/Runtime', excM[1], msg.slice(0, 140), inc.loggerEventId, 'HIGH');
      if (!oraM && !httpM && !excM) {
        const shortKey = msg.split('\n')[0].trim().slice(0, 48);
        addCatalog(`INC:${inc.issueType}:${shortKey}`, inc.issueType || 'Application Error', inc.issueType || 'Error', msg.slice(0, 140), inc.loggerEventId, inc.severity === 'FATAL' ? 'HIGH' : 'MEDIUM');
      }
    });
    session.records.apiCalls.forEach(a => {
      if (a.status >= 400) addCatalog(`API_ERR:${a.name}:${a.status}`, 'HTTP/API', `${a.name} (HTTP ${a.status})`, a.endpoint || `Returned HTTP ${a.status}`, (a.relatedEventIds || [])[0] || '', 'HIGH');
      const rStr = String(a.response || '').trim();
      if (rStr === '[]' || rStr === '{}' || /"items"\s*:\s*\[\s*\]|"count"\s*:\s*0/i.test(rStr)) {
        addCatalog(`API_BLANK:${a.name}`, 'Blank API', `${a.name} (Empty Response)`, 'HTTP 200 with zero records', (a.relatedEventIds || [])[0] || '', 'MEDIUM');
      }
      if (typeof a.durationMs === 'number' && a.durationMs >= 2000) {
        addCatalog(`API_SLOW:${a.name}`, 'Performance', `${a.name} (${a.durationMs}ms)`, 'Exceeded 2000ms latency threshold', (a.relatedEventIds || [])[0] || '', 'MEDIUM');
      }
    });
    session.records.unreturnedApis.forEach(u => {
      addCatalog(`API_HANG:${u.name}`, 'Silent Hang', `${u.name} (No Response)`, `Started on ${u.thread} without response`, u.loggerEventId, 'HIGH');
    });
    session.records.issueCatalog = Array.from(catalogMap.values()).sort((a, b) => (b.severity === 'HIGH' ? 1 : 0) - (a.severity === 'HIGH' ? 1 : 0) || b.count - a.count);

    return session;
  }
  const store = { session: null, filters: {}, setSession(s) { this.session = s; return s; }, setFilters(s) { this.filters = { ...this.filters, ...s }; return this.filters; }, clearFilters() { this.filters = {}; return this.filters; } };
  global.LRI = Object.freeze({ PROVENANCE, createSession, store });
})(window);
