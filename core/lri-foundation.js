/* Browser-side domain adapter. Links are recorded only when identifiers or field names are present. */
(function attachLriFoundation(global) {
  'use strict';
  const PROVENANCE = Object.freeze({ DIRECT: 'direct_identifier', SOURCE: 'explicit_source', STRUCTURAL: 'structural', CONTEXT: 'thread_screen_context', TEMPORAL: 'inferred_temporal' });
  const FIELD_KEYS = ['field', 'fieldName', 'component', 'componentName', 'input', 'inputName'];
  const EVENT_RULES = [
    ['load', /field.{0,24}(loaded|initiali[sz]ed|created)|initiali[sz](?:e|ing).{0,20}field/i],
    ['focus', /onfocus|field.{0,20}focused|focus(?:ed|ing)?s+(?:ons+)?field/i],
    ['blur', /onblur|onexit|field.{0,20}(?:blurred|exited)|(?:blur|exit)(?:ed|ing)?s+(?:froms+)?field/i],
    ['change', /onchange|value.{0,20}changed|field.{0,20}changed/i],
    ['input', /inputdata|oninput|value.{0,20}(?:entered|scanned)|(?:entered|scanned)s+(?:value|input)/i],
    ['select', /onselect|selecteds+(?:value|option)|selections+(?:changed|made)/i],
    ['validation', /validat(?:e|ion|ing)|mandatorys+field|invalids+(?:field|value|input)/i],
    ['submit', /onsubmit|submit(?:ted|ting)?s+(?:form|screen|transaction)?/i],
    ['api_trigger', /invokeWebService|callWebService|initiatings+api|executings+api|https+request/i],
    ['response', /responses+(?:code|received|body)|http\s+\d{3}|response_json/i],
  ];
  function id(kind, value, index) { return `${kind}:${String(value || 'unknown').toLowerCase().replace(/[^a-z0-9]+/g, '-')}:${index}`; }
  function extractScreenEvidence(raw) {
    const explicit = raw.match(/(?:screen|page)\s*[:=]\s*([\w./-]+)/i);
    if (explicit) return { name: explicit[1], provenance: PROVENANCE.SOURCE };
    const pageEntered = raw.match(/_onPageEntered~([A-Z][A-Z0-9_]{2,})/);
    if (pageEntered) return { name: pageEntered[1], provenance: PROVENANCE.SOURCE };
    // Only page-entering scripts establish a screen context. Other runScript
    // entries name fields/services (TEXT_ITEM, WS_ITEM_DTLS, etc.).
    const flexiScript = raw.match(/\b([A-Z][A-Z0-9_]{2,})\.runScript:_onPageEntered~/);
    if (flexiScript) return { name: flexiScript[1], provenance: PROVENANCE.SOURCE };
    return null;
  }
  function createSession(input) {
    const parsed = Array.isArray(input.parsed) ? input.parsed : [], analysis = input.analysis || {};
    const sourceId = id('source', input.filename, 0);
    const session = { id: id('session', input.filename, Date.now()), source: { id: sourceId, filename: input.filename || 'pasted log', kind: 'log' }, rawLines: input.rawLines || [], records: { screens: [], fields: [], lifecycleEvents: [], apiCalls: [], loggerEvents: [], statusMessages: [], incidents: [], evidence: [], unmappedEvents: [] }, relationships: [] };
    const fieldMap = new Map(), screenMap = new Map(), txMap = new Map(), threadScreens = new Map();
    const getField = (name, screenName, line) => {
      const key = `${screenName || ''}::${name}`;
      if (!fieldMap.has(key)) { const field = { id: id('field', key, fieldMap.size), name, identifier: name, screenId: screenName ? (screenMap.get(screenName)?.id || null) : null }; fieldMap.set(key, field); session.records.fields.push(field); }
      return fieldMap.get(key);
    };
    parsed.forEach((row, index) => {
      const message = String(row.message || ''), raw = (row.rawLines || [message]).join('\n');
      const directScreen = extractScreenEvidence(raw);
      const thread = row.thread || null;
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
      if (isStatus) session.records.statusMessages.push({ id: id('status', logger.id, index), text: message, timestamp: logger.timestamp, fieldId: field?.id || null, screenId: screenMap.get(screenName)?.id || null, loggerEventId: logger.id, rawLines: logger.rawLines });
      if (/ERROR|FATAL|Exception|ORA-\d{5}|\b(?:4\d\d|5\d\d)\b|\bfailed\b/i.test(`${severity} ${raw}`)) session.records.incidents.push({ id: id('incident', logger.id, index), summary: message, severity, fieldId: field?.id || null, loggerEventId: logger.id, transactionId: logger.transactionId, rawLines: logger.rawLines });
      if (!field && !eventRule && (isStatus || isApi || /ERROR|FATAL|Exception|ORA-\d{5}/i.test(`${severity} ${raw}`))) session.records.unmappedEvents.push({ id: id('unmapped', logger.id, index), loggerEventId: logger.id, timestamp: logger.timestamp, type: isApi ? 'api' : isStatus ? 'status' : 'error', reason: 'No explicit field reference found.', rawLines: logger.rawLines });
    });
    (analysis.apis || []).forEach((api, index) => {
      const apiRecord = { id: id('api', api.endpoint || api.name, index), name: api.name || 'Unnamed API', endpoint: api.endpoint || null, method: api.method || null, status: api.status ?? null, durationMs: api.ms ?? null, correlationId: api.correlationId || null, request: api.request || null, response: api.response || null, headers: api.headers || {}, health: api.health || null };
      const explicit = apiRecord.correlationId && session.records.loggerEvents.filter(e => e.transactionId === apiRecord.correlationId);
      if (explicit?.length) { apiRecord.relatedEventIds = explicit.map(e => e.id); explicit.forEach(e => session.relationships.push({ from: e.id, to: apiRecord.id, provenance: PROVENANCE.DIRECT })); }
      session.records.apiCalls.push(apiRecord);
    });
    return session;
  }
  const store = { session: null, filters: {}, setSession(s) { this.session = s; return s; }, setFilters(s) { this.filters = { ...this.filters, ...s }; return this.filters; }, clearFilters() { this.filters = {}; return this.filters; } };
  global.LRI = Object.freeze({ PROVENANCE, createSession, store });
})(window);
