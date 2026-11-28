/* Log Radar Intelligence: browser-safe domain and session foundation. */
(function attachLriFoundation(global) {
  'use strict';

  const PROVENANCE = Object.freeze({ DIRECT: 'direct_identifier', SOURCE: 'explicit_source', STRUCTURAL: 'structural', TEMPORAL: 'inferred_temporal' });

  function stableId(kind, value, index) {
    const text = String(value || 'unknown').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    return `${kind}:${text || 'unknown'}:${index}`;
  }
  function evidence(sourceId, label, value, lineIndex) {
    return { id: stableId('evidence', `${sourceId}-${label}`, lineIndex ?? 0), sourceId, label, value, lineIndex: lineIndex ?? null };
  }
  function createSession(input) {
    const parsed = Array.isArray(input.parsed) ? input.parsed : [];
    const analysis = input.analysis || {};
    const sourceId = stableId('source', input.filename || 'pasted-log', 0);
    const session = { id: stableId('session', input.filename || 'analysis', Date.now()), source: { id: sourceId, filename: input.filename || 'pasted log', kind: 'log' }, rawLines: Array.isArray(input.rawLines) ? input.rawLines : [], records: { screens: [], fields: [], lifecycleEvents: [], apiCalls: [], loggerEvents: [], statusMessages: [], incidents: [], evidence: [] }, relationships: [], createdAt: new Date().toISOString() };
    const screens = new Map();
    parsed.forEach((row, index) => {
      const message = String(row.message || '');
      const screenMatch = message.match(/screen\s*[:=]\s*([\w.-]+)/i);
      const screenName = screenMatch ? screenMatch[1] : (analysis.screen || null);
      const logger = { id: stableId('logger', `${row.timestamp}-${row.source}-${index}`, index), timestamp: row.timestamp || null, level: row.level || 'UNKNOWN', component: row.source || null, message, sourceLine: row.index ?? index, sourceId };
      session.records.loggerEvents.push(logger);
      session.records.evidence.push(evidence(sourceId, 'log line', message, logger.sourceLine));
      if (screenName && !screens.has(screenName)) { const screen = { id: stableId('screen', screenName, screens.size), name: screenName, observed: Boolean(screenMatch) }; screens.set(screenName, screen); session.records.screens.push(screen); }
      if (screenName && screens.has(screenName)) session.relationships.push({ from: screens.get(screenName).id, to: logger.id, provenance: screenMatch ? PROVENANCE.SOURCE : PROVENANCE.TEMPORAL });
    });
    (analysis.apis || []).forEach((api, index) => session.records.apiCalls.push({ id: stableId('api', api.endpoint || api.name, index), name: api.name || 'Unnamed API', endpoint: api.endpoint || null, method: api.method || null, status: Number.isFinite(api.status) ? api.status : null, durationMs: api.ms ?? null, correlationId: api.correlationId || null, request: api.request || null, response: api.response || null, headers: api.headers || {}, health: api.health || null, recommendation: api.recommendation || null }));
    (analysis.errors || []).forEach((item, index) => session.records.incidents.push({ id: stableId('incident', item.key || item.message || 'error', index), severity: item.level || item.risk?.level || 'UNKNOWN', summary: item.key || item.message || 'Unclassified error' }));
    return session;
  }
  const store = { session: null, filters: Object.freeze({ query: '', screenId: null, fieldId: null, apiId: null, severity: null }), setSession(session) { this.session = session; return session; }, setFilters(next) { this.filters = Object.freeze({ ...this.filters, ...next }); return this.filters; }, clearFilters() { this.filters = Object.freeze({ query: '', screenId: null, fieldId: null, apiId: null, severity: null }); return this.filters; } };
  global.LRI = Object.freeze({ PROVENANCE, stableId, createSession, store });
})(window);
