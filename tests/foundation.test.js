'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const context = { window: {} };
vm.createContext(context);
vm.runInContext(fs.readFileSync('core/lri-foundation.js', 'utf8'), context);

const session = context.window.LRI.createSession({
  filename: 'synthetic-diagnostic.log',
  parsed: [{ timestamp: '2026-01-01 10:00:00', level: 'ERROR', source: 'OrderService', message: 'Screen: PURCHASE_ORDER API failed', index: 7 }],
  analysis: { screen: 'PURCHASE_ORDER', apis: [{ name: 'getOrder', endpoint: '/orders/42', status: 500, ms: 125 }], errors: [{ key: 'HTTP_500', level: 'HIGH' }] },
});

assert.equal(session.records.screens.length, 1);
assert.equal(session.records.screens[0].observed, true);
assert.equal(session.records.loggerEvents[0].sourceLine, 7);
assert.equal(session.records.apiCalls[0].status, 500);
assert.equal(session.records.incidents[0].severity, 'HIGH');
assert.equal(session.relationships[0].provenance, context.window.LRI.PROVENANCE.SOURCE);

console.log('foundation.test.js: passed');
