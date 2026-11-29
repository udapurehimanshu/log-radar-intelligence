'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const context = { window: {} };
vm.createContext(context);
vm.runInContext(fs.readFileSync('core/lri-foundation.js', 'utf8'), context);

const session = context.window.LRI.createSession({
  filename: 'synthetic-diagnostic.log',
  parsed: [
    { timestamp: '2026-01-01 10:00:00', level: 'INFO', source: 'UI', message: 'Screen: PURCHASE_ORDER field: PO_NUMBER onFocus', index: 7, rawLines: ['Screen: PURCHASE_ORDER field: PO_NUMBER onFocus'] },
    { timestamp: '2026-01-01 10:00:01', level: 'ERROR', source: 'UI', message: 'PO_NUMBER validation failed', index: 8, rawLines: ['PO_NUMBER validation failed'] },
    { timestamp: '2026-01-01 10:00:02', level: 'ERROR', source: 'API', message: 'HTTP 500 API failed', index: 9, rawLines: ['HTTP 500 API failed'] },
  ],
  analysis: { screen: 'PURCHASE_ORDER', apis: [{ name: 'getOrder', endpoint: '/orders/42', status: 500, ms: 125 }], errors: [{ key: 'HTTP_500', level: 'HIGH' }] },
});

assert.equal(session.records.screens.length, 1);
assert.equal(session.records.screens[0].name, 'PURCHASE_ORDER');
assert.equal(session.records.loggerEvents[0].sourceLine, 7);
assert.equal(session.records.apiCalls[0].status, 500);
assert.equal(session.records.fields[0].name, 'PO_NUMBER');
assert.ok(session.records.lifecycleEvents.some((event) => event.type === 'focus'));
assert.equal(session.records.incidents.length, 2);
assert.ok(session.records.unmappedEvents.length > 0);

const flexiSession = context.window.LRI.createSession({
  filename: 'flexi-screen.log',
  parsed: [
    { timestamp: '2026-01-01 11:00:00', thread: 'Thread-1', level: 'TRACE', source: 'UserActionLogger', message: 'FUSION_PHYSICAL_COUNTING.runScript:_onPageEntered~FUSION_PHYSICAL_COUNTING:Java =', index: 1, rawLines: ['FUSION_PHYSICAL_COUNTING.runScript:_onPageEntered~FUSION_PHYSICAL_COUNTING:Java ='] },
    { timestamp: '2026-01-01 11:00:01', thread: 'Thread-1', level: 'INFO', source: 'UserActionLogger', message: 'FlexiRuntime.handleUI: MOUSE_ENTER with value \'\' from source \'Pick/Ship\' to target \'Counting\'', index: 2, rawLines: ['FlexiRuntime.handleUI: MOUSE_ENTER with value \'\' from source \'Pick/Ship\' to target \'Counting\''] },
  ],
  analysis: {},
});
assert.equal(flexiSession.records.screens[0].name, 'FUSION_PHYSICAL_COUNTING');
assert.equal(flexiSession.records.loggerEvents[1].screen, 'FUSION_PHYSICAL_COUNTING');
assert.equal(flexiSession.records.loggerEvents[1].screenProvenance, 'thread_screen_context');

const flexiFieldSession = context.window.LRI.createSession({
  filename: 'flexi-field.log',
  parsed: [
    { timestamp: '2026-01-01 12:00:00', thread: 'Thread-2', level: 'TRACE', source: 'UserActionLogger', message: 'FUSION_PHYSICAL_COUNTING.runScript:_onPageEntered~FUSION_PHYSICAL_COUNTING:Java =', index: 1 },
    { timestamp: '2026-01-01 12:00:01', thread: 'Thread-2', level: 'TRACE', source: 'UserActionLogger', message: 'TEXT_ITEM.runScript:_onFocus~TEXT_ITEM:Java =', index: 2 },
  ], analysis: {},
});
assert.equal(flexiFieldSession.records.fields[0].name, 'TEXT_ITEM');
assert.ok(flexiFieldSession.records.lifecycleEvents.some((event) => event.type === 'focus'));

const noiseAndScreenSession = context.window.LRI.createSession({
  filename: 'noise-filter.log',
  parsed: [
    { timestamp: '2026-01-01 13:00:00', thread: 'T-9', level: 'TRACE', source: 'FlexiRuntime', message: 'FlexiRuntime.handleInputData:render page FUSION_PUTAWAY, status {"qty":450,"port":500}', index: 1 },
    { timestamp: '2026-01-01 13:00:01', thread: 'T-9', level: 'TRACE', source: 'UserActionLogger', message: 'WORK_ORDER_WS.runScript:_onResponseReceived~WORK_ORDER_WS:Java = // failed check 404', index: 2 },
    { timestamp: '2026-01-01 13:00:02', thread: 'T-9', level: 'ERROR', source: 'DB', message: 'ORA-00904: invalid identifier', index: 3 },
  ],
  analysis: {},
});
assert.equal(noiseAndScreenSession.records.screens[0].name, 'FUSION_PUTAWAY');
assert.equal(noiseAndScreenSession.records.incidents.length, 1);
assert.equal(noiseAndScreenSession.records.incidents[0].issueType, 'Database');
assert.ok(noiseAndScreenSession.records.threads.includes('T-9'));

const hangSession = context.window.LRI.createSession({
  filename: 'silent-hang.log',
  parsed: [
    { timestamp: '2026-01-01 14:00:00', thread: 'T-HANG', level: 'INFO', source: 'API', message: 'WORK_ORDER_WS.callWebService() started', index: 1 },
  ],
  analysis: {},
});
assert.equal(hangSession.records.unreturnedApis.length, 1);
assert.equal(hangSession.records.unreturnedApis[0].name, 'WORK_ORDER_WS');

const multiIssueSession = context.window.LRI.createSession({
  filename: 'multi-issue.log',
  parsed: [
    { timestamp: '2026-01-01 15:00:00', thread: 'T-1', level: 'ERROR', source: 'Script', message: 'NullPointerException at line 12', index: 1 },
    { timestamp: '2026-01-01 15:00:01', thread: 'T-1', level: 'ERROR', source: 'API', message: 'HTTP 403 Forbidden on /orders', index: 2 },
    { timestamp: '2026-01-01 15:00:02', thread: 'T-1', level: 'ERROR', source: 'DB', message: 'ORA-00904 invalid column', index: 3 },
  ],
  analysis: {},
});
assert.ok(multiIssueSession.records.issueCatalog.some(c => c.title === 'NullPointerException'));
assert.ok(multiIssueSession.records.issueCatalog.some(c => c.title === 'HTTP 403'));
assert.ok(multiIssueSession.records.issueCatalog.some(c => c.title === 'ORA-00904'));

console.log('foundation.test.js: passed');
