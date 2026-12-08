/**
 * Flexi Log Extractor & Diagnostic Engine (Full Feature Parity)
 * Parses Intellinum Flexi SCM & WMS logs with:
 * - Nested header parsing (UserActionLogger, Server Session, Jetty/qtp)
 * - Stateful per-session Screen / Field / Event tracking
 * - Missing Value / Empty Parameter extraction
 * - WebService lifecycle block merging
 * - Screen Transaction grouping with step-by-step latency attribution (User Hold, API Delay, Script Delay)
 * - Script-body & clean WebJsonRenderer false-positive suppression
 */
(function (root) {
  'use strict';

  const FLEXI_METHODS = [
    'putSessionObject',
    'getSessionObject',
    'putObject',
    'getObject',
    'removeObject',
    'setStatusMessage',
    'gotoComponent',
    'executeQuery',
    'invokeWebService',
    'callWebService'
  ];

  const HEADER_FLEXI_FULL = /^\[?(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s*\]?\s*(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[([^\]]*)\]\[([^\(\]]+)\((\d+)\)-\[\(\d+\)([^\]]+)\](?:-\[(\d+)\])?\]\s+([A-Za-z0-9_.$]+)\s+-\s+(.*)$/i;
  const HEADER_SERVER_SESS = /^\[?(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s*\]?\s*(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[([^\(\]]+)\((\d+)\)-\[\(\d+\)([^\]]+)\](?:-\[(\d+)\])?\]\s+([A-Za-z0-9_.$]+)\s+-\s+(.*)$/i;
  const HEADER_GENERIC = /^\[?(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s*\]?\s*(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?:\[([^\]]+)\]\s+)?(?:([A-Za-z0-9_.$]+)\s+-\s+)?(.*)$/i;
  const ALT_HEADER_REGEX = /^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s+(.*)$/i;

  function matchHeaderLine(line) {
    let m = line.match(HEADER_FLEXI_FULL);
    if (m) {
      return {
        level: m[1].trim().toUpperCase(),
        time: m[2].trim(),
        tenant: (m[3] || '').trim(),
        user: m[4].trim(),
        session: m[5].trim(),
        thread: m[6].trim(),
        seq: (m[7] || '').trim(),
        loggerClass: m[8].trim(),
        msg: m[9].trim()
      };
    }
    m = line.match(HEADER_SERVER_SESS);
    if (m) {
      return {
        level: m[1].trim().toUpperCase(),
        time: m[2].trim(),
        tenant: '',
        user: m[3].trim(),
        session: m[4].trim(),
        thread: m[5].trim(),
        seq: (m[6] || '').trim(),
        loggerClass: m[7].trim(),
        msg: m[8].trim()
      };
    }
    m = line.match(HEADER_GENERIC);
    if (m) {
      return {
        level: m[1].trim().toUpperCase(),
        time: m[2].trim(),
        tenant: '',
        user: '',
        session: '',
        thread: (m[3] || '').trim(),
        seq: '',
        loggerClass: (m[4] || '').trim(),
        msg: (m[5] || '').trim()
      };
    }
    m = line.match(ALT_HEADER_REGEX);
    if (m) {
      return {
        level: m[2].trim().toUpperCase(),
        time: m[1].trim(),
        tenant: '',
        user: '',
        session: '',
        thread: '',
        seq: '',
        loggerClass: '',
        msg: m[3].trim()
      };
    }
    return null;
  }

  function detectSystem(text, tenant) {
    const lower = text.toLowerCase();
    if (
      lower.includes('logfire') ||
      lower.includes('jschmanager') ||
      lower.includes('logfiresshconnection') ||
      lower.includes('lmsmanager') ||
      lower.includes('inb palletize') ||
      lower.includes('manual putaway') ||
      lower.includes('pallet inquiry') ||
      (tenant && /wms|logfire/i.test(tenant))
    ) {
      return 'WMS';
    }
    return 'SCM';
  }

  function maskSensitive(text, enabled) {
    if (!enabled || !text) return text;
    return String(text)
      .replace(/(Authorization\s*:\s*Bearer\s+)[^\s"']+/gi, '$1***MASKED***')
      .replace(/(password["']?\s*[:=]\s*["']?)[^"',\s}]+/gi, '$1***MASKED***')
      .replace(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g, '***@***.***');
  }

  function shortTime(ts) {
    if (!ts) return '';
    const m = ts.match(/^\d{4}-(\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?)/);
    return m ? m[1] : ts;
  }

  function parseTimestampMs(ts) {
    if (!ts) return NaN;
    const iso = ts.replace(' ', 'T');
    return Date.parse(iso);
  }

  function extractFlexiEntries(rawText, fileName) {
    const lines = String(rawText || '').split(/\r?\n/);
    const entries = [];
    const sessionCtx = {};
    const pendingWsBySession = {};
    let current = null;

    function getCtx(sKey) {
      if (!sessionCtx[sKey]) {
        sessionCtx[sKey] = { screen: 'null', prevScreen: '', field: '', event: '', openedAt: 0 };
      }
      return sessionCtx[sKey];
    }

    function finalizeEntry(entry) {
      const fullText = entry.rawLines.join('\n');
      const msg = entry.message || '';
      entry.lineEnd = entry.lineStart + entry.rawLines.length - 1;
      entry.lineRange = entry.lineStart === entry.lineEnd ? `L${entry.lineStart}` : `L${entry.lineStart}-${entry.lineEnd}`;
      entry.shortTime = shortTime(entry.time);
      entry.timeMs = parseTimestampMs(entry.time);
      entry.fileName = fileName || 'uploaded.log';
      entry.system = detectSystem(fullText, entry.tenant);

      const sKey = (entry.user || 'anon') + ':' + (entry.session || '0');
      const ctx = getCtx(sKey);

      // Page navigation tracking
      const openPageM = msg.match(/Transformed Action\s*\{ActionType\s*:\s*OPEN_PAGE,\s*action value\s*:\s*([^,]+)/i);
      if (openPageM) {
        const cls = openPageM[1].trim().split('.').pop();
        if (cls !== 'LOVPage') ctx.prevScreen = cls;
        ctx.screen = cls || ctx.screen;
      }
      if (/ActionType\s*:\s*OPEN_APPLICATION/i.test(msg)) {
        entry.isAppOpen = true;
      }
      if (/ActionType\s*:\s*CLOSE_LOV_PAGE/i.test(msg) && ctx.prevScreen) {
        ctx.screen = ctx.prevScreen;
      }

      // 1. Script execution
      const scriptM = msg.match(/^([A-Za-z0-9_]+)\.runScript:([^~:]+)~([^:]+):(?:Java|BeanShell)\s*=/i);
      if (scriptM) {
        const comp = scriptM[1];
        const evRaw = scriptM[2].replace(/^_/, '');
        const scr = scriptM[3];
        ctx.screen = scr;
        ctx.prevScreen = scr;
        ctx.field = comp;
        ctx.event = evRaw;
        entry.screen = scr;
        entry.field = comp;
        entry.event = evRaw;
        entry.eventDisplay = evRaw;
        entry.focusType = 'SCRIPT';
        entry.scriptCode = entry.rawLines.slice(1).join('\n').trim();
      }

      // 2. FlexiAPI calls
      const flexiApiM = msg.match(/^FlexiAPI\.([A-Za-z0-9_]+):(?:key[:\s]+)?([^,\r\n]+)(?:,\s*object:\s*(.*))?/i);
      if (flexiApiM) {
        const methodName = flexiApiM[1];
        const keyArg = (flexiApiM[2] || '').trim();
        entry.flexiMethods = [methodName];
        entry.focusType = 'METHOD';
        entry.event = methodName;
        entry.eventDisplay = `${methodName}("${keyArg}")`;
        entry.screen = entry.screen || ctx.screen;
        entry.field = entry.field || ctx.field || ctx.screen;
        if (flexiApiM[3] && /^(null|""|\[\])$/i.test(flexiApiM[3].trim())) {
          entry.missingValue = keyArg;
        }
      }

      // 3. UI Input / Scan
      const inputDataM = msg.match(/FlexiRuntime\.handleUI:inputData=InputData\{[^}]*value='([^']*)',\s*isScan='([^']*)',\s*target='([^']*)',\s*source='([^']*)'/i);
      if (inputDataM) {
        const fld = inputDataM[3] || inputDataM[4] || ctx.field;
        if (fld) ctx.field = fld;
        ctx.event = 'inputData';
        entry.scannedValue = inputDataM[1];
        entry.field = fld;
        entry.event = 'inputData';
        entry.eventDisplay = 'inputData';
        entry.screen = ctx.screen;
        entry.focusType = 'SCAN/INPUT';
      }

      const uiActionM = msg.match(/FlexiRuntime\.handleUI:\s*([A-Z0-9_]+)\s+with value\s+'([^']*)'\s+from source\s+'([^']*)'\s+to target\s+'([^']*)'/i);
      if (uiActionM) {
        const fld = uiActionM[4] || uiActionM[3] || ctx.field;
        if (fld) ctx.field = fld;
        ctx.event = uiActionM[1];
        entry.scannedValue = entry.scannedValue || uiActionM[2];
        entry.field = fld;
        entry.event = uiActionM[1];
        entry.eventDisplay = uiActionM[1];
        entry.screen = ctx.screen;
        entry.focusType = 'SCAN/INPUT';
      }

      // 4. WebService API block
      const wsStartM = msg.match(/^([A-Za-z0-9_]+)\.runWebService(?::\s*(.*))?/i);
      if (wsStartM) {
        entry.focusType = 'API';
        entry.apiName = wsStartM[1];
        entry.field = ctx.field || wsStartM[1];
        entry.screen = ctx.screen;
        entry.event = ctx.event || 'WebService';
        entry.eventDisplay = entry.apiName;
      }

      const urlM = fullText.match(/URL\s*=\s*(https?:\/\/[^\s\r\n]+)/i);
      if (urlM) entry.api = urlM[1];
      const methM = fullText.match(/Request Method\s*=\s*([A-Z]+)/i);
      if (methM) entry.httpMethod = methM[1].toUpperCase();
      const totalTimeM = fullText.match(/Total time\s*=\s*(\d+)\s*ms/i) || fullText.match(/script initialize\s*=\s*(\d+)\s*ms/i);
      if (totalTimeM) entry.durationMs = parseInt(totalTimeM[1], 10);

      const resCodeM = fullText.match(/\.runWebService:\s*result\s+(\d{3})/i) ||
        fullText.match(/\bHTTP\s*(\d{3})\b/i) ||
        fullText.match(/Response\s*Code\s*[:=]\s*(\d{3})/i);
      if (resCodeM) {
        entry.responseCode = parseInt(resCodeM[1], 10);
        entry.focusType = 'API';
      }

      // Extract missing/empty parameters if present
      const missingParamM = fullText.match(/missing\s+(?:parameter|value|field)s?\s*[:=]?\s*\[?([^\r\n\]]+)/i);
      if (missingParamM && !entry.missingValue) {
        entry.missingValue = missingParamM[1].trim();
      }

      const jsonIdx = fullText.indexOf('{');
      if (entry.focusType === 'API' && jsonIdx !== -1) {
        entry.responseBody = fullText.slice(jsonIdx);
      }

      if (!entry.flexiMethods || entry.flexiMethods.length === 0) {
        const found = [];
        for (const m of FLEXI_METHODS) {
          if (fullText.includes('flexi.' + m) || fullText.includes('FlexiAPI.' + m)) found.push(m);
        }
        entry.flexiMethods = found;
      }

      if (!entry.screen) entry.screen = ctx.screen || 'null';
      if (!entry.field) entry.field = ctx.field || '';
      if (!entry.event) entry.event = ctx.event || '';
      if (!entry.eventDisplay) entry.eventDisplay = entry.event || entry.apiName || (entry.loggerClass || '');

      // 5. Runtime Error Detection
      const hasWebJsonError = /WebJsonRenderer/i.test(fullText) && (/Exception Error:/i.test(fullText) || /"status"\s*:\s*"[^"]*(?:error|exception|fail|invalid|denied|tolerance|required)[^"]*"/i.test(fullText));
      const isRuntimeError =
        entry.level === 'ERROR' ||
        entry.level === 'FATAL' ||
        (entry.responseCode && entry.responseCode >= 400) ||
        hasWebJsonError ||
        (entry.focusType !== 'SCRIPT' && /Exception Error:|EvalError|NullPointerException|java\.io\.IOException|ORA-\d{4,5}/i.test(fullText));

      if (isRuntimeError) {
        entry.focusType = 'ERROR';
        entry.status = 'FAIL';
      } else if (entry.level === 'WARN' || entry.level === 'WARNING' || entry.missingValue || (entry.durationMs && entry.durationMs > 2500)) {
        entry.status = 'WARN';
      } else {
        entry.status = 'PASS';
      }

      if (!entry.focusType) entry.focusType = 'PLATFORM';

      // 6. Root cause heuristics
      if (isRuntimeError || entry.focusType !== 'SCRIPT') {
        const excLineM = fullText.match(/(Exception Error:[^\r\n"]+|java\.lang\.NullPointerException[^\r\n]*|NullPointerException[^\r\n]*|ORA-\d{4,5}:[^\r\n]+|java\.io\.IOException[^\r\n]*|EvalError[^\r\n]*|com\.mysql\.[^\r\n]+)/i);
        if (excLineM) {
          entry.rootCause = excLineM[1].trim();
          if (/tolerance/i.test(entry.rootCause)) {
            entry.suggestedFix = 'Entered quantity exceeds Oracle tolerance limit. Validate quantity against remaining tolerance before submission.';
          } else if (/NullPointer/i.test(entry.rootCause)) {
            entry.suggestedFix = 'Null reference at runtime. Add null-guard checks (if (obj != null)) before dereferencing field/session/JSON values.';
          } else if (/mysql|SQL/i.test(entry.rootCause)) {
            entry.suggestedFix = 'Database query/connection failure in LMSManager. Verify DB pool connectivity and SQL syntax.';
          } else {
            entry.suggestedFix = 'Inspect stack trace and field script execution around ' + entry.lineRange + '.';
          }
        } else if (/JSCHManager|LogFireSSHConnection|SSH.*timeout/i.test(fullText)) {
          entry.rootCause = 'WMS SSH Terminal Connection Drop / Timeout';
          entry.suggestedFix = 'Check Non_Flexi_Connection_TimeOut in config.properties and verify LogFire SSH host reachability.';
        } else if (/reference component not found/i.test(fullText)) {
          entry.rootCause = 'Missing UI Reference Component in LogFirePage.applyAdditionalField';
          entry.suggestedFix = 'Verify field mapping in Flexi Screen Designer matches WMS RF layout.';
        } else if (entry.responseCode && entry.responseCode >= 400) {
          entry.rootCause = `REST API ${entry.apiName || ''} Failed with HTTP ${entry.responseCode}`;
          entry.suggestedFix = 'Check payload parameters, authentication headers, and wrap invokeWebService in try/catch.';
        } else if (entry.level === 'ERROR' || entry.level === 'FATAL') {
          entry.rootCause = (entry.loggerClass ? `[${entry.loggerClass}] ` : '') + msg.slice(0, 140);
          entry.suggestedFix = 'Review the raw error lines and stack trace at ' + entry.lineRange + '.';
        } else if (entry.durationMs && entry.durationMs > 2500) {
          entry.rootCause = `Slow ${entry.focusType === 'API' ? 'API' : 'Script'} Execution (${entry.durationMs} ms)`;
          entry.suggestedFix = 'Consider session caching via flexi.getSessionObject() or bounding LOV query limits.';
        } else if (entry.missingValue) {
          entry.rootCause = `Missing / Empty value for ${entry.missingValue}`;
          entry.suggestedFix = `Ensure ${entry.missingValue} is initialized before submitting or calling WebService.`;
        }
      }

      return entry;
    }

    function flush() {
      if (!current) return;
      finalizeEntry(current);
      if (!current._pushed) {
        current._pushed = true;
        entries.push(current);
      }
      current = null;
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const hdr = matchHeaderLine(line);

      if (hdr) {
        const { level, time, tenant, user, session, thread, seq, loggerClass, msg } = hdr;
        const sKey = `${user}:${session}`;

        if (/^([A-Za-z0-9_]+)\.runWebService$/i.test(msg)) {
          flush();
          const wsEntry = {
            id: entries.length + 1,
            lineStart: i + 1,
            level: level === 'WARNING' ? 'WARN' : level,
            time, tenant, user, session, thread, seq, loggerClass,
            message: msg,
            rawLines: [line]
          };
          pendingWsBySession[sKey] = wsEntry;
          current = wsEntry;
          continue;
        }

        const activeWs = pendingWsBySession[sKey];
        if (activeWs && (/^RestWebService/i.test(msg) || /\.runWebService:/i.test(msg))) {
          activeWs.rawLines.push(line);
          current = activeWs;
          if (/\.runWebService:\s*result/i.test(msg)) {
            delete pendingWsBySession[sKey];
          }
          continue;
        }

        flush();
        current = {
          id: entries.length + 1,
          lineStart: i + 1,
          level: level === 'WARNING' ? 'WARN' : level,
          time, tenant, user, session, thread, seq, loggerClass,
          message: msg,
          rawLines: [line]
        };
      } else if (current) {
        current.rawLines.push(line);
      } else if (line.trim()) {
        current = {
          id: entries.length + 1,
          lineStart: i + 1,
          level: 'INFO',
          time: '', tenant: '', user: '', session: '', thread: '', seq: '', loggerClass: '',
          message: line.trim(),
          rawLines: [line]
        };
      }
    }
    flush();
    return entries;
  }

  /**
   * Groups extracted entries into Screen Transactions for Performance Check
   * matching the Screen & Event Performance Check table + Detailed Event Timings drill-down.
   */
  function buildScreenTransactions(entries) {
    const txns = [];
    const activeBySession = {};

    function closeTxn(txn) {
      if (!txn || txn.events.length === 0) return;
      const first = txn.events[0];
      const last = txn.events[txn.events.length - 1];
      txn.lineStart = first.lineStart;
      txn.lineEnd = last.lineEnd;
      txn.startTime = first.shortTime;
      txn.endTime = last.shortTime;

      let totalMs = (!isNaN(first.timeMs) && !isNaN(last.timeMs)) ? Math.max(0, last.timeMs - first.timeMs) : 0;
      const explicitSum = txn.events.reduce((s, e) => s + (e.durationMs || 0), 0);
      if (totalMs === 0 && explicitSum > 0) totalMs = explicitSum;
      txn.totalMs = totalMs;

      // Compute per-step delta / cause
      let slowest = null;
      let prevTimeMs = first.timeMs;
      txn.stepTimings = txn.events.map((ev, idx) => {
        let stepMs = ev.durationMs || 0;
        let cause = 'Normal';
        if (ev.focusType === 'API') {
          cause = stepMs > 1000 ? 'API Delay' : 'API Call';
        } else if (ev.focusType === 'SCRIPT') {
          cause = stepMs > 300 ? 'Script Delay' : 'Script Execution';
        } else if (ev.focusType === 'SCAN/INPUT' && idx > 0 && !isNaN(ev.timeMs) && !isNaN(prevTimeMs)) {
          const gap = Math.max(0, ev.timeMs - prevTimeMs);
          if (gap > 1500) {
            stepMs = gap;
            cause = 'User Hold';
          }
        }
        if (!isNaN(ev.timeMs)) prevTimeMs = ev.timeMs;
        if (!slowest || stepMs > slowest.stepMs) {
          slowest = { stepMs, cause, target: ev.field || ev.apiName || ev.eventDisplay };
        }
        return {
          stepNo: idx + 1,
          entry: ev,
          stepMs,
          cause
        };
      });

      txn.slowestLabel = slowest ? `${slowest.cause} (${slowest.stepMs} ms)` : 'Normal';
      txn.status = txn.events.some(e => e.status === 'FAIL') ? 'Failed' : 'Completed';
      txns.push(txn);
    }

    for (let i = 0; i < entries.length; i++) {
      const e = entries[i];
      if (e.focusType === 'PLATFORM') continue;
      const sKey = `${e.user || 'anon'}:${e.session || '0'}`;
      const scr = e.screen && e.screen !== 'null' ? e.screen : 'MenuPage';

      let cur = activeBySession[sKey];
      const screenChanged = cur && cur.screen !== scr && scr !== 'LOVPage';
      if (!cur || screenChanged) {
        if (cur) closeTxn(cur);
        cur = {
          id: txns.length + 1,
          screen: scr,
          system: e.system,
          user: e.user,
          session: e.session,
          thread: e.thread,
          events: []
        };
        activeBySession[sKey] = cur;
      }
      cur.events.push(e);
    }

    Object.values(activeBySession).forEach(closeTxn);
    return txns;
  }

  root.FlexiExtractor = {
    extractFlexiEntries,
    buildScreenTransactions,
    maskSensitive,
    FLEXI_METHODS
  };
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = root.FlexiExtractor;
  }
})(typeof window !== 'undefined' ? window : globalThis);
