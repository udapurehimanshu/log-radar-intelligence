/**
 * Flexi Log Reviewer UI Module (Exact Feature Parity + Native App UI)
 * Uses native CSS design tokens (var(--bg), var(--card-bg), var(--card-border), var(--primary), .card, .stat-card, .lri-*)
 * Implements every menu, filter, column toggle, Screen Transaction Performance Check drill-down,
 * Entry Details tabs, and RCA Report Generator with issue selection.
 */
(function (root) {
  'use strict';

  const ALL_COLUMNS = [
    { key: 'lineRange', label: 'Line' },
    { key: 'system', label: 'System' },
    { key: 'focusType', label: 'Focus / Type' },
    { key: 'shortTime', label: 'Time' },
    { key: 'status', label: 'Status' },
    { key: 'user', label: 'User' },
    { key: 'session', label: 'Session' },
    { key: 'screen', label: 'Screen' },
    { key: 'field', label: 'Field' },
    { key: 'eventDisplay', label: 'Event / Flexi Method' },
    { key: 'scannedValue', label: 'Scanned Value' },
    { key: 'apiName', label: 'API Call' },
    { key: 'responseCode', label: 'Code' },
    { key: 'missingValue', label: 'Missing Value' },
    { key: 'rootCause', label: 'Diagnostic & Root Cause' }
  ];

  const FR_STATE = {
    files: [],
    entries: [],
    transactions: [],
    flexiFocus: true,
    sortOrder: 'oldest', // 'oldest' | 'newest'
    maskSensitive: false,
    activeTab: 'results', // 'results' | 'timeline' | 'perf'
    search: '',
    onlyFailures: false,
    systemFilter: 'ALL',
    focusFilter: 'ALL',
    showMoreFilters: false,
    showColumnsMenu: false,
    showExportMenu: false,
    showSampleMenu: false,
    visibleCols: ALL_COLUMNS.reduce((m, c) => {
      m[c.key] = !['scannedValue', 'apiName', 'responseCode', 'missingValue'].includes(c.key);
      return m;
    }, {}),
    filters: { user: '', session: '', screen: '', field: '', event: '', httpMethod: '', statusCode: '', tenant: '' },
    page: 1,
    perPage: 50,
    timelineSession: '',
    timelineNewestFirst: false,
    perfSearch: '',
    perfScreen: '',
    perfSystem: 'ALL',
    perfSort: 'slowest', // 'slowest' | 'fastest' | 'newest' | 'oldest'
    perfPage: 1,
    perfPerPage: 25,
    perfExpandedTxnId: null,
    perfDetailFilter: 'ALL', // 'ALL' | 'SLOW' | 'HOLD' | 'API' | 'SCRIPT'
    perfDetailSearch: '',
    entryModalTab: 'overview',
    rcaSelectedIds: new Set()
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtText(s) {
    const raw = String(s == null ? '' : s);
    return FR_STATE.maskSensitive && root.FlexiExtractor
      ? root.FlexiExtractor.maskSensitive(raw, true)
      : raw;
  }

  function rebuildEntries() {
    const all = [];
    let globalId = 1;
    FR_STATE.files.forEach(f => {
      f.entries.forEach(e => {
        e.id = globalId++;
        all.push(e);
      });
    });
    FR_STATE.entries = all;
    FR_STATE.transactions = root.FlexiExtractor && root.FlexiExtractor.buildScreenTransactions
      ? root.FlexiExtractor.buildScreenTransactions(all)
      : [];
    FR_STATE.page = 1;
    FR_STATE.perfPage = 1;
  }

  function ingestFile(name, text, size, fromMain) {
    if (!root.FlexiExtractor) return;
    const entries = root.FlexiExtractor.extractFlexiEntries(text, name);
    const errors = entries.filter(e => e.status === 'FAIL').length;
    const warnings = entries.filter(e => e.status === 'WARN').length;
    const sys = entries.some(e => e.system === 'WMS') ? 'WMS' : 'SCM';
    const tenant = (entries.find(e => e.tenant) || {}).tenant || (sys === 'WMS' ? 'WMS_CLOUD' : 'SCM_CLOUD');

    FR_STATE.files.push({
      name,
      size: size || text.length,
      lines: text.split(/\r?\n/).length,
      system: sys,
      tenant,
      entries,
      errors,
      warnings
    });
    rebuildEntries();
    renderFlexiReviewer();

    // Sync to main app (Dashboard, Timeline, API Tracker, Screen Debugger, Ask AI) if uploaded from Flexi Reviewer
    if (!fromMain && typeof root.loadLog === 'function') {
      FR_STATE._syncingToMain = true;
      Promise.resolve(root.loadLog(text, name)).finally(() => {
        FR_STATE._syncingToMain = false;
      });
    }
  }

  root.frSyncFromMain = function (name, text) {
    if (FR_STATE._syncingToMain || !text) return;
    FR_STATE.files = [];
    ingestFile(name || 'active-session.log', text, text.length, true);
  };

  function getFilteredEntries() {
    let list = FR_STATE.entries.slice();
    if (FR_STATE.flexiFocus) list = list.filter(e => e.focusType !== 'PLATFORM');
    if (FR_STATE.onlyFailures) list = list.filter(e => e.status === 'FAIL');
    if (FR_STATE.systemFilter !== 'ALL') list = list.filter(e => e.system === FR_STATE.systemFilter);
    if (FR_STATE.focusFilter !== 'ALL') list = list.filter(e => e.focusType === FR_STATE.focusFilter);

    const f = FR_STATE.filters;
    if (f.user) list = list.filter(e => e.user === f.user);
    if (f.session) list = list.filter(e => e.session === f.session);
    if (f.screen) list = list.filter(e => e.screen === f.screen);
    if (f.field) list = list.filter(e => e.field === f.field);
    if (f.event) list = list.filter(e => e.event === f.event || (e.eventDisplay || '').includes(f.event));
    if (f.httpMethod) list = list.filter(e => e.httpMethod === f.httpMethod);
    if (f.statusCode) list = list.filter(e => String(e.responseCode || '') === f.statusCode);
    if (f.tenant) list = list.filter(e => e.tenant === f.tenant);

    if (FR_STATE.search.trim()) {
      const q = FR_STATE.search.toLowerCase().trim();
      list = list.filter(e =>
        (e.message || '').toLowerCase().includes(q) ||
        (e.rawLines || []).join('\n').toLowerCase().includes(q) ||
        (e.field || '').toLowerCase().includes(q) ||
        (e.screen || '').toLowerCase().includes(q) ||
        (e.api || '').toLowerCase().includes(q) ||
        (e.rootCause || '').toLowerCase().includes(q) ||
        (e.scannedValue || '').toLowerCase().includes(q)
      );
    }

    if (FR_STATE.sortOrder === 'newest') list.reverse();
    return list;
  }

  function activeFilterCount() {
    let n = 0;
    if (FR_STATE.search.trim()) n++;
    if (FR_STATE.onlyFailures) n++;
    if (FR_STATE.systemFilter !== 'ALL') n++;
    if (FR_STATE.focusFilter !== 'ALL') n++;
    Object.values(FR_STATE.filters).forEach(v => { if (v) n++; });
    return n;
  }

  function uniqueVals(key) {
    const set = new Set();
    FR_STATE.entries.forEach(e => {
      const v = e[key];
      if (v !== undefined && v !== null && String(v).trim() !== '') set.add(String(v));
    });
    return Array.from(set).sort();
  }

  function computeBreakdowns(all) {
    const failures = all.filter(e => e.status === 'FAIL');
    const latestCriticals = failures.slice(-3).reverse();

    const apiFailsMap = {};
    all.filter(e => e.responseCode && e.responseCode >= 400).forEach(e => {
      const k = (e.apiName || e.api || 'REST API') + ` (${e.responseCode})`;
      apiFailsMap[k] = (apiFailsMap[k] || 0) + 1;
    });
    const topFailingApis = Object.entries(apiFailsMap).sort((a, b) => b[1] - a[1]).slice(0, 5);

    const fieldIssueMap = {};
    all.filter(e => e.status === 'FAIL' || e.status === 'WARN').forEach(e => {
      const k = e.field || e.screen;
      if (k && k !== 'null') fieldIssueMap[k] = (fieldIssueMap[k] || 0) + 1;
    });
    const problemFields = Object.entries(fieldIssueMap).sort((a, b) => b[1] - a[1]).slice(0, 5);

    const methodMap = {};
    all.forEach(e => {
      (e.flexiMethods || []).forEach(m => {
        const k = 'FlexiAPI.' + m;
        methodMap[k] = (methodMap[k] || 0) + 1;
      });
    });
    const topMethods = Object.entries(methodMap).sort((a, b) => b[1] - a[1]).slice(0, 5);

    return { failures, latestCriticals, topFailingApis, problemFields, topMethods };
  }

  function focusBadgeStyle(ft) {
    if (ft === 'ERROR') return 'background:rgba(220,38,38,0.18); color:#F87171; border:1px solid rgba(220,38,38,0.4);';
    if (ft === 'SCRIPT') return 'background:rgba(16,185,129,0.16); color:#34D399; border:1px solid rgba(16,185,129,0.35);';
    if (ft === 'METHOD') return 'background:rgba(139,92,246,0.18); color:#C4B5FD; border:1px solid rgba(139,92,246,0.4);';
    if (ft === 'API') return 'background:rgba(59,130,246,0.18); color:#60A5FA; border:1px solid rgba(59,130,246,0.4);';
    if (ft === 'SCAN/INPUT') return 'background:rgba(14,165,233,0.16); color:#38BDF8; border:1px solid rgba(14,165,233,0.35);';
    return 'background:rgba(100,116,139,0.16); color:#94A3B8; border:1px solid rgba(100,116,139,0.3);';
  }

  function renderFlexiReviewer() {
    const container = document.getElementById('flexi-reviewer-root');
    if (!container) return;

    if (FR_STATE.files.length === 0 && typeof STATE !== 'undefined' && Array.isArray(STATE.rawLines) && STATE.rawLines.length > 0) {
      const joined = STATE.rawLines.join('\n');
      ingestFile(STATE.currentFile || 'active-session.log', joined, joined.length, true);
      return;
    }
    if (FR_STATE.files.length === 0 && root.LRI && root.LRI.store && typeof root.LRI.store.getSession === 'function') {
      const sess = root.LRI.store.getSession();
      if (sess && Array.isArray(sess.rawLines) && sess.rawLines.length > 0) {
        const joined = sess.rawLines.join('\n');
        ingestFile(sess.filename || 'active-session.log', joined, joined.length, true);
        return;
      }
    }

    const all = FR_STATE.entries;
    const filtered = getFilteredEntries();
    const totalPages = Math.max(1, Math.ceil(filtered.length / FR_STATE.perPage));
    if (FR_STATE.page > totalPages) FR_STATE.page = totalPages;
    const startIdx = (FR_STATE.page - 1) * FR_STATE.perPage;
    const pageRows = filtered.slice(startIdx, startIdx + FR_STATE.perPage);

    const scmCount = all.filter(e => e.system === 'SCM').length;
    const wmsCount = all.filter(e => e.system === 'WMS').length;
    const methodCount = all.filter(e => e.focusType === 'METHOD' || (e.flexiMethods && e.flexiMethods.length > 0)).length;
    const scriptCount = all.filter(e => e.focusType === 'SCRIPT').length;
    const apiCount = all.filter(e => e.focusType === 'API').length;
    const scanCount = all.filter(e => e.focusType === 'SCAN/INPUT').length;
    const errorFocusCount = all.filter(e => e.focusType === 'ERROR').length;
    const apiFailCount = all.filter(e => e.responseCode && e.responseCode >= 400).length;
    const users = uniqueVals('user');
    const sessions = uniqueVals('session');
    const { failures, latestCriticals, topFailingApis, problemFields, topMethods } = computeBreakdowns(all);

    const sampleMenuHtml = FR_STATE.showSampleMenu ? `
      <div style="position:absolute; right:0; top:110%; z-index:400; background:var(--card-bg); border:1px solid var(--border); border-radius:8px; padding:6px; min-width:290px; box-shadow:0 12px 28px rgba(0,0,0,0.45);">
        <div onclick="frLoadSample('scm')" style="padding:8px 10px; border-radius:6px; cursor:pointer; font-size:12px;" onmouseover="this.style.background='var(--bg-row-hover)'" onmouseout="this.style.background=''">
          <strong style="color:var(--primary);">SCM</strong> <span style="color:var(--text-dark);">Oracle SCM Cloud Session</span>
          <div style="font-size:11px; color:var(--text-muted);">ASABDELKADER_12: Scripts, FlexiAPI &amp; Fusion APIs</div>
        </div>
        <div onclick="frLoadSample('pick')" style="padding:8px 10px; border-radius:6px; cursor:pointer; font-size:12px;" onmouseover="this.style.background='var(--bg-row-hover)'" onmouseout="this.style.background=''">
          <strong style="color:#34D399;">SCM</strong> <span style="color:var(--text-dark);">EHS Pick Confirm Trace</span>
          <div style="font-size:11px; color:var(--text-muted);">EHSLOGSPICKCONIRM: Pick Slip &amp; REST responses</div>
        </div>
        <div onclick="frLoadSample('error')" style="padding:8px 10px; border-radius:6px; cursor:pointer; font-size:12px;" onmouseover="this.style.background='var(--bg-row-hover)'" onmouseout="this.style.background=''">
          <strong style="color:#F87171;">ERR</strong> <span style="color:var(--text-dark);">Server Error Log (flexi-error)</span>
          <div style="font-size:11px; color:var(--text-muted);">HTTP 400, SQL Exceptions, NullPointer</div>
        </div>
      </div>
    ` : '';

    const exportMenuHtml = FR_STATE.showExportMenu ? `
      <div style="position:absolute; right:0; top:110%; z-index:400; background:var(--card-bg); border:1px solid var(--border); border-radius:8px; padding:6px; min-width:170px; box-shadow:0 12px 28px rgba(0,0,0,0.45);">
        <div onclick="frExportExcel()" style="padding:7px 10px; border-radius:6px; cursor:pointer; font-size:12px; color:var(--text-dark);" onmouseover="this.style.background='var(--bg-row-hover)'" onmouseout="this.style.background=''">📊 Excel (.xls)</div>
        <div onclick="frExportCsv()" style="padding:7px 10px; border-radius:6px; cursor:pointer; font-size:12px; color:var(--text-dark);" onmouseover="this.style.background='var(--bg-row-hover)'" onmouseout="this.style.background=''">📄 CSV File (.csv)</div>
        <div onclick="frPrintPdf()" style="padding:7px 10px; border-radius:6px; cursor:pointer; font-size:12px; color:var(--text-dark);" onmouseover="this.style.background='var(--bg-row-hover)'" onmouseout="this.style.background=''">📑 PDF Document (.pdf)</div>
      </div>
    ` : '';

    const headerBar = `
      <div class="fr-desktop-header" style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:10px; margin-bottom:14px;">
        <div>
          <div class="view-title">Flexi Diagnostics &amp; Event Reviewer</div>
          <div class="view-subtitle" style="margin-bottom:0;">Stateful SCM &amp; WMS event extraction, method calls, and root-cause spotlight</div>
        </div>
        <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
          <button class="theme-toggle" onclick="frToggleFocus()" style="border-color:${FR_STATE.flexiFocus ? 'var(--primary)' : 'var(--border)'}; color:${FR_STATE.flexiFocus ? 'var(--primary)' : 'var(--text-normal)'};">
            ${FR_STATE.flexiFocus ? '🎯 Flexi Focus: ON' : '📋 Raw Platform Logs: Visible'}
          </button>
          <button class="theme-toggle" onclick="frToggleSort()">
            ${FR_STATE.sortOrder === 'oldest' ? '⬆️ Oldest First' : '⬇️ Newest First'}
          </button>
          <button class="theme-toggle" onclick="frToggleMask()">
            ${FR_STATE.maskSensitive ? '🔒 Masked' : '👁️ Visible'}
          </button>
          ${all.length > 0 ? `
            <button class="theme-toggle" onclick="frSwitchTab('perf')" style="border-color:var(--motion-mint, #56e39f); color:var(--motion-mint, #059669);">⚡ Performance Check</button>
            <button class="theme-toggle" onclick="frOpenRcaModal()" style="background:#ffe023; color:#080a08; border-color:#ffe023; font-weight:700;">✨ Generate RCA Report &gt;</button>
            <div style="position:relative;">
              <button class="theme-toggle" onclick="frToggleExportMenu()">⬇️ Export ▼</button>
              ${exportMenuHtml}
            </div>
          ` : ''}
        </div>
      </div>
    `;

    if (FR_STATE.files.length === 0) {
      container.innerHTML = `${headerBar}`;
      return;
    }

    const filesBar = `
      <div class="card" style="padding:12px 16px; margin-bottom:14px;">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
          <strong style="font-size:12.5px; color:var(--text-dark);">Loaded Files (${FR_STATE.files.length})</strong>
          <div style="display:flex; gap:8px;">
            <label class="prop-script-btn" style="cursor:pointer; padding:4px 10px;">
              + Add More Files
              <input type="file" multiple accept=".log,.txt,.json,.csv" style="display:none;" onchange="frHandleFileInput(this.files)">
            </label>
            <button class="prop-script-btn" onclick="frClearAll()" style="color:var(--error); border-color:var(--error-border);">Clear All</button>
          </div>
        </div>
        <div style="display:flex; gap:10px; flex-wrap:wrap;">
          ${FR_STATE.files.map((f, i) => `
            <div style="display:flex; align-items:center; gap:10px; background:var(--bg); border:1px solid var(--border); border-radius:8px; padding:8px 12px; font-size:11.5px;">
              <span style="font-weight:700; color:#34D399; background:rgba(16,185,129,0.12); padding:2px 6px; border-radius:4px;">${esc(f.system)}</span>
              <div>
                <div style="color:var(--text-dark); font-weight:600;">${esc(f.name)}</div>
                <div style="color:var(--text-muted); font-size:11px;">${(f.size / (1024 * 1024)).toFixed(2)} MB &bull; ${f.lines.toLocaleString()} lines &bull; ${f.entries.length.toLocaleString()} entries</div>
              </div>
              ${f.errors > 0 ? `<span style="background:rgba(220,38,38,0.15); color:#F87171; padding:2px 7px; border-radius:4px; font-weight:700;">${f.errors} Errors</span>` : ''}
              ${f.warnings > 0 ? `<span style="background:rgba(245,158,11,0.15); color:#FBBF24; padding:2px 7px; border-radius:4px; font-weight:700;">${f.warnings} Warnings</span>` : ''}
              <button onclick="frRemoveFile(${i})" title="Remove file" style="background:none; border:none; color:var(--text-muted); cursor:pointer; font-size:13px;">✕</button>
            </div>
          `).join('')}
        </div>
      </div>
    `;

    const kpiGrid = `
      <div class="stat-grid" style="margin-bottom:14px;">
        <div class="stat-card">
          <div class="stat-card-label">Total Entries</div>
          <div class="stat-card-value">${all.length.toLocaleString()}</div>
          <div class="stat-card-sub" style="color:#34D399;">${scmCount.toLocaleString()} SCM &bull; ${wmsCount.toLocaleString()} WMS</div>
        </div>
        <div class="stat-card" style="cursor:pointer; border-color:${failures.length > 0 ? 'rgba(220,38,38,0.35)' : 'var(--card-border)'};" onclick="frViewAllFailures()">
          <div class="stat-card-label" style="color:#F87171;">Failures</div>
          <div class="stat-card-value" style="color:#F87171;">${failures.length}</div>
          <div class="stat-card-sub" style="color:#F87171;">Click to view only failures</div>
        </div>
        <div class="stat-card" style="cursor:pointer;" onclick="frSetFocusType('METHOD')">
          <div class="stat-card-label">Flexi Methods</div>
          <div class="stat-card-value" style="color:#A78BFA;">${methodCount}</div>
          <div class="stat-card-sub">put/getSessionObject &amp; queries</div>
        </div>
        <div class="stat-card" style="cursor:pointer;" onclick="frSetFocusType('SCRIPT')">
          <div class="stat-card-label">Custom Scripts</div>
          <div class="stat-card-value" style="color:#34D399;">${scriptCount}</div>
          <div class="stat-card-sub">Screen events executed</div>
        </div>
        <div class="stat-card" style="cursor:pointer;" onclick="frSetFocusType('API')">
          <div class="stat-card-label">Failed APIs</div>
          <div class="stat-card-value" style="color:#F59E0B;">${apiFailCount}</div>
          <div class="stat-card-sub">4xx &amp; 5xx HTTP responses</div>
        </div>
        <div class="stat-card">
          <div class="stat-card-label">Active Users</div>
          <div class="stat-card-value">${users.length}</div>
          <div class="stat-card-sub">Across ${sessions.length} sessions</div>
        </div>
      </div>
    `;

    const spotlightHtml = latestCriticals.length > 0 ? `
      <div class="card" style="padding:14px 16px; margin-bottom:14px; border-color:rgba(220,38,38,0.3); background:rgba(127,29,29,0.12);">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; flex-wrap:wrap; gap:8px;">
          <div style="font-size:13px; font-weight:700; color:var(--text-dark); display:flex; align-items:center; gap:8px;">
            <span style="width:8px; height:8px; border-radius:50%; background:#EF4444; display:inline-block;"></span>
            Latest Critical Diagnostics &amp; Root Causes <span style="color:var(--text-muted); font-weight:400; font-size:12px;">(Newest First)</span>
          </div>
          <button onclick="frViewAllFailures()" style="background:none; border:none; color:#F87171; font-size:12px; font-weight:700; cursor:pointer;">View All ${failures.length} Failures &rarr;</button>
        </div>
        <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(260px, 1fr)); gap:10px;">
          ${latestCriticals.map(c => `
            <div onclick="frOpenEntryModal(${c.id})" style="background:var(--card-bg); border:1px solid rgba(220,38,38,0.28); border-radius:8px; padding:12px; cursor:pointer;">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; font-size:11px;">
                <span style="color:#F87171; font-weight:700;">Line ${c.lineStart} <span style="background:rgba(16,185,129,0.14); color:#34D399; padding:1px 6px; border-radius:4px; margin-left:4px;">${esc(c.system)}</span></span>
                <span style="color:var(--text-muted); font-family:'Fira Code',monospace;">${esc(c.shortTime)}</span>
              </div>
              <div style="font-size:12px; color:var(--text-dark); font-weight:600; line-height:1.4; margin-bottom:8px; display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden;">
                ${esc(fmtText(c.rootCause || c.message))}
              </div>
              <div style="display:flex; justify-content:space-between; align-items:center; font-size:11px;">
                <span style="color:var(--text-muted); font-family:'Fira Code',monospace;">${esc(c.field || c.screen || 'SCREEN')}</span>
                <span style="color:#F87171; font-weight:700;">Inspect &rsaquo;</span>
              </div>
            </div>
          `).join('')}
        </div>
      </div>
    ` : '';

    const breakdownHtml = `
      <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(250px, 1fr)); gap:12px; margin-bottom:14px;">
        <div class="card" style="padding:14px;">
          <div class="card-title" style="margin-bottom:10px; font-size:13px;">🔥 Top Failing APIs</div>
          ${topFailingApis.length === 0 ? `<div style="font-size:12px; color:var(--text-muted); font-style:italic;">No failing APIs detected.</div>` : topFailingApis.map(([k, cnt]) => `
            <div onclick="frSetSearch('${esc(k.split(' ')[0])}')" style="display:flex; justify-content:space-between; align-items:center; padding:6px 8px; border-radius:6px; cursor:pointer; font-size:12px; margin-bottom:4px; background:var(--bg);">
              <span style="font-family:'Fira Code',monospace; color:var(--text-dark); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(k)}</span>
              <span style="background:rgba(220,38,38,0.18); color:#F87171; padding:1px 7px; border-radius:10px; font-size:11px; font-weight:700;">${cnt}</span>
            </div>
          `).join('')}
        </div>

        <div class="card" style="padding:14px;">
          <div class="card-title" style="margin-bottom:10px; font-size:13px;">🛡️ Problem Fields &amp; Events</div>
          ${problemFields.length === 0 ? `<div style="font-size:12px; color:var(--text-muted); font-style:italic;">No problem fields detected.</div>` : problemFields.map(([fld, cnt]) => `
            <div onclick="frFilterByField('${esc(fld)}')" style="display:flex; justify-content:space-between; align-items:center; padding:6px 8px; border-radius:6px; cursor:pointer; font-size:12px; margin-bottom:4px; background:var(--bg);">
              <span style="font-family:'Fira Code',monospace; color:var(--text-dark);">${esc(fld)}</span>
              <span style="background:rgba(245,158,11,0.18); color:#FBBF24; padding:1px 8px; border-radius:10px; font-size:11px; font-weight:700;">${cnt} ${cnt === 1 ? 'issue' : 'issues'}</span>
            </div>
          `).join('')}
        </div>

        <div class="card" style="padding:14px;">
          <div class="card-title" style="margin-bottom:10px; font-size:13px;">✨ Top Flexi Methods Invoked</div>
          ${topMethods.length === 0 ? `<div style="font-size:12px; color:var(--text-muted); font-style:italic;">No FlexiAPI methods detected.</div>` : topMethods.map(([meth, cnt]) => `
            <div onclick="frSetSearch('${esc(meth.replace('FlexiAPI.', ''))}')" style="display:flex; justify-content:space-between; align-items:center; padding:6px 8px; border-radius:6px; cursor:pointer; font-size:12px; margin-bottom:4px; background:var(--bg);">
              <span style="font-family:'Fira Code',monospace; color:var(--text-dark);">${esc(meth)}</span>
              <span style="background:rgba(139,92,246,0.2); color:#C4B5FD; padding:1px 8px; border-radius:10px; font-size:11px; font-weight:700;">${cnt} calls</span>
            </div>
          `).join('')}
        </div>
      </div>
    `;

    const tabsBar = `
      <div class="dbg-tab-bar" style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap;">
        <div style="display:flex; gap:6px;">
          <button class="dbg-tab ${FR_STATE.activeTab === 'results' ? 'active' : ''}" onclick="frSwitchTab('results')">📋 Results Table (${filtered.length})</button>
          <button class="dbg-tab ${FR_STATE.activeTab === 'timeline' ? 'active' : ''}" onclick="frSwitchTab('timeline')">🕒 Session Timeline</button>
          <button class="dbg-tab ${FR_STATE.activeTab === 'perf' ? 'active' : ''}" onclick="frSwitchTab('perf')">⚡ Performance Check</button>
        </div>
        <span style="font-size:11.5px; color:var(--text-muted);">Active Sort: <strong style="color:var(--primary);">${FR_STATE.sortOrder === 'oldest' ? 'Oldest First (Top-to-Bottom)' : 'Newest First (Bottom-to-Top)'}</strong></span>
      </div>
    `;

    let tabBody = '';
    if (FR_STATE.activeTab === 'results') {
      tabBody = renderResultsTab(filtered, pageRows, startIdx, totalPages, { scmCount, wmsCount, methodCount, scriptCount, apiCount, errorFocusCount, scanCount });
    } else if (FR_STATE.activeTab === 'timeline') {
      tabBody = renderTimelineTab(sessions);
    } else {
      tabBody = renderPerfTab();
    }

    container.innerHTML = `${headerBar}${filesBar}${kpiGrid}${spotlightHtml}${breakdownHtml}${tabsBar}${tabBody}`;
  }

  function renderResultsTab(filtered, pageRows, startIdx, totalPages, counts) {
    const fCount = activeFilterCount();
    const moreFiltersHtml = FR_STATE.showMoreFilters ? `
      <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(150px, 1fr)); gap:8px; padding:12px; background:var(--bg); border:1px solid var(--border); border-radius:8px; margin-bottom:12px;">
        ${['user', 'session', 'screen', 'field', 'event', 'httpMethod', 'statusCode', 'tenant'].map(k => {
          const vals = uniqueVals(k === 'statusCode' ? 'responseCode' : k);
          return `
            <select onchange="frSetFilter('${k}', this.value)" style="background:var(--card-bg); color:var(--text-normal); border:1px solid var(--border); border-radius:6px; padding:6px 8px; font-size:12px;">
              <option value="">All ${k}</option>
              ${vals.map(v => `<option value="${esc(v)}" ${FR_STATE.filters[k] === v ? 'selected' : ''}>${esc(v)}</option>`).join('')}
            </select>
          `;
        }).join('')}
      </div>
    ` : '';

    const colMenuHtml = FR_STATE.showColumnsMenu ? `
      <div style="position:absolute; right:0; top:110%; z-index:400; background:var(--card-bg); border:1px solid var(--border); border-radius:8px; padding:10px; min-width:210px; max-height:300px; overflow-y:auto; box-shadow:0 12px 28px rgba(0,0,0,0.45);">
        <div style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase; margin-bottom:6px;">Toggle Columns</div>
        ${ALL_COLUMNS.map(c => `
          <label style="display:flex; align-items:center; gap:8px; padding:4px 2px; font-size:12px; color:var(--text-dark); cursor:pointer;">
            <input type="checkbox" ${FR_STATE.visibleCols[c.key] ? 'checked' : ''} onchange="frToggleCol('${c.key}')"> ${esc(c.label)}
          </label>
        `).join('')}
      </div>
    ` : '';

    const vis = FR_STATE.visibleCols;

    return `
      <div class="card" style="padding:14px;">
        <div class="lri-toolbar" style="margin-bottom:10px;">
          <input type="text" value="${esc(FR_STATE.search)}" oninput="frSetSearch(this.value)" placeholder="Search Flexi methods, scripts, API calls, error text, scanned values...">
          <button class="fr-focus-btn ${FR_STATE.flexiFocus ? 'is-active' : ''}" onclick="frToggleFocus()">
            ${FR_STATE.flexiFocus ? '🎯 Flexi Focus: ON' : 'Flexi Focus: OFF'}
          </button>
          <button onclick="frToggleOnlyFailures()" style="border-color:${FR_STATE.onlyFailures ? 'var(--error)' : 'var(--border)'}; color:${FR_STATE.onlyFailures ? '#F87171' : 'var(--text-normal)'};">
            ${FR_STATE.onlyFailures ? '🔴 Only Failures: ON' : 'Only Failures'}
          </button>
          <button onclick="frJumpOrder('newest')" title="Jump to latest entries">⬆️ Jump to Latest</button>
          <button onclick="frJumpOrder('oldest')" title="Jump to oldest entries">⬇️ Jump to Oldest</button>
          <button onclick="frToggleMoreFilters()">More Filters ${FR_STATE.showMoreFilters ? '▲' : '▼'}</button>
          ${fCount > 0 ? `<button onclick="frClearFilters()" style="color:#F87171; border-color:rgba(220,38,38,0.4);">Clear (${fCount})</button>` : ''}
        </div>

        <div class="lri-filter-row" style="padding-top:0;">
          <button class="lri-filter-chip ${FR_STATE.systemFilter === 'ALL' ? 'is-active' : ''}" onclick="frSetSystem('ALL')">All Systems</button>
          <button class="lri-filter-chip ${FR_STATE.systemFilter === 'SCM' ? 'is-active' : ''}" onclick="frSetSystem('SCM')">SCM Cloud <b>${counts.scmCount}</b></button>
          <button class="lri-filter-chip ${FR_STATE.systemFilter === 'WMS' ? 'is-active' : ''}" onclick="frSetSystem('WMS')">WMS Cloud <b>${counts.wmsCount}</b></button>
          <span style="color:var(--border);">|</span>
          <button class="lri-filter-chip ${FR_STATE.focusFilter === 'ALL' ? 'is-active' : ''}" onclick="frSetFocusType('ALL')">All Types</button>
          <button class="lri-filter-chip ${FR_STATE.focusFilter === 'METHOD' ? 'is-active' : ''}" onclick="frSetFocusType('METHOD')">Flexi Methods <b>${counts.methodCount}</b></button>
          <button class="lri-filter-chip ${FR_STATE.focusFilter === 'SCRIPT' ? 'is-active' : ''}" onclick="frSetFocusType('SCRIPT')">Scripts <b>${counts.scriptCount}</b></button>
          <button class="lri-filter-chip ${FR_STATE.focusFilter === 'API' ? 'is-active' : ''}" onclick="frSetFocusType('API')">API Calls <b>${counts.apiCount}</b></button>
          <button class="lri-filter-chip ${FR_STATE.focusFilter === 'ERROR' ? 'is-active' : ''}" onclick="frSetFocusType('ERROR')">Errors <b>${counts.errorFocusCount}</b></button>
          <button class="lri-filter-chip ${FR_STATE.focusFilter === 'SCAN/INPUT' ? 'is-active' : ''}" onclick="frSetFocusType('SCAN/INPUT')">User Scans <b>${counts.scanCount}</b></button>
        </div>

        ${moreFiltersHtml}

        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px; font-size:12px;">
          <div style="display:flex; align-items:center; gap:8px;">
            <strong style="color:var(--text-dark);">Results ${filtered.length.toLocaleString()} matching</strong>
            ${FR_STATE.flexiFocus ? `<span style="background:rgba(59,130,246,0.14); color:#60A5FA; padding:2px 8px; border-radius:12px; font-size:11px;">🎯 Flexi Focus Active (Platform Logs Hidden)</span>` : ''}
          </div>
          <div style="display:flex; align-items:center; gap:8px;">
            <div style="position:relative;">
              <button class="theme-toggle" onclick="frToggleColumnsMenu()">☷ Columns</button>
              ${colMenuHtml}
            </div>
            <label style="color:var(--text-muted);">Per page:
              <select onchange="frSetPerPage(this.value)" style="background:var(--bg); color:var(--text-dark); border:1px solid var(--border); border-radius:6px; padding:4px 6px;">
                ${[25, 50, 100, 200].map(n => `<option value="${n}" ${FR_STATE.perPage === n ? 'selected' : ''}>${n}</option>`).join('')}
              </select>
            </label>
          </div>
        </div>

        <div class="lri-table-wrap">
          <table class="lri-table">
            <thead>
              <tr>
                <th>#</th>
                ${vis.lineRange ? '<th>Line</th>' : ''}
                ${vis.system ? '<th>System</th>' : ''}
                ${vis.focusType ? '<th>Focus / Type</th>' : ''}
                ${vis.shortTime ? '<th>Time</th>' : ''}
                ${vis.status ? '<th>Status</th>' : ''}
                ${vis.user ? '<th>User</th>' : ''}
                ${vis.session ? '<th>Session</th>' : ''}
                ${vis.screen ? '<th>Screen</th>' : ''}
                ${vis.field ? '<th>Field</th>' : ''}
                ${vis.eventDisplay ? '<th>Event / Flexi Method</th>' : ''}
                ${vis.scannedValue ? '<th>Scanned Value</th>' : ''}
                ${vis.apiName ? '<th>API Call</th>' : ''}
                ${vis.responseCode ? '<th>Code</th>' : ''}
                ${vis.missingValue ? '<th>Missing Value</th>' : ''}
                ${vis.rootCause ? '<th>Diagnostic &amp; Root Cause</th>' : ''}
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${pageRows.length === 0 ? `<tr><td colspan="17" style="text-align:center; padding:24px; color:var(--text-muted);">No matching log entries.</td></tr>` : pageRows.map((e, idx) => `
                <tr class="lri-result-row" onclick="frOpenEntryModal(${e.id})" style="${e.status === 'FAIL' ? 'background:rgba(127,29,29,0.22);' : ''}">
                  <td>${startIdx + idx + 1}</td>
                  ${vis.lineRange ? `<td style="font-family:'Fira Code',monospace; font-size:11px; color:var(--text-dark); white-space:nowrap;">${esc(e.lineRange)}</td>` : ''}
                  ${vis.system ? `<td><span style="background:rgba(16,185,129,0.16); color:#34D399; padding:2px 6px; border-radius:4px; font-size:10.5px; font-weight:700;">${esc(e.system)}</span></td>` : ''}
                  ${vis.focusType ? `<td><span style="padding:2px 7px; border-radius:4px; font-size:10.5px; font-weight:700; white-space:nowrap; ${focusBadgeStyle(e.focusType)}">${esc(e.focusType)}</span></td>` : ''}
                  ${vis.shortTime ? `<td style="font-size:11px; color:var(--text-muted); font-family:'Fira Code',monospace; white-space:nowrap;">${esc(e.shortTime)}</td>` : ''}
                  ${vis.status ? `<td><span style="padding:2px 8px; border-radius:12px; font-size:10.5px; font-weight:700; white-space:nowrap; ${e.status === 'FAIL' ? 'background:rgba(220,38,38,0.22); color:#FCA5A5;' : e.status === 'WARN' ? 'background:rgba(245,158,11,0.2); color:#FCD34D;' : 'background:rgba(16,185,129,0.18); color:#6EE7B7;'}">${e.status === 'FAIL' ? '● FAIL' : esc(e.status)}</span></td>` : ''}
                  ${vis.user ? `<td onclick="event.stopPropagation(); frSetFilter('user', '${esc(e.user)}')" style="font-size:11px; color:#60A5FA; max-width:130px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(fmtText(e.user))}">${esc(fmtText(e.user || '—'))}</td>` : ''}
                  ${vis.session ? `<td onclick="event.stopPropagation(); frSetFilter('session', '${esc(e.session)}')" style="font-size:11px; font-family:'Fira Code',monospace; color:var(--text-normal);">${e.session ? '#' + esc(e.session) : '—'}</td>` : ''}
                  ${vis.screen ? `<td style="font-size:11.5px; font-weight:600; color:var(--text-dark);">${esc(e.screen || 'null')}</td>` : ''}
                  ${vis.field ? `<td style="font-size:11.5px; color:var(--text-normal);">${esc(e.field || '—')}</td>` : ''}
                  ${vis.eventDisplay ? `<td style="font-size:11px; font-family:'Fira Code',monospace;"><span class="fr-method-pill" title="${esc(e.eventDisplay || e.apiName || e.event || '')}">${esc(e.eventDisplay || e.apiName || e.event || '—')}</span></td>` : ''}
                  ${vis.scannedValue ? `<td style="font-size:11px; font-family:'Fira Code',monospace;">${esc(fmtText(e.scannedValue || '—'))}</td>` : ''}
                  ${vis.apiName ? `<td style="font-size:11px; font-family:'Fira Code',monospace;">${esc(e.apiName || e.api || '—')}</td>` : ''}
                  ${vis.responseCode ? `<td style="font-size:11px; font-weight:700; color:${e.responseCode >= 400 ? '#F87171' : '#34D399'};">${e.responseCode || '—'}</td>` : ''}
                  ${vis.missingValue ? `<td style="font-size:11px; color:#FBBF24;">${esc(e.missingValue || '—')}</td>` : ''}
                  ${vis.rootCause ? `<td style="font-size:11px; min-width:130px; max-width:210px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(fmtText(e.rootCause || ''))}">${esc(fmtText(e.rootCause || '—'))}</td>` : ''}
                  <td><button class="prop-script-btn" onclick="event.stopPropagation(); frOpenEntryModal(${e.id});" title="View details">👁️</button></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>

        <div class="lri-pagination">
          <span>Page ${FR_STATE.page} of ${totalPages}</span>
          <button onclick="frSetPage(1)">« First</button>
          <button onclick="frSetPage(${Math.max(1, FR_STATE.page - 1)})">‹ Prev</button>
          <button onclick="frSetPage(${Math.min(totalPages, FR_STATE.page + 1)})">Next ›</button>
          <button onclick="frSetPage(${totalPages})">Last »</button>
        </div>
      </div>
    `;
  }

  function renderTimelineTab(sessions) {
    const activeSess = FR_STATE.timelineSession || sessions[0] || '';
    const sessionMeta = sessions.map(s => {
      const sEntries = FR_STATE.entries.filter(e => e.session === s);
      const user = (sEntries.find(e => e.user) || {}).user || 'Unknown';
      const hasFail = sEntries.some(e => e.status === 'FAIL');
      return { id: s, user: fmtText(user), count: sEntries.length, hasFail };
    });

    let steps = FR_STATE.entries.filter(e => !activeSess || e.session === activeSess);
    if (FR_STATE.flexiFocus) steps = steps.filter(e => e.focusType !== 'PLATFORM');
    if (FR_STATE.timelineNewestFirst) steps = steps.slice().reverse();

    return `
      <div class="card" style="padding:16px;">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:14px;">
          <div>
            <strong style="color:var(--text-dark);">Session Execution Timeline</strong>
            <div style="font-size:12px; color:var(--text-muted);">Trace user interactions, field events, API calls, and failure points step-by-step</div>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <select onchange="frSetTimelineSession(this.value)" style="background:var(--bg); color:var(--text-dark); border:1px solid var(--border); border-radius:6px; padding:6px 10px; font-size:12px;">
              <option value="">All Sessions</option>
              ${sessionMeta.map(m => `<option value="${esc(m.id)}" ${activeSess === m.id ? 'selected' : ''}>Session ${esc(m.id)} (${esc(m.user)}) - ${m.count} steps ${m.hasFail ? '⚠️ [FAILED]' : ''}</option>`).join('')}
            </select>
            <button class="theme-toggle" onclick="frToggleTimelineSort()">${FR_STATE.timelineNewestFirst ? '⬇️ Latest Step First (See Failure First)' : '⬆️ Chronological (Replay User Steps)'}</button>
          </div>
        </div>
        <ul class="lri-timeline" style="max-height:520px; overflow-y:auto;">
          ${steps.slice(0, 150).map((s, i) => `
            <li onclick="frOpenEntryModal(${s.id})" style="cursor:pointer; border-left:3px solid ${s.status === 'FAIL' ? '#EF4444' : s.status === 'WARN' ? '#F59E0B' : '#3B82F6'};">
              <div style="display:flex; justify-content:space-between; font-size:11px; color:var(--text-muted);">
                <span><strong>Step #${i + 1}</strong> &bull; ${esc(s.lineRange)} &bull; Seq: ${esc(s.seq || '-')}</span>
                <time>${esc(s.shortTime)}</time>
              </div>
              <p style="font-size:12.5px; color:var(--text-dark); margin:4px 0;">
                [${esc(s.screen || 'Screen')}] <strong>${esc(s.field || s.focusType)}</strong> &rarr; <code>${esc(s.eventDisplay || s.event || '')}</code>
              </p>
              <small style="color:${s.status === 'FAIL' ? '#F87171' : 'var(--text-muted)'};">${esc(fmtText(s.rootCause || s.message.slice(0, 140)))}</small>
            </li>
          `).join('')}
        </ul>
      </div>
    `;
  }

  function renderPerfTab() {
    let txns = FR_STATE.transactions.slice();
    const screens = Array.from(new Set(txns.map(t => t.screen))).sort();

    if (FR_STATE.perfSystem !== 'ALL') txns = txns.filter(t => t.system === FR_STATE.perfSystem);
    if (FR_STATE.perfScreen) txns = txns.filter(t => t.screen === FR_STATE.perfScreen);
    if (FR_STATE.perfSearch.trim()) {
      const q = FR_STATE.perfSearch.toLowerCase().trim();
      txns = txns.filter(t =>
        (t.screen || '').toLowerCase().includes(q) ||
        (t.user || '').toLowerCase().includes(q) ||
        (t.slowestLabel || '').toLowerCase().includes(q)
      );
    }

    if (FR_STATE.perfSort === 'slowest') txns.sort((a, b) => b.totalMs - a.totalMs);
    else if (FR_STATE.perfSort === 'fastest') txns.sort((a, b) => a.totalMs - b.totalMs);
    else if (FR_STATE.perfSort === 'newest') txns.reverse();

    const avgTxnMs = txns.length ? Math.round(txns.reduce((a, b) => a + b.totalMs, 0) / txns.length) : 0;
    const peakTxnMs = txns.reduce((m, b) => Math.max(m, b.totalMs), 0);
    const totalEvents = txns.reduce((a, b) => a + b.events.length, 0);
    const evDurs = FR_STATE.entries.filter(e => e.durationMs > 0);
    const avgEvMs = evDurs.length ? Math.round(evDurs.reduce((a, b) => a + b.durationMs, 0) / evDurs.length) : 0;

    const totalPages = Math.max(1, Math.ceil(txns.length / FR_STATE.perfPerPage));
    if (FR_STATE.perfPage > totalPages) FR_STATE.perfPage = totalPages;
    const start = (FR_STATE.perfPage - 1) * FR_STATE.perfPerPage;
    const pageTxns = txns.slice(start, start + FR_STATE.perfPerPage);

    return `
      <div class="card" style="padding:14px; margin-bottom:14px;">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
          <div>
            <strong style="font-size:14px; color:var(--text-dark);">⚡ Screen &amp; Event Performance Check — ${txns.length} Screen Transactions</strong>
            <div style="font-size:12px; color:var(--text-muted);">Tracks User Hold Time, RF Terminal Host Latency, Web Service API Calls, Script Execution &amp; 1:1 Notepad++ Line Ranges</div>
          </div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button class="theme-toggle" onclick="frExportPerfSummaryCsv()">⬇️ Summary (CSV)</button>
            <button class="theme-toggle" onclick="frExportPerfDetailsCsv()">⬇️ Details (CSV)</button>
            <button class="theme-toggle" onclick="frPrintPdf()">📑 Export as PDF</button>
          </div>
        </div>
      </div>

      <div class="stat-grid" style="margin-bottom:14px;">
        <div class="stat-card"><div class="stat-card-label">Total Transactions</div><div class="stat-card-value">${txns.length}</div><div class="stat-card-sub">Across ${screens.length} screens</div></div>
        <div class="stat-card"><div class="stat-card-label">Average Screen Time</div><div class="stat-card-value" style="color:var(--primary);">${avgTxnMs} ms</div><div class="stat-card-sub">Open to exit</div></div>
        <div class="stat-card"><div class="stat-card-label">Peak Transaction</div><div class="stat-card-value" style="color:var(--error);">${peakTxnMs} ms</div><div class="stat-card-sub">Max lifecycle time</div></div>
        <div class="stat-card"><div class="stat-card-label">Events &amp; Actions</div><div class="stat-card-value">${totalEvents}</div><div class="stat-card-sub">Scans, APIs &amp; scripts</div></div>
        <div class="stat-card"><div class="stat-card-label">Avg Event Latency</div><div class="stat-card-value" style="color:var(--warning);">${avgEvMs} ms</div><div class="stat-card-sub">API / script speed</div></div>
      </div>

      <div class="card" style="padding:14px;">
        <div class="lri-toolbar" style="margin-bottom:10px;">
          <input type="text" value="${esc(FR_STATE.perfSearch)}" oninput="frSetPerfSearch(this.value)" placeholder="Search by Screen Name, User, or Delay Reason...">
          <select onchange="frSetPerfScreen(this.value)" style="background:var(--bg); color:var(--text-dark); border:1px solid var(--border); border-radius:6px; padding:6px 8px; font-size:12px;">
            <option value="">All Screens</option>
            ${screens.map(s => `<option value="${esc(s)}" ${FR_STATE.perfScreen === s ? 'selected' : ''}>${esc(s)}</option>`).join('')}
          </select>
          <select onchange="frSetPerfSort(this.value)" style="background:var(--bg); color:var(--text-dark); border:1px solid var(--border); border-radius:6px; padding:6px 8px; font-size:12px;">
            <option value="slowest" ${FR_STATE.perfSort === 'slowest' ? 'selected' : ''}>Slowest First</option>
            <option value="fastest" ${FR_STATE.perfSort === 'fastest' ? 'selected' : ''}>Fastest First</option>
            <option value="newest" ${FR_STATE.perfSort === 'newest' ? 'selected' : ''}>Newest First</option>
            <option value="oldest" ${FR_STATE.perfSort === 'oldest' ? 'selected' : ''}>Oldest First</option>
          </select>
        </div>

        <div class="lri-filter-row" style="padding-top:0;">
          ${['ALL', 'SCM', 'WMS'].map(sys => `
            <button class="lri-filter-chip ${FR_STATE.perfSystem === sys ? 'is-active' : ''}" onclick="frSetPerfSystem('${sys}')">${sys === 'ALL' ? 'All Systems' : sys + ' Cloud'}</button>
          `).join('')}
        </div>

        <div class="lri-table-wrap">
          <table class="lri-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Screen Name</th>
                <th>System</th>
                <th>User &amp; Session</th>
                <th>Notepad++ Lines</th>
                <th>Start Time</th>
                <th>End Time</th>
                <th>Total Duration</th>
                <th>Steps</th>
                <th>Slowest Step &amp; Delay Cause</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              ${pageTxns.length === 0 ? `<tr><td colspan="12" style="text-align:center; padding:24px; color:var(--text-muted);">No transactions found.</td></tr>` : pageTxns.map((t, i) => {
                const isExpanded = FR_STATE.perfExpandedTxnId === t.id;
                let subSteps = t.stepTimings || [];
                if (FR_STATE.perfDetailFilter === 'SLOW') subSteps = subSteps.filter(s => s.stepMs > 1000);
                else if (FR_STATE.perfDetailFilter === 'HOLD') subSteps = subSteps.filter(s => s.cause === 'User Hold');
                else if (FR_STATE.perfDetailFilter === 'API') subSteps = subSteps.filter(s => s.entry.focusType === 'API');
                else if (FR_STATE.perfDetailFilter === 'SCRIPT') subSteps = subSteps.filter(s => s.entry.focusType === 'SCRIPT');

                return `
                  <tr class="lri-result-row">
                    <td>${start + i + 1}</td>
                    <td style="font-weight:600; color:var(--text-dark); white-space:nowrap;">${esc(t.screen)}</td>
                    <td><span style="background:rgba(16,185,129,0.16); color:#34D399; padding:2px 6px; border-radius:4px; font-size:10.5px; font-weight:700;">${esc(t.system)}</span></td>
                    <td style="font-size:11px; white-space:nowrap;">${esc(fmtText(t.user || '—'))} #${esc(t.session || '—')}</td>
                    <td style="font-family:'Fira Code',monospace; font-size:11px; white-space:nowrap;">L${t.lineStart} &rarr; L${t.lineEnd}</td>
                    <td style="font-size:11px; white-space:nowrap;">${esc(t.startTime)}</td>
                    <td style="font-size:11px; white-space:nowrap;">${esc(t.endTime)}</td>
                    <td style="font-weight:700; white-space:nowrap; color:${t.totalMs > 3000 ? '#F87171' : '#34D399'};">${t.totalMs} ms</td>
                    <td style="white-space:nowrap;">${t.events.length} events</td>
                    <td style="font-size:11px; color:var(--warning); white-space:nowrap;">${esc(t.slowestLabel)}</td>
                    <td style="white-space:nowrap;"><span style="font-weight:700; color:${t.status === 'Failed' ? '#F87171' : '#34D399'};">${esc(t.status)}</span></td>
                    <td style="white-space:nowrap;"><button class="prop-script-btn" style="white-space:nowrap;" onclick="frTogglePerfTxn(${t.id})">${isExpanded ? 'Hide' : 'Details'}</button></td>
                  </tr>
                  ${isExpanded ? `
                    <tr>
                      <td colspan="12" style="background:var(--bg); padding:14px;">
                        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
                          <strong style="color:var(--primary); font-size:12.5px;">Detailed Event Timings — ${esc(t.screen)}</strong>
                          <div style="display:flex; gap:6px; flex-wrap:wrap;">
                            ${['ALL', 'SLOW', 'HOLD', 'API', 'SCRIPT'].map(df => `
                              <button class="lri-filter-chip ${FR_STATE.perfDetailFilter === df ? 'is-active' : ''}" onclick="frSetPerfDetailFilter('${df}')">${df === 'ALL' ? 'All Events' : df === 'SLOW' ? 'Slow (>1000ms)' : df}</button>
                            `).join('')}
                          </div>
                        </div>
                        <table class="lri-table" style="font-size:11.5px;">
                          <thead><tr><th>Step</th><th>Line</th><th>Time</th><th>Field / Target</th><th>Action</th><th>Scanned Value</th><th>Time Taken</th><th>Why Slow? / Diagnostics</th><th>View</th></tr></thead>
                          <tbody>
                            ${subSteps.map(s => `
                              <tr class="lri-result-row" onclick="frOpenEntryModal(${s.entry.id})">
                                <td>#${s.stepNo}</td>
                                <td style="font-family:'Fira Code',monospace;">${esc(s.entry.lineRange)}</td>
                                <td>${esc(s.entry.shortTime)}</td>
                                <td style="color:var(--primary);">${esc(s.entry.field || '—')}</td>
                                <td>${esc(s.entry.eventDisplay || s.entry.focusType)}</td>
                                <td>${esc(fmtText(s.entry.scannedValue || '—'))}</td>
                                <td style="font-weight:700; color:${s.stepMs > 1000 ? '#F87171' : '#34D399'};">${s.stepMs} ms</td>
                                <td>${esc(s.cause)}</td>
                                <td><button class="prop-script-btn" onclick="event.stopPropagation(); frOpenEntryModal(${s.entry.id});">👁️</button></td>
                              </tr>
                            `).join('')}
                          </tbody>
                        </table>
                      </td>
                    </tr>
                  ` : ''}
                `;
              }).join('')}
            </tbody>
          </table>
        </div>

        <div class="lri-pagination">
          <span>Page ${FR_STATE.perfPage} of ${totalPages}</span>
          <button onclick="frSetPerfPage(1)">« First</button>
          <button onclick="frSetPerfPage(${Math.max(1, FR_STATE.perfPage - 1)})">‹ Prev</button>
          <button onclick="frSetPerfPage(${Math.min(totalPages, FR_STATE.perfPage + 1)})">Next ›</button>
          <button onclick="frSetPerfPage(${totalPages})">Last »</button>
        </div>
      </div>
    `;
  }

  // Modal: Entry Details with context-sensitive tabs
  root.frOpenEntryModal = function (id, tab) {
    const entry = FR_STATE.entries.find(e => e.id === id);
    if (!entry) return;
    FR_STATE.entryModalTab = tab || (entry.status === 'FAIL' ? 'stack' : entry.focusType === 'API' ? 'api' : entry.focusType === 'SCRIPT' ? 'script' : 'overview');

    let modal = document.getElementById('fr-entry-modal');
    if (!modal) {
      modal = document.createElement('div');
      modal.id = 'fr-entry-modal';
      modal.className = 'lri-detail-backdrop';
      document.body.appendChild(modal);
    }
    modal.style.display = 'flex';
    const curIdx = FR_STATE.entries.findIndex(e => e.id === id);
    const prevId = curIdx > 0 ? FR_STATE.entries[curIdx - 1].id : null;
    const nextId = curIdx < FR_STATE.entries.length - 1 ? FR_STATE.entries[curIdx + 1].id : null;

    let tabContent = '';
    if (FR_STATE.entryModalTab === 'overview') {
      tabContent = `
        <div class="lri-detail-card">
          <h4>Screen &amp; Field Context</h4>
          <dl>
            <dt>Screen / Page</dt><dd>${esc(entry.screen || '—')}</dd>
            <dt>Field / Component</dt><dd>${esc(entry.field || '—')}</dd>
            <dt>Event / Flexi Method</dt><dd>${esc(entry.eventDisplay || entry.event || '—')}</dd>
            <dt>Scanned / Input Value</dt><dd>${esc(fmtText(entry.scannedValue || '—'))}</dd>
            <dt>Username &amp; Session</dt><dd>${esc(fmtText(entry.user || '—'))} (#${esc(entry.session || '—')})</dd>
            <dt>Thread / Sequence</dt><dd>${esc(entry.thread || '—')} / seq ${esc(entry.seq || '—')}</dd>
          </dl>
        </div>`;
    } else if (FR_STATE.entryModalTab === 'api') {
      tabContent = `
        <div class="lri-detail-card">
          <h4>REST WebService Call</h4>
          <dl>
            <dt>API Name</dt><dd>${esc(entry.apiName || '—')}</dd>
            <dt>HTTP Method &amp; URL</dt><dd>${esc(entry.httpMethod || 'GET')} ${esc(entry.api || '—')}</dd>
            <dt>Status &amp; Duration</dt><dd>HTTP ${esc(entry.responseCode || '—')} &bull; ${entry.durationMs || 0} ms</dd>
          </dl>
          <h4>Response Body</h4>
          <pre>${esc(fmtText(entry.responseBody || entry.rawLines.join('\n')))}</pre>
        </div>`;
    } else if (FR_STATE.entryModalTab === 'script') {
      tabContent = `
        <div class="lri-detail-card">
          <h4>BeanShell / Java Screen Event Script (${esc(entry.event || '')})</h4>
          <pre>${esc(entry.scriptCode || entry.rawLines.join('\n'))}</pre>
        </div>`;
    } else if (FR_STATE.entryModalTab === 'stack') {
      tabContent = `
        <div class="lri-detail-card">
          <h4>Exception &amp; Error Trace</h4>
          <pre>${esc(fmtText(entry.rawLines.join('\n')))}</pre>
        </div>`;
    } else {
      tabContent = `
        <div class="lri-detail-card">
          <h4>Raw Log Lines (${entry.rawLines.length})</h4>
          <pre>${esc(fmtText(entry.rawLines.join('\n')))}</pre>
        </div>`;
    }

    modal.innerHTML = `
      <div class="lri-detail-modal">
        <header>
          <div>
            <small>${esc(entry.system)} &bull; ${esc(entry.lineRange)} &bull; ${esc(entry.time)} &bull; Entry #${curIdx + 1} of ${FR_STATE.entries.length}</small>
            <h3>${esc(entry.status)} &mdash; ${esc(entry.focusType)} (${esc(entry.field || entry.screen || 'Entry')})</h3>
          </div>
          <div style="display:flex; gap:8px; align-items:center;">
            ${prevId ? `<button style="font-size:13px; padding:6px 10px; border:1px solid #334155; border-radius:6px;" onclick="frOpenEntryModal(${prevId})">&lsaquo; Prev</button>` : ''}
            ${nextId ? `<button style="font-size:13px; padding:6px 10px; border:1px solid #334155; border-radius:6px;" onclick="frOpenEntryModal(${nextId})">Next &rsaquo;</button>` : ''}
            <button onclick="document.getElementById('fr-entry-modal').style.display='none'">&times;</button>
          </div>
        </header>
        ${entry.rootCause ? `<div class="lri-detail-summary"><strong>Root Cause:</strong> ${esc(entry.rootCause)}<br><strong>Suggested Fix:</strong> ${esc(entry.suggestedFix)}</div>` : ''}
        <nav>
          <button class="${FR_STATE.entryModalTab === 'overview' ? 'is-active' : ''}" onclick="frOpenEntryModal(${id}, 'overview')">Overview &amp; Context</button>
          ${entry.focusType === 'API' || entry.api ? `<button class="${FR_STATE.entryModalTab === 'api' ? 'is-active' : ''}" onclick="frOpenEntryModal(${id}, 'api')">API Details</button>` : ''}
          ${entry.focusType === 'SCRIPT' || entry.scriptCode ? `<button class="${FR_STATE.entryModalTab === 'script' ? 'is-active' : ''}" onclick="frOpenEntryModal(${id}, 'script')">Script Code</button>` : ''}
          ${entry.status === 'FAIL' ? `<button class="${FR_STATE.entryModalTab === 'stack' ? 'is-active' : ''}" onclick="frOpenEntryModal(${id}, 'stack')">Stack Trace / Error</button>` : ''}
          <button class="${FR_STATE.entryModalTab === 'raw' ? 'is-active' : ''}" onclick="frOpenEntryModal(${id}, 'raw')">Raw Log Lines (${entry.rawLines.length})</button>
        </nav>
        <div class="lri-detail-content">${tabContent}</div>
      </div>
    `;
  };

  // Modal: Full RCA Report Generator with 3 textareas + Issue Selector Table
  root.frOpenRcaModal = function (preserveSelection) {
    const issues = FR_STATE.entries.filter(e => e.status === 'FAIL' || e.rootCause).slice(0, 100);
    if (!preserveSelection) {
      FR_STATE.rcaSelectedIds = new Set(issues.slice(0, 10).map(i => i.id));
    }
    const selCount = FR_STATE.rcaSelectedIds.size;
    const users = Array.from(new Set(issues.map(i => fmtText(i.user)).filter(Boolean))).join(', ') || 'N/A';
    const files = FR_STATE.files.map(f => f.name).join(', ');
    const dateRange = issues.length ? `${issues[0].shortTime} -> ${issues[issues.length - 1].shortTime}` : 'N/A';

    let modal = document.getElementById('fr-rca-modal');
    if (!modal) {
      modal = document.createElement('div');
      modal.id = 'fr-rca-modal';
      modal.className = 'lri-detail-backdrop';
      document.body.appendChild(modal);
    }
    modal.style.display = 'flex';
    modal.innerHTML = `
      <div class="lri-detail-modal">
        <header>
          <div>
            <small>Root Cause Analysis (RCA) Report Generator &bull; Scoped to ${issues.length} Issue(s)</small>
            <h3>Flexi Incident RCA Report</h3>
          </div>
          <button onclick="document.getElementById('fr-rca-modal').style.display='none'">&times;</button>
        </header>
        <div class="lri-detail-summary" style="display:flex; gap:16px; flex-wrap:wrap; font-size:12px;">
          <span><strong>Issues Selected:</strong> ${selCount} / ${issues.length}</span>
          <span><strong>Date Range:</strong> ${esc(dateRange)}</span>
          <span><strong>Impacted Users:</strong> ${esc(users)}</span>
          <span><strong>Source Files:</strong> ${esc(files)}</span>
        </div>
        <div class="lri-detail-content">
          <div class="lri-detail-card" style="display:flex; flex-direction:column; gap:12px;">
            <label style="font-size:12px; color:#94A3B8;">1. Root Cause Summary</label>
            <textarea id="fr-rca-summary" rows="2" style="width:100%; background:#020617; color:#E2E8F0; border:1px solid #334155; border-radius:6px; padding:8px;">Detected ${issues.length} diagnostic issues across ${FR_STATE.files.length} Flexi log file(s). Primary failure: ${(issues[0] && issues[0].rootCause) || 'Runtime error'}.</textarea>

            <label style="font-size:12px; color:#94A3B8;">2. Business &amp; System Impact</label>
            <textarea id="fr-rca-impact" rows="2" style="width:100%; background:#020617; color:#E2E8F0; border:1px solid #334155; border-radius:6px; padding:8px;">Impacted mobile screen transactions for user(s): ${esc(users)}.</textarea>

            <label style="font-size:12px; color:#94A3B8;">3. Recommended Resolution &amp; Action Plan</label>
            <textarea id="fr-rca-fix" rows="2" style="width:100%; background:#020617; color:#E2E8F0; border:1px solid #334155; border-radius:6px; padding:8px;">${(issues[0] && issues[0].suggestedFix) || 'Verify Non_Flexi_Connection_TimeOut in config.properties, add null-guards in BeanShell scripts, and wrap invokeWebService calls in try/catch.'}</textarea>

            <div style="display:flex; justify-content:space-between; align-items:center; margin-top:6px;">
              <label style="font-size:12px; color:#94A3B8;">4. Select Issues to Include in Report (${selCount} selected)</label>
              <div style="display:flex; gap:8px;">
                <button class="lri-filter-chip" onclick="frRcaSelectAll(true)">Select All Issues</button>
                <button class="lri-filter-chip" onclick="frRcaSelectAll(false)">Deselect All</button>
              </div>
            </div>
            <div class="lri-table-wrap" style="max-height:220px;">
              <table class="lri-table">
                <thead><tr><th>✓</th><th>Line</th><th>Time</th><th>Screen / Field</th><th>API / Error</th><th>Root Cause</th></tr></thead>
                <tbody>
                  ${issues.map(iss => `
                    <tr>
                      <td><input type="checkbox" ${FR_STATE.rcaSelectedIds.has(iss.id) ? 'checked' : ''} onchange="frRcaToggleIssue(${iss.id})"></td>
                      <td style="font-family:'Fira Code',monospace;">${esc(iss.lineRange)}</td>
                      <td>${esc(iss.shortTime)}</td>
                      <td>${esc(iss.screen || '—')} / ${esc(iss.field || '—')}</td>
                      <td>${esc(iss.apiName || iss.focusType)}</td>
                      <td>${esc(fmtText(iss.rootCause || iss.message.slice(0, 90)))}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table>
            </div>

            <div style="display:flex; gap:8px; flex-wrap:wrap; margin-top:8px;">
              <button class="paste-submit-btn" ${selCount === 0 ? 'disabled' : ''} style="width:auto; padding:8px 14px;" onclick="window.print()">🖨️ Print / PDF</button>
              <button class="paste-submit-btn" ${selCount === 0 ? 'disabled' : ''} style="width:auto; padding:8px 14px; background:#0284C7;" onclick="frExportRcaExcel()">📊 Excel (.xls)</button>
              <button class="paste-submit-btn" ${selCount === 0 ? 'disabled' : ''} style="width:auto; padding:8px 14px; background:#10B981;" onclick="frDownloadHtmlRca()">⬇️ Download HTML RCA</button>
            </div>
          </div>
        </div>
      </div>
    `;
  };

  root.frRcaToggleIssue = function (id) {
    if (FR_STATE.rcaSelectedIds.has(id)) FR_STATE.rcaSelectedIds.delete(id);
    else FR_STATE.rcaSelectedIds.add(id);
    root.frOpenRcaModal(true);
  };
  root.frRcaSelectAll = function (flag) {
    const issues = FR_STATE.entries.filter(e => e.status === 'FAIL' || e.rootCause).slice(0, 100);
    FR_STATE.rcaSelectedIds = flag ? new Set(issues.map(i => i.id)) : new Set();
    root.frOpenRcaModal(true);
  };

  root.frDownloadHtmlRca = function () {
    const summary = (document.getElementById('fr-rca-summary') || {}).value || '';
    const impact = (document.getElementById('fr-rca-impact') || {}).value || '';
    const fix = (document.getElementById('fr-rca-fix') || {}).value || '';
    const sel = FR_STATE.entries.filter(e => FR_STATE.rcaSelectedIds.has(e.id));
    const rowsHtml = sel.map(s => `<tr><td>${esc(s.lineRange)}</td><td>${esc(s.shortTime)}</td><td>${esc(s.screen)}/${esc(s.field)}</td><td>${esc(s.rootCause || s.message)}</td></tr>`).join('');
    const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Flexi RCA Report</title><style>body{font-family:sans-serif;padding:24px;}table{border-collapse:collapse;width:100%;}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left;}</style></head><body><h1>Intellinum Flexi RCA Report</h1><h3>1. Root Cause Summary</h3><p>${esc(summary)}</p><h3>2. Business &amp; System Impact</h3><p>${esc(impact)}</p><h3>3. Recommended Resolution</h3><p>${esc(fix)}</p><h3>4. Selected Issues (${sel.length})</h3><table><thead><tr><th>Line</th><th>Time</th><th>Screen/Field</th><th>Root Cause</th></tr></thead><tbody>${rowsHtml}</tbody></table></body></html>`;
    downloadBlob(html, 'text/html', 'flexi-rca-report.html');
  };

  root.frExportRcaExcel = function () {
    const sel = FR_STATE.entries.filter(e => FR_STATE.rcaSelectedIds.has(e.id));
    const rows = sel.map(s => `<tr><td>${esc(s.lineRange)}</td><td>${esc(s.shortTime)}</td><td>${esc(s.screen)}</td><td>${esc(s.field)}</td><td>${esc(s.rootCause || s.message)}</td></tr>`).join('');
    const html = `<table><thead><tr><th>Line</th><th>Time</th><th>Screen</th><th>Field</th><th>Root Cause</th></tr></thead><tbody>${rows}</tbody></table>`;
    downloadBlob(html, 'application/vnd.ms-excel', 'flexi-rca-report.xls');
  };

  function downloadBlob(content, type, filename) {
    const blob = new Blob([content], { type });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
  }

  root.frExportCsv = function () {
    FR_STATE.showExportMenu = false;
    const rows = getFilteredEntries();
    const header = ['LineRange', 'System', 'Type', 'Time', 'Status', 'User', 'Session', 'Screen', 'Field', 'Event', 'ScannedValue', 'API', 'Code', 'MissingValue', 'RootCause'];
    const csv = [header.join(',')].concat(
      rows.map(r => [r.lineRange, r.system, r.focusType, r.shortTime, r.status, fmtText(r.user), r.session, r.screen, r.field, r.eventDisplay, fmtText(r.scannedValue), r.apiName, r.responseCode, r.missingValue, r.rootCause]
        .map(v => '"' + String(v || '').replace(/"/g, '""') + '"').join(','))
    ).join('\n');
    downloadBlob(csv, 'text/csv', 'flexi-log-review.csv');
  };

  root.frExportExcel = function () {
    FR_STATE.showExportMenu = false;
    const rows = getFilteredEntries().slice(0, 2000);
    const body = rows.map(r => `<tr><td>${esc(r.lineRange)}</td><td>${esc(r.system)}</td><td>${esc(r.focusType)}</td><td>${esc(r.status)}</td><td>${esc(r.screen)}</td><td>${esc(r.field)}</td><td>${esc(r.eventDisplay)}</td><td>${esc(r.rootCause)}</td></tr>`).join('');
    downloadBlob(`<table><thead><tr><th>Line</th><th>System</th><th>Type</th><th>Status</th><th>Screen</th><th>Field</th><th>Event</th><th>Root Cause</th></tr></thead><tbody>${body}</tbody></table>`, 'application/vnd.ms-excel', 'flexi-log-review.xls');
    renderFlexiReviewer();
  };

  root.frExportPerfSummaryCsv = function () {
    const header = ['Screen', 'System', 'User', 'Session', 'LineStart', 'LineEnd', 'TotalMs', 'Events', 'SlowestStep', 'Status'];
    const csv = [header.join(',')].concat(
      FR_STATE.transactions.map(t => [t.screen, t.system, fmtText(t.user), t.session, t.lineStart, t.lineEnd, t.totalMs, t.events.length, t.slowestLabel, t.status]
        .map(v => '"' + String(v || '').replace(/"/g, '""') + '"').join(','))
    ).join('\n');
    downloadBlob(csv, 'text/csv', 'flexi-perf-summary.csv');
  };

  root.frExportPerfDetailsCsv = function () {
    const header = ['Screen', 'Step', 'LineRange', 'Time', 'Field', 'Action', 'TimeMs', 'DelayCause'];
    const rows = [];
    FR_STATE.transactions.forEach(t => {
      (t.stepTimings || []).forEach(s => {
        rows.push([t.screen, s.stepNo, s.entry.lineRange, s.entry.shortTime, s.entry.field, s.entry.eventDisplay, s.stepMs, s.cause]
          .map(v => '"' + String(v || '').replace(/"/g, '""') + '"').join(','));
      });
    });
    downloadBlob([header.join(',')].concat(rows).join('\n'), 'text/csv', 'flexi-perf-details.csv');
  };

  root.frPrintPdf = function () { FR_STATE.showExportMenu = false; window.print(); };

  root.frLoadSample = async function (kind) {
    FR_STATE.showSampleMenu = false;
    const map = {
      scm: { path: 'sample logs/ASABDELKADER_ALKHORAYEF.COM_038381795001221560_12.log', tail: false },
      pick: { path: 'sample logs/EHSLOGSPICKCONIRM.txt', tail: true },
      error: { path: 'sample logs/flexi-error.38382511', tail: true }
    };
    const spec = map[kind];
    if (!spec) return;
    try {
      if (spec.tail) {
        const res = await fetch('/api/tail?lines=12000&path=' + encodeURIComponent(spec.path));
        if (res.ok) {
          const json = await res.json();
          if (json && json.ok && typeof json.content === 'string') {
            ingestFile(json.filename || spec.path.split('/').pop(), json.content, json.content.length);
            return;
          }
        }
      }
      const res = await fetch(encodeURI(spec.path));
      if (res.ok) {
        let text = await res.text();
        if (text.length > 3 * 1024 * 1024) text = text.slice(0, 3 * 1024 * 1024);
        ingestFile(spec.path.split('/').pop(), text, text.length);
      }
    } catch (err) {
      console.error('Sample load failed:', err);
    }
  };

  // Handlers
  root.frHandleFileInput = function (fileList) {
    Array.from(fileList || []).forEach(file => {
      const reader = new FileReader();
      reader.onload = ev => ingestFile(file.name, ev.target.result, file.size);
      reader.readAsText(file);
    });
  };
  root.frRemoveFile = function (idx) { FR_STATE.files.splice(idx, 1); rebuildEntries(); renderFlexiReviewer(); };
  root.frClearAll = function () { FR_STATE.files = []; FR_STATE.entries = []; FR_STATE.transactions = []; renderFlexiReviewer(); };
  root.frToggleFocus = function () { FR_STATE.flexiFocus = !FR_STATE.flexiFocus; FR_STATE.page = 1; renderFlexiReviewer(); };
  root.frToggleSort = function () { FR_STATE.sortOrder = FR_STATE.sortOrder === 'newest' ? 'oldest' : 'newest'; renderFlexiReviewer(); };
  root.frJumpOrder = function (ord) { FR_STATE.sortOrder = ord; FR_STATE.page = 1; renderFlexiReviewer(); };
  root.frToggleMask = function () { FR_STATE.maskSensitive = !FR_STATE.maskSensitive; renderFlexiReviewer(); };
  root.frToggleSampleMenu = function () { FR_STATE.showSampleMenu = !FR_STATE.showSampleMenu; FR_STATE.showExportMenu = false; renderFlexiReviewer(); };
  root.frToggleExportMenu = function () { FR_STATE.showExportMenu = !FR_STATE.showExportMenu; FR_STATE.showSampleMenu = false; renderFlexiReviewer(); };
  root.frToggleColumnsMenu = function () { FR_STATE.showColumnsMenu = !FR_STATE.showColumnsMenu; renderFlexiReviewer(); };
  root.frToggleCol = function (key) { FR_STATE.visibleCols[key] = !FR_STATE.visibleCols[key]; renderFlexiReviewer(); };
  root.frSwitchTab = function (t) { FR_STATE.activeTab = t; renderFlexiReviewer(); };
  root.frSetSearch = function (v) { FR_STATE.search = v; FR_STATE.page = 1; FR_STATE.activeTab = 'results'; renderFlexiReviewer(); };
  root.frToggleOnlyFailures = function () { FR_STATE.onlyFailures = !FR_STATE.onlyFailures; FR_STATE.page = 1; renderFlexiReviewer(); };
  root.frViewAllFailures = function () { FR_STATE.onlyFailures = true; FR_STATE.activeTab = 'results'; FR_STATE.page = 1; renderFlexiReviewer(); };
  root.frFilterByField = function (fld) { FR_STATE.filters.field = fld; FR_STATE.onlyFailures = true; FR_STATE.activeTab = 'results'; FR_STATE.page = 1; renderFlexiReviewer(); };
  root.frToggleMoreFilters = function () { FR_STATE.showMoreFilters = !FR_STATE.showMoreFilters; renderFlexiReviewer(); };
  root.frSetFilter = function (k, v) { FR_STATE.filters[k] = v; FR_STATE.page = 1; renderFlexiReviewer(); };
  root.frSetSystem = function (s) { FR_STATE.systemFilter = s; FR_STATE.page = 1; renderFlexiReviewer(); };
  root.frSetFocusType = function (ft) { FR_STATE.focusFilter = ft; FR_STATE.page = 1; FR_STATE.activeTab = 'results'; renderFlexiReviewer(); };
  root.frSetPerPage = function (n) { FR_STATE.perPage = parseInt(n, 10) || 50; FR_STATE.page = 1; renderFlexiReviewer(); };
  root.frClearFilters = function () {
    FR_STATE.search = ''; FR_STATE.onlyFailures = false; FR_STATE.systemFilter = 'ALL'; FR_STATE.focusFilter = 'ALL';
    FR_STATE.filters = { user: '', session: '', screen: '', field: '', event: '', httpMethod: '', statusCode: '', tenant: '' };
    FR_STATE.page = 1; renderFlexiReviewer();
  };
  root.frSetPage = function (p) { FR_STATE.page = p; renderFlexiReviewer(); };
  root.frSetTimelineSession = function (s) { FR_STATE.timelineSession = s; renderFlexiReviewer(); };
  root.frToggleTimelineSort = function () { FR_STATE.timelineNewestFirst = !FR_STATE.timelineNewestFirst; renderFlexiReviewer(); };
  root.frSetPerfSearch = function (v) { FR_STATE.perfSearch = v; FR_STATE.perfPage = 1; renderFlexiReviewer(); };
  root.frSetPerfScreen = function (s) { FR_STATE.perfScreen = s; FR_STATE.perfPage = 1; renderFlexiReviewer(); };
  root.frSetPerfSystem = function (s) { FR_STATE.perfSystem = s; FR_STATE.perfPage = 1; renderFlexiReviewer(); };
  root.frSetPerfSort = function (s) { FR_STATE.perfSort = s; FR_STATE.perfPage = 1; renderFlexiReviewer(); };
  root.frSetPerfPage = function (p) { FR_STATE.perfPage = p; renderFlexiReviewer(); };
  root.frTogglePerfTxn = function (id) { FR_STATE.perfExpandedTxnId = FR_STATE.perfExpandedTxnId === id ? null : id; renderFlexiReviewer(); };
  root.frSetPerfDetailFilter = function (f) { FR_STATE.perfDetailFilter = f; renderFlexiReviewer(); };
  root.renderFlexiReviewer = renderFlexiReviewer;

  window.addEventListener('lri:session-ready', (ev) => {
    const sess = ev && ev.detail && ev.detail.session;
    if (sess && Array.isArray(sess.rawLines) && sess.rawLines.length > 0) {
      root.frSyncFromMain(sess.filename || 'active-session.log', sess.rawLines.join('\n'));
    }
  });

  document.addEventListener('DOMContentLoaded', () => {
    renderFlexiReviewer();
    const navBtn = document.getElementById('nav-flexi');
    if (navBtn) navBtn.addEventListener('click', () => renderFlexiReviewer());
  });
})(typeof window !== 'undefined' ? window : globalThis);
