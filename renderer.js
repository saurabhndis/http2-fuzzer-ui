// HTTP/2 Protocol Fuzzer — Renderer
(function () {
  'use strict';

  // DOM elements
  const hostInput = document.getElementById('hostInput');
  const portInput = document.getElementById('portInput');
  const rapidResetCount = document.getElementById('rapidResetCount');
  const continuationCount = document.getElementById('continuationCount');
  const generalFuzzCount = document.getElementById('generalFuzzCount');
  const scenariosList = document.getElementById('scenariosList');
  const selectAllBtn = document.getElementById('selectAllBtn');
  const selectNoneBtn = document.getElementById('selectNoneBtn');
  const runBtn = document.getElementById('runBtn');
  const stopBtn = document.getElementById('stopBtn');
  const progressContainer = document.getElementById('progressContainer');
  const progressBar = document.getElementById('progressBar');
  const progressText = document.getElementById('progressText');
  const resultsBody = document.getElementById('resultsBody');
  const resultsEmpty = document.getElementById('resultsEmpty');
  const exportJsonBtn = document.getElementById('exportJsonBtn');
  const clearResultsBtn = document.getElementById('clearResultsBtn');
  const packetLog = document.getElementById('packetLog');
  const clearLogBtn = document.getElementById('clearLogBtn');
  const summaryBar = document.getElementById('summaryBar');
  const summaryText = document.getElementById('summaryText');
  const statusBadge = document.getElementById('statusBadge');

  // State
  let running = false;
  let results = [];
  let anomalies = [];
  let crashes = [];
  let allScenarios = {};
  let categories = {};
  let unsubUpdate = null;
  let unsubProgress = null;
  let unsubTestCase = null;
  let unsubAnomaly = null;
  let unsubCrash = null;
  let unsubComplete = null;

  // Load scenarios from main process
  async function loadScenarios() {
    const data = await window.electronAPI.listScenarios();
    categories = data.categories;
    allScenarios = data.scenarios;
    renderScenarios();
  }

  function renderScenarios() {
    scenariosList.innerHTML = '';

    for (const [cat, label] of Object.entries(categories)) {
      const items = allScenarios[cat] || [];
      if (items.length === 0) continue;

      const group = document.createElement('div');
      group.className = 'category-group';

      const header = document.createElement('div');
      header.className = 'category-header';
      header.innerHTML = `<span class="arrow">&#9660;</span> ${escapeHtml(cat)}: ${escapeHtml(label)} <span class="count">${items.length}</span>`;

      const itemsDiv = document.createElement('div');
      itemsDiv.className = 'category-items';

      header.addEventListener('click', () => {
        const arrow = header.querySelector('.arrow');
        itemsDiv.classList.toggle('collapsed');
        arrow.classList.toggle('collapsed');
      });

      for (const s of items) {
        const item = document.createElement('label');
        item.className = 'scenario-item';
        item.title = s.description;

        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.checked = true;
        cb.value = s.name;
        cb.dataset.category = s.category;

        const nameSpan = document.createElement('span');
        nameSpan.className = 'name';
        nameSpan.textContent = s.name;

        const sideTag = document.createElement('span');
        sideTag.className = `side-tag ${s.side}`;
        sideTag.textContent = s.tag || s.side;

        item.appendChild(cb);
        item.appendChild(nameSpan);
        item.appendChild(sideTag);
        itemsDiv.appendChild(item);
      }

      group.appendChild(header);
      group.appendChild(itemsDiv);
      scenariosList.appendChild(group);
    }
  }

  function getSelectedScenarios() {
    const checkboxes = scenariosList.querySelectorAll('input[type="checkbox"]:checked');
    return Array.from(checkboxes).map(cb => cb.value);
  }

  function setAllCheckboxes(checked) {
    const checkboxes = scenariosList.querySelectorAll('input[type="checkbox"]');
    checkboxes.forEach(cb => { cb.checked = checked; });
  }

  selectAllBtn.addEventListener('click', () => setAllCheckboxes(true));
  selectNoneBtn.addEventListener('click', () => setAllCheckboxes(false));

  // Look up scenario metadata from loaded data
  function findScenarioMeta(name) {
    for (const items of Object.values(allScenarios)) {
      const found = items.find(s => s.name === name);
      if (found) return found;
    }
    return null;
  }

  // Run
  runBtn.addEventListener('click', async () => {
    if (running) return;

    const scenarioNames = getSelectedScenarios();
    if (scenarioNames.length === 0) {
      addLogEntry('error', 'No scenarios selected');
      return;
    }

    const host = hostInput.value.trim();
    const port = parseInt(portInput.value, 10);

    if (!host) {
      addLogEntry('error', 'Please enter a hostname');
      return;
    }
    if (!port || port < 1 || port > 65535) {
      addLogEntry('error', 'Invalid port number');
      return;
    }

    setRunning(true);
    results = [];
    anomalies = [];
    crashes = [];
    resultsBody.innerHTML = '';
    resultsEmpty.style.display = 'none';
    summaryBar.style.display = 'none';
    progressContainer.style.display = 'flex';
    progressBar.style.width = '0%';
    progressText.textContent = `0 / ${scenarioNames.length}`;

    // Subscribe to events
    unsubUpdate = window.electronAPI.onFuzzingUpdate((message) => {
      handleUpdateMessage(message);
    });

    unsubProgress = window.electronAPI.onFuzzingProgress((message) => {
      handleProgressMessage(message);
    });

    unsubTestCase = window.electronAPI.onFuzzingTestCase((testCase) => {
      handleTestCase(testCase);
    });

    unsubAnomaly = window.electronAPI.onFuzzingAnomaly((anomaly) => {
      handleAnomaly(anomaly);
    });

    unsubCrash = window.electronAPI.onFuzzingCrash((crash) => {
      handleCrash(crash);
    });

    unsubComplete = window.electronAPI.onFuzzingComplete((report) => {
      handleComplete(report);
    });

    try {
      await window.electronAPI.startFuzzing({
        host,
        port,
        scenarioNames,
        rapidResetCount: parseInt(rapidResetCount.value, 10) || 100,
        continuationCount: parseInt(continuationCount.value, 10) || 50,
        generalFuzzCount: parseInt(generalFuzzCount.value, 10) || 50,
      });
    } catch (err) {
      addLogEntry('error', `Fatal: ${err.message || err}`);
    } finally {
      setRunning(false);
      cleanupListeners();
      progressContainer.style.display = 'none';
      showSummary();
    }
  });

  // Stop
  stopBtn.addEventListener('click', async () => {
    if (!running) return;
    await window.electronAPI.stopFuzzing();
    addLogEntry('info', 'Stop requested...');
  });

  // Handle general update messages
  function handleUpdateMessage(message) {
    if (message.startsWith('---') || message.startsWith('===')) {
      addLogEntry('scenario-name', message);
    } else if (message.includes('[CHILD-ERROR]')) {
      addLogEntry('error', message);
    } else if (message.includes('Spawned')) {
      addLogEntry('success', message);
    } else {
      addLogEntry('info', message);
    }
  }

  // Handle progress messages
  function handleProgressMessage(message) {
    addLogEntry('progress', message);
    const match = message.match(/(\d+)\s*\/\s*(\d+)/);
    if (match) {
      const current = parseInt(match[1], 10);
      const total = parseInt(match[2], 10);
      const pct = Math.round((current / total) * 100);
      progressBar.style.width = pct + '%';
      progressText.textContent = `${current} / ${total}`;
    } else {
      progressText.textContent = message.substring(0, 50);
    }
  }

  // Compute verdict: does the actual result match expected?
  function computeVerdict(testCase) {
    if (testCase.outcomeMatchesExpected === true) return { verdict: 'AS EXPECTED', cls: 'expected' };
    if (testCase.outcomeMatchesExpected === false) return { verdict: 'UNEXPECTED', cls: 'unexpected' };
    return { verdict: 'N/A', cls: 'na' };
  }

  // Handle test case results
  function handleTestCase(testCase) {
    results.push(testCase);
    const meta = findScenarioMeta(testCase.name);
    const { verdict, cls: verdictCls } = computeVerdict(testCase);

    const idx = results.length;
    const name = testCase.name || '?';
    const category = testCase.category || (meta ? meta.category : '?');
    const expected = testCase.expectedOutcome || '?';
    const actual = testCase.actualOutcome || '?';
    const details = testCase.details || '';

    const statusLabel = testCase.outcomeMatchesExpected ? 'MATCH' : 'MISMATCH';
    const statusCls = testCase.outcomeMatchesExpected ? 'MATCH' : 'MISMATCH';

    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td class="num">${idx}</td>
      <td>${escapeHtml(name)}</td>
      <td>${escapeHtml(category)}</td>
      <td><span class="status-badge status-${statusCls}">${statusLabel}</span></td>
      <td>${escapeHtml(expected)}</td>
      <td>${escapeHtml(actual)}</td>
      <td><span class="verdict-badge verdict-${verdictCls}" title="${escapeHtml(details)}">${verdict}</span></td>
      <td>${escapeHtml(details)}</td>
    `;
    resultsBody.appendChild(tr);
    tr.scrollIntoView({ block: 'nearest' });
    exportJsonBtn.disabled = false;

    // Log result
    const cls = testCase.outcomeMatchesExpected ? 'pass' : 'fail';
    addLogEntry(`result-line ${cls}`, `Result: ${name} \u2014 ${statusLabel} \u2014 ${actual}`);
  }

  // Handle anomalies
  function handleAnomaly(anomaly) {
    anomalies.push(anomaly);
    addLogEntry('anomaly', `[ANOMALY] ${anomaly.type} in ${anomaly.testName}: ${anomaly.description}`);
  }

  // Handle crashes
  function handleCrash(crash) {
    crashes.push(crash);
    addLogEntry('crash', `[CRASH] ${crash.type} in ${crash.testName}: ${crash.error_message || crash.error}`);
  }

  // Handle completion
  function handleComplete(report) {
    addLogEntry('scenario-name', '--- Fuzzing Campaign Complete ---');
    if (report && report.summary) {
      addLogEntry('info', JSON.stringify(report.summary, null, 2));
    }
  }

  // Log helpers
  function addLogEntry(cls, text) {
    const logEmpty = packetLog.querySelector('.log-empty');
    if (logEmpty) logEmpty.remove();

    const div = document.createElement('div');
    div.className = `log-entry ${cls}`;

    const time = document.createElement('span');
    time.className = 'time';
    time.textContent = new Date().toLocaleTimeString('en-US', { hour12: false, fractionalSecondDigits: 3 });

    div.appendChild(time);
    div.appendChild(document.createTextNode(text));
    packetLog.appendChild(div);
    packetLog.scrollTop = packetLog.scrollHeight;

    while (packetLog.children.length > 500) {
      packetLog.removeChild(packetLog.firstChild);
    }
  }

  // Summary
  function showSummary() {
    if (results.length === 0 && anomalies.length === 0 && crashes.length === 0) return;
    summaryBar.style.display = 'flex';

    const total = results.length;
    const matched = results.filter(r => r.outcomeMatchesExpected).length;
    const mismatched = results.filter(r => !r.outcomeMatchesExpected).length;
    const anomalyCount = anomalies.length;
    const crashCount = crashes.length;

    summaryText.innerHTML = `
      <span class="total">Total: ${total}</span>
      <span class="matched">Matched: ${matched}</span>
      <span class="mismatched">Mismatched: ${mismatched}</span>
      ${anomalyCount > 0 ? `<span style="margin-left:12px">|</span><span class="anomalies">Anomalies: ${anomalyCount}</span>` : ''}
      ${crashCount > 0 ? `<span style="margin-left:12px">|</span><span class="crashes">Crashes: ${crashCount}</span>` : ''}
    `;

    statusBadge.textContent = crashCount > 0 ? 'DONE (CRASHES)' : mismatched > 0 ? 'DONE (MISMATCHES)' : 'DONE';
    statusBadge.className = crashCount > 0 ? 'header-status error' : 'header-status done';
  }

  // UI state
  function setRunning(state) {
    running = state;
    runBtn.disabled = state;
    stopBtn.disabled = !state;
    hostInput.disabled = state;
    portInput.disabled = state;

    if (state) {
      statusBadge.textContent = 'RUNNING';
      statusBadge.className = 'header-status running';
    }
  }

  // Cleanup
  function cleanupListeners() {
    if (unsubUpdate) { unsubUpdate(); unsubUpdate = null; }
    if (unsubProgress) { unsubProgress(); unsubProgress = null; }
    if (unsubTestCase) { unsubTestCase(); unsubTestCase = null; }
    if (unsubAnomaly) { unsubAnomaly(); unsubAnomaly = null; }
    if (unsubCrash) { unsubCrash(); unsubCrash = null; }
    if (unsubComplete) { unsubComplete(); unsubComplete = null; }
  }

  // Export JSON
  exportJsonBtn.addEventListener('click', () => {
    if (results.length === 0) return;
    const exportData = {
      results,
      anomalies,
      crashes,
      summary: {
        total: results.length,
        matched: results.filter(r => r.outcomeMatchesExpected).length,
        mismatched: results.filter(r => !r.outcomeMatchesExpected).length,
        anomalies: anomalies.length,
        crashes: crashes.length,
      },
    };
    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `http2-fuzzer-results-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  // Clear buttons
  clearResultsBtn.addEventListener('click', () => {
    results = [];
    anomalies = [];
    crashes = [];
    resultsBody.innerHTML = '';
    resultsEmpty.style.display = 'block';
    exportJsonBtn.disabled = true;
    summaryBar.style.display = 'none';
    statusBadge.textContent = 'IDLE';
    statusBadge.className = 'header-status';
  });

  clearLogBtn.addEventListener('click', () => {
    packetLog.innerHTML = '<div class="log-empty">Waiting for events...</div>';
  });

  // Utility
  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  // Init
  loadScenarios();
})();
