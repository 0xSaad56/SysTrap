/**
 * SysTrap Studio v3.0 — Frontend Telemetry & Behavioral Tree Controller
 * Adaptive event rendering · Non-Blocking Verdict Strip ·
 * Interactive Multi-Tier D3 v7 Behavioral Attack Tree + Node Inspector
 */

(function () {
  'use strict';

  // ── Utilities ──────────────────────────────────────────────────────────
  function escapeHtml(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    return `${(n / 1024).toFixed(1)} KB`;
  }

  // ── State ──────────────────────────────────────────────────────────────
  let ws = null;
  let websocketPort = 8766;
  let activeRunId = null;
  let lastSequence = 0;
  let presets = [];
  let currentTarget = null;
  let currentTargetDisplay = '';
  let currentHtmlReport = null;
  let isRunning = false;
  let activeTab = 'tab-trace';
  let activeCategory = 'all';
  let activePresetFilter = 'all';
  let activePidFilter = null;
  const currentPace = 'smooth';

  // Target telemetry counters
  let statSyscalls = 0;
  let statEvasions = 0;
  let statPayloads = 0;
  let statThreats = 0;
  let statNetwork = 0;
  let statScore = 0;
  let statLevel = 'CLEAN';
  let activeStages = new Set();

  // Animated displayed counters for smooth counter updates
  const animStats = { syscalls: 0, evasions: 0, payloads: 0, threats: 0, score: 0 };

  // Streaming Pacer Queue
  const streamQueue = [];
  let totalEventsQueued = 0;
  let totalEventsRendered = 0;
  let smoothStartMs = 0;
  const SMOOTH_DURATION_MS = 1400;
  let pacerRafId = null;
  let pendingCompletion = null;

  let prevRegs = {};
  let dumpedPayloads = [];
  let activePayload = null;
  let currentActiveHex = '';

  // Live + Authoritative Behavioral Attack Tree state
  let rootPidObserved = 0;
  const liveDagNodes = new Map(); // pid -> node object
  let authoritativeDag = null;
  let lastLiveDagRenderMs = 0;
  const dagFilters = { threats: true, payloads: true, network: true };
  const collapsedDagKeys = new Set();
  let allBranchesCollapsed = false;
  let selectedDagNodeKey = null;
  let dagZoomBehavior = null;
  let dagSvgSelection = null;
  let dagLastHierarchyNodes = [];

  // ── DOM Elements ───────────────────────────────────────────────────────
  const elStatusChip = document.getElementById('engine-status-chip');
  const elStatusText = document.getElementById('engine-status-text');
  const elTargetName = document.getElementById('current-target-name');
  const elTargetTag = document.getElementById('current-target-tag');
  const elTargetMeta = document.getElementById('current-target-meta');

  const elProgressTrack = document.getElementById('stream-progress-track');
  const elProgressBar = document.getElementById('stream-progress-bar');

  const elBtnStart = document.getElementById('btn-start');
  const elBtnHeroStart = document.getElementById('btn-hero-start');
  const elBtnHeroCatalog = document.getElementById('btn-hero-catalog');
  const elBtnStop = document.getElementById('btn-stop');
  const elBtnReport = document.getElementById('btn-report');
  const elBtnOpenManual = document.getElementById('btn-open-manual');
  const elBtnReset = document.getElementById('btn-reset');
  const elSelectNetMode = document.getElementById('select-net-mode');

  const elToggleAntiDebug = document.getElementById('toggle-anti-debug');
  const elChkAutoSpoof = document.getElementById('chk-auto-spoof');
  const elHudSpoofMode = document.getElementById('hud-spoof-mode');

  const elRailSampleName = document.getElementById('rail-sample-name');
  const elRailSampleMeta = document.getElementById('rail-sample-meta');
  const elBtnRailCatalog = document.getElementById('btn-rail-catalog');
  const elBtnOpenPresets = document.getElementById('btn-open-presets');
  const elBtnCloseDrawer = document.getElementById('btn-close-drawer');
  const elPresetsDrawer = document.getElementById('presets-drawer');
  const elDrawerBackdrop = document.getElementById('drawer-backdrop');
  const elPresetList = document.getElementById('preset-list');
  const elCatalogLabel = document.getElementById('catalog-label');
  const elInputCustomPath = document.getElementById('input-custom-path');
  const elBtnLoadCustomPath = document.getElementById('btn-load-custom-path');
  const elUploadTrigger = document.getElementById('upload-trigger');
  const elFilePicker = document.getElementById('file-picker');
  const elDropOverlay = document.getElementById('drop-overlay');

  const elBtnToggleRegs = document.getElementById('btn-toggle-registers');
  const elBtnCloseRegs = document.getElementById('btn-close-registers');
  const elRegsInspector = document.getElementById('registers-inspector');
  const elRegDrawerLabel = document.getElementById('reg-drawer-label');

  const elIntelArch = document.getElementById('intel-arch');
  const elIntelSize = document.getElementById('intel-size');
  const elIntelEntropy = document.getElementById('intel-entropy');
  const elIntelRustAudit = document.getElementById('intel-rust-audit');
  const elIntelSha256 = document.getElementById('intel-sha256');

  const elPreflightHero = document.getElementById('preflight-hero');
  const elSyscallTableWrap = document.getElementById('syscall-table-wrap');
  const elPfTitle = document.getElementById('pf-target-title');
  const elPfPath = document.getElementById('pf-target-path');
  const elPfArch = document.getElementById('pf-arch');
  const elPfSize = document.getElementById('pf-size');
  const elPfEntropy = document.getElementById('pf-entropy');
  const elPfRustAudit = document.getElementById('pf-rust-audit');
  const elPfSha256 = document.getElementById('pf-sha256');

  const elVerdictStrip = document.getElementById('verdict-strip');
  const elVerdictBadge = document.getElementById('verdict-strip-badge');
  const elVerdictScore = document.getElementById('verdict-strip-score');
  const elVerdictSummary = document.getElementById('verdict-strip-summary');
  const elVerdictMetrics = document.getElementById('verdict-strip-metrics');
  const elBtnVerdictDag = document.getElementById('btn-verdict-dag');
  const elBtnVerdictReport = document.getElementById('btn-verdict-report');
  const elBtnVerdictDismiss = document.getElementById('btn-verdict-dismiss');

  const elTbodySyscalls = document.getElementById('tbody-syscalls');
  const elFilterSyscalls = document.getElementById('filter-syscalls');
  const elPidFilterChip = document.getElementById('pid-filter-chip');
  const elPidFilterText = document.getElementById('pid-filter-text');
  const elBtnClearPidFilter = document.getElementById('btn-clear-pid-filter');

  const elThreatStream = document.getElementById('threat-stream');
  const elPayloadList = document.getElementById('payload-list');
  const elPayloadCountTag = document.getElementById('payload-count-tag');
  const elHexTitle = document.getElementById('hex-title');
  const elHexMeta = document.getElementById('hex-meta');
  const elHexAuditBar = document.getElementById('hex-audit-bar');
  const elHexEditor = document.getElementById('hex-editor');
  const elBtnCopyHex = document.getElementById('btn-copy-hex');
  const elBtnDownloadDump = document.getElementById('btn-download-dump');
  const elTbodyNetwork = document.getElementById('tbody-network');
  const elTbodyEvasions = document.getElementById('tbody-evasions');

  const elDagCanvas = document.getElementById('dag-canvas');
  const elDagBadge = document.getElementById('dag-summary-badge');
  const elDagInspector = document.getElementById('dag-inspector');
  const elDagInspKind = document.getElementById('dag-insp-kind');
  const elDagInspBody = document.getElementById('dag-inspector-body');
  const elBtnCloseDagInsp = document.getElementById('btn-close-dag-inspector');
  const elBtnDagZoomIn = document.getElementById('btn-dag-zoom-in');
  const elBtnDagZoomOut = document.getElementById('btn-dag-zoom-out');
  const elBtnDagFit = document.getElementById('btn-dag-fit');
  const elBtnDagToggleAll = document.getElementById('btn-dag-toggle-all');

  const elPillRiskScore = document.getElementById('hud-risk-score');
  const elPillRiskVerdict = document.getElementById('hud-risk-verdict');
  const elHudDagScore = document.getElementById('hud-dag-score');
  const elPillSyscalls = document.getElementById('hud-syscalls');
  const elPillEvasions = document.getElementById('hud-evasions');
  const elPillPayloads = document.getElementById('hud-payloads');
  const elPillThreats = document.getElementById('hud-threats');
  const elPillKcProgress = document.getElementById('hud-kc-progress');

  const elTabThreatCount = document.getElementById('tab-threat-count');
  const elTabDumpCount = document.getElementById('tab-dump-count');
  const elTabNetCount = document.getElementById('tab-net-count');
  const elTabEvasionCount = document.getElementById('tab-spoof-count');
  const elTabDagCount = document.getElementById('tab-dag-count');

  const elHeroRiskScore = document.getElementById('hero-risk-score');
  const elHeroRiskVerdict = document.getElementById('hero-risk-verdict');
  const elHeroRingFill = document.getElementById('hero-ring-fill');

  const elModalCompletion = document.getElementById('modal-completion');
  const elBtnCloseModal = document.getElementById('btn-close-modal');
  const elBtnModalClose = document.getElementById('btn-modal-close');
  const elBtnModalOpenHtml = document.getElementById('btn-modal-open-html');

  const elTourLayer = document.getElementById('tour-layer');
  const elTourBackdrop = document.getElementById('tour-backdrop');
  const elTourSpotlight = document.getElementById('tour-spotlight');
  const elTourPopover = document.getElementById('tour-popover');
  const elTourStepBadge = document.getElementById('tour-step-badge');
  const elTourDots = document.getElementById('tour-dots');
  const elTourTitle = document.getElementById('tour-title');
  const elTourDesc = document.getElementById('tour-desc');
  const elChkTourDontShow = document.getElementById('chk-tour-dont-show');
  const elBtnTourClose = document.getElementById('btn-tour-close');
  const elBtnTourSkip = document.getElementById('btn-tour-skip');
  const elBtnTourPrev = document.getElementById('btn-tour-prev');
  const elBtnTourNext = document.getElementById('btn-tour-next');

  const elFooterTarget = document.getElementById('footer-target-display');
  const elFooterStats = document.getElementById('footer-stats-summary');

  // ── Engine Silicon Probe ────────────────────────────────────────────────
  async function loadEngineStatus() {
    try {
      const res = await fetch('/api/engine-status');
      const data = await res.json();
      if (data.success && data.caps) {
        const c = data.caps;
        const cardEl = document.getElementById('silicon-card');
        const sumEl = document.getElementById('silicon-summary');
        const stateEl = document.getElementById('silicon-sandbox-state');
        if (cardEl && c.brand) {
          cardEl.title = `${c.brand} · Isolated execution`;
        }
        if (sumEl) {
          const features = ['x86-64'];
          if (c.avx2) features.push('AVX2');
          if (c.sha_ni) features.push('SHA-NI');
          sumEl.textContent = features.join(' / ');
        }
        if (stateEl) {
          stateEl.textContent = c.bwrap_available === false ? 'Isolation unavailable' : 'Isolation ready';
        }
      }
    } catch (e) {
      console.warn('Engine caps probe error:', e);
    }
  }

  // ── Toggle Switch Handlers ──────────────────────────────────────────────
  if (elToggleAntiDebug) {
    elToggleAntiDebug.onclick = () => {
      const active = elToggleAntiDebug.classList.toggle('active');
      if (elChkAutoSpoof) elChkAutoSpoof.checked = active;
      if (elHudSpoofMode) elHudSpoofMode.textContent = active ? 'Spoof on' : 'Spoof off';
    };
  }

  // ── Drawer Controls ─────────────────────────────────────────────────────
  function openPresetsDrawer() {
    elPresetsDrawer?.classList.add('open');
    elDrawerBackdrop?.classList.remove('hidden');
  }

  function closePresetsDrawer() {
    elPresetsDrawer?.classList.remove('open');
    elDrawerBackdrop?.classList.add('hidden');
  }

  function toggleRegistersInspector() {
    if (!elRegsInspector) return;
    const isCollapsed = elRegsInspector.classList.toggle('collapsed');
    if (elRegDrawerLabel) {
      elRegDrawerLabel.textContent = isCollapsed ? 'Show registers' : 'Hide CPU Registers';
    }
  }

  if (elBtnOpenPresets) elBtnOpenPresets.onclick = openPresetsDrawer;
  if (elBtnRailCatalog) elBtnRailCatalog.onclick = openPresetsDrawer;
  if (elBtnHeroCatalog) elBtnHeroCatalog.onclick = openPresetsDrawer;
  if (elBtnCloseDrawer) elBtnCloseDrawer.onclick = closePresetsDrawer;
  if (elDrawerBackdrop) elDrawerBackdrop.onclick = closePresetsDrawer;

  if (elBtnToggleRegs) elBtnToggleRegs.onclick = toggleRegistersInspector;
  if (elBtnCloseRegs) {
    elBtnCloseRegs.onclick = () => {
      elRegsInspector?.classList.add('collapsed');
      if (elRegDrawerLabel) elRegDrawerLabel.textContent = 'Show registers';
    };
  }

  // ── Presets & Metadata ──────────────────────────────────────────────────
  async function loadPresets() {
    try {
      const res = await fetch('/api/presets');
      const data = await res.json();
      presets = Array.isArray(data) ? data : (data.presets || []);
      window.__presets = presets;
      window.__selectPreset = selectPreset;
      renderPresets();
      const defaultPreset = presets.find(p => p.path === currentTarget) || presets[0];
      if (defaultPreset && !currentTarget) selectPreset(defaultPreset, false);
    } catch (e) {
      console.error('Failed to load presets:', e);
    }
  }

  function formatPresetDesc(p) {
    if (p.meta) {
      const ent = p.meta.entropy !== undefined ? `Entropy ${p.meta.entropy}` : '';
      return `${p.meta.arch || 'ELF64'}, ${p.meta.size_kb} KB${ent ? `, ${ent}` : ''}`;
    }
    return String(p.desc || '').replace(/\s*·\s*/g, ', ');
  }

  function renderPresets() {
    if (elCatalogLabel) {
      elCatalogLabel.textContent = `Target catalog (${presets.length})`;
    }
    if (!elPresetList) return;
    elPresetList.innerHTML = '';
    const filtered = presets.filter(p => (activePresetFilter === 'all' ? true : p.type === activePresetFilter));

    filtered.forEach(p => {
      const item = document.createElement('div');
      item.className = `preset-item ${p.path === currentTarget ? 'active' : ''}`;
      const displayTitle = String(p.name || p.path.split('/').pop()).replace(/^[^·]+·\s*/, '');
      item.innerHTML = `
        <div class="preset-top">
          <span class="preset-title">${escapeHtml(displayTitle)}</span>
          <div class="preset-tags">
            <span class="target-tag tag-clean">${escapeHtml(p.lang || 'Executable')}</span>
          </div>
        </div>
        <div class="preset-desc">${escapeHtml(formatPresetDesc(p))}</div>
      `;
      item.onclick = () => selectPreset(p, true);
      elPresetList.appendChild(item);
    });
  }

  function selectPreset(preset, shouldCloseDrawer = true) {
    if (!preset || isRunning) return;
    currentTarget = preset.path;
    const cleanName = preset.path.split('/').pop();
    currentTargetDisplay = cleanName;

    if (elTargetName) {
      elTargetName.textContent = cleanName;
      elTargetName.title = preset.path;
    }
    if (elTargetTag) {
      elTargetTag.textContent = preset.lang || 'Executable';
      elTargetTag.className = 'target-tag tag-clean';
    }
    if (elTargetMeta) {
      elTargetMeta.textContent = preset.meta ? `${preset.meta.size_kb} KB` : 'ELF64';
    }
    if (elPfTitle) elPfTitle.textContent = cleanName;
    if (elPfPath) elPfPath.textContent = preset.path;
    if (elFooterTarget) elFooterTarget.textContent = cleanName;
    if (elRailSampleName) elRailSampleName.textContent = cleanName;
    if (elRailSampleMeta) {
      const sz = preset.meta ? `${preset.meta.size_kb} KB` : 'ELF64';
      elRailSampleMeta.textContent = `${preset.lang || 'ELF'} · ${sz}`.replace(' · ', ', ');
    }

    document.querySelectorAll('.preset-item').forEach(el => {
      const titleText = el.querySelector('.preset-title')?.textContent;
      const cleanTitle = String(preset.name || cleanName).replace(/^[^·]+·\s*/, '');
      el.classList.toggle('active', titleText === cleanTitle);
    });

    if (preset.meta) applyMetadata(preset.meta);
    fetchFileInfo(preset.path);
    if (shouldCloseDrawer) closePresetsDrawer();
  }

  async function fetchFileInfo(path) {
    try {
      const res = await fetch(`/api/file-info?path=${encodeURIComponent(path)}`);
      const data = await res.json();
      if (data.success && data.meta) applyMetadata(data.meta);
    } catch (e) {
      console.error('fetchFileInfo error:', e);
    }
  }

  function applyMetadata(meta) {
    const archVal = meta.arch || 'ELF64 x86-64';
    const sizeVal = `${meta.size_kb} KB (${meta.size_bytes || '?'} bytes)`;
    const entVal = `${meta.entropy} (${meta.entropy_label || 'Measured'})`;
    const rustAudit = meta.rust_audit;
    const rustSummary = rustAudit ? (rustAudit.rust_summary || 'Verified') : 'Pending';

    if (elIntelArch) elIntelArch.textContent = archVal;
    if (elIntelSize) elIntelSize.textContent = `${meta.size_kb} KB`;
    if (elIntelEntropy) elIntelEntropy.textContent = entVal;
    if (elIntelRustAudit) elIntelRustAudit.textContent = rustSummary;
    if (elIntelSha256) {
      elIntelSha256.textContent = (meta.sha256 || '').slice(0, 16) + '...';
      elIntelSha256.title = meta.sha256 || '';
    }

    if (elPfArch) elPfArch.textContent = meta.is_elf ? 'ELF64' : archVal;
    if (elPfSize) elPfSize.textContent = `${meta.size_kb} KB`;
    if (elPfEntropy) elPfEntropy.textContent = String(meta.entropy ?? '—');
    if (elPfRustAudit) elPfRustAudit.textContent = rustSummary;
    if (elPfSha256) elPfSha256.textContent = meta.sha256 || '—';
  }

  if (elIntelSha256) {
    elIntelSha256.onclick = () => {
      if (elIntelSha256.title) {
        navigator.clipboard.writeText(elIntelSha256.title);
        const old = elIntelSha256.textContent;
        elIntelSha256.textContent = 'Copied';
        setTimeout(() => { elIntelSha256.textContent = old; }, 1200);
      }
    };
  }

  // ── File Upload & Custom Path ───────────────────────────────────────────
  if (elUploadTrigger && elFilePicker) {
    elUploadTrigger.onclick = () => elFilePicker.click();
    elFilePicker.onchange = (e) => {
      if (e.target.files.length > 0) handleFileUpload(e.target.files[0]);
    };
  }

  async function handleFileUpload(file) {
    try {
      const buf = await file.arrayBuffer();
      const res = await fetch('/api/upload', {
        method: 'POST',
        headers: { 'X-Filename': file.name },
        body: buf
      });
      const data = await res.json();
      if (data.success) {
        const customPreset = {
          name: file.name,
          path: data.path,
          lang: 'Custom',
          type: 'malware',
          desc: `Uploaded target (${(file.size / 1024).toFixed(1)} KB)`,
          meta: data.meta
        };
        presets.unshift(customPreset);
        renderPresets();
        selectPreset(customPreset, true);
      }
    } catch (e) {
      alert('Failed to upload binary: ' + e);
    }
  }

  async function handleCustomPathSubmit() {
    const rawPath = (elInputCustomPath?.value || '').trim();
    if (!rawPath) return;

    try {
      const res = await fetch(`/api/file-info?path=${encodeURIComponent(rawPath)}`);
      const data = await res.json();
      if (!data.success || !data.meta) {
        alert(data.error || `Could not inspect executable at "${rawPath}".`);
        return;
      }

      const cleanName = rawPath.split('/').pop() || rawPath;
      const customItem = {
        name: cleanName,
        path: rawPath,
        lang: data.meta.is_elf ? 'ELF' : 'Script',
        type: 'normal',
        desc: `Custom executable (${data.meta.size_kb} KB, Entropy: ${data.meta.entropy})`,
        meta: data.meta
      };

      const existingIdx = presets.findIndex(p => p.path === rawPath);
      if (existingIdx >= 0) presets[existingIdx] = customItem;
      else presets.unshift(customItem);

      renderPresets();
      selectPreset(customItem, true);
    } catch (e) {
      alert('Error inspecting path: ' + e.message);
    }
  }

  if (elBtnLoadCustomPath) elBtnLoadCustomPath.onclick = handleCustomPathSubmit;
  if (elInputCustomPath) {
    elInputCustomPath.onkeydown = (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        handleCustomPathSubmit();
      }
    };
  }

  window.addEventListener('dragenter', (e) => {
    if (e.dataTransfer?.types?.includes('Files')) elDropOverlay?.classList.remove('hidden');
  });
  elDropOverlay?.addEventListener('dragleave', (e) => {
    if (e.relatedTarget === null || e.clientY <= 0 || e.clientX <= 0) elDropOverlay.classList.add('hidden');
  });
  elDropOverlay?.addEventListener('dragover', (e) => e.preventDefault());
  elDropOverlay?.addEventListener('drop', async (e) => {
    e.preventDefault();
    elDropOverlay.classList.add('hidden');
    if (e.dataTransfer.files.length > 0) await handleFileUpload(e.dataTransfer.files[0]);
  });

  // ── WebSocket Connection ────────────────────────────────────────────────
  async function connectWebSocket() {
    try {
      const session = await fetch('/api/session');
      if (!session.ok) throw new Error('Session unavailable');
      websocketPort = (await session.json()).websocket_port || 8766;
    } catch (_) {
      updateStatus('offline', 'Reconnecting…');
      setTimeout(connectWebSocket, 2000);
      return;
    }
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.hostname || '127.0.0.1';
    const wsUrl = `${protocol}//${host}:${websocketPort}`;

    try {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => updateStatus('ready', 'Ready');
      ws.onmessage = (e) => {
        try {
          handleTelemetryMessage(JSON.parse(e.data));
        } catch (err) {
          console.error('Telemetry JSON parse error:', err);
        }
      };
      ws.onclose = () => {
        updateStatus('offline', 'Reconnecting...');
        setTimeout(connectWebSocket, 2000);
      };
      ws.onerror = () => updateStatus('offline', 'Offline');
    } catch (e) {
      setTimeout(connectWebSocket, 2000);
    }
  }

  // ── Execution Controls ──────────────────────────────────────────────────
  async function startAnalysis() {
    if (isRunning || !currentTarget) return;
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      updateStatus('offline', 'Connect to the engine before starting');
      return;
    }
    resetSession();
    isRunning = true;
    updateStatus('running', 'Tracing target...');
    setProgressActive(true, null);
    elBtnStart?.classList.add('hidden');
    elBtnStop?.classList.remove('hidden');

    const autoSpoof = elToggleAntiDebug ? elToggleAntiDebug.classList.contains('active') : true;
    // Security policy: Bubblewrap sandbox is always enforced for untrusted binary analysis
    const isolate = true;
    const netMode = elSelectNetMode ? elSelectNetMode.value : 'monitor';

    const payload = {
      action: 'start',
      target: currentTarget,
      pace: 0,
      auto_spoof: autoSpoof,
      isolate: isolate,
      net_mode: netMode
    };

    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(payload));
    }
  }

  async function stopAnalysis() {
    if (!isRunning) return;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ action: 'stop', run_id: activeRunId }));
    }
    updateStatus('running', 'Stopping…');
    if (elBtnStop) elBtnStop.disabled = true;
  }

  if (elBtnStart) elBtnStart.onclick = startAnalysis;
  if (elBtnHeroStart) elBtnHeroStart.onclick = startAnalysis;
  if (elBtnStop) elBtnStop.onclick = stopAnalysis;
  if (elBtnReset) elBtnReset.onclick = () => { if (!isRunning) resetSession(); };


  function showPreFlightHero(visible) {
    document.body.classList.toggle('is-idle', !!visible);
    if (elPreflightHero) elPreflightHero.classList.toggle('hidden', !visible);
    if (elSyscallTableWrap) elSyscallTableWrap.classList.toggle('hidden', visible);
  }

  function setProgressActive(active, pct) {
    if (!elProgressTrack || !elProgressBar) return;
    if (!active) {
      elProgressTrack.classList.add('hidden');
      elProgressBar.classList.remove('indeterminate');
      elProgressBar.style.width = '0%';
      return;
    }
    elProgressTrack.classList.remove('hidden');
    if (pct === null || pct === undefined) {
      elProgressBar.classList.add('indeterminate');
      elProgressBar.style.width = '';
    } else {
      elProgressBar.classList.remove('indeterminate');
      elProgressBar.style.width = `${Math.min(100, Math.max(0, pct))}%`;
    }
  }

  // ── Session Reset ───────────────────────────────────────────────────────
  function resetSession() {
    isRunning = false;
    statSyscalls = 0;
    statEvasions = 0;
    statPayloads = 0;
    statThreats = 0;
    statNetwork = 0;
    statScore = 0;
    statLevel = 'CLEAN';
    animStats.syscalls = 0;
    animStats.evasions = 0;
    animStats.payloads = 0;
    animStats.threats = 0;
    animStats.score = 0;

    activeStages.clear();
    prevRegs = {};
    dumpedPayloads = [];
    activePayload = null;
    currentActiveHex = '';
    currentHtmlReport = null;

    streamQueue.length = 0;
    totalEventsQueued = 0;
    totalEventsRendered = 0;
    smoothStartMs = 0;
    pendingCompletion = null;
    if (pacerRafId) {
      cancelAnimationFrame(pacerRafId);
      pacerRafId = null;
    }

    rootPidObserved = 0;
    liveDagNodes.clear();
    authoritativeDag = null;
    selectedDagNodeKey = null;
    collapsedDagKeys.clear();
    allBranchesCollapsed = false;
    if (elBtnDagToggleAll) elBtnDagToggleAll.textContent = 'Collapse branches';
    elDagInspector?.classList.add('collapsed');

    setPidFilter(null);
    setProgressActive(false, 0);
    elVerdictStrip?.classList.add('hidden');
    showPreFlightHero(true);
    updateHUD(true);

    if (elTbodySyscalls) elTbodySyscalls.innerHTML = `<tr class="empty-row"><td colspan="6">Ready for dynamic execution trace.</td></tr>`;
    if (elThreatStream) elThreatStream.innerHTML = `<div class="empty-state">No threat events cataloged. Identified MITRE ATT&amp;CK techniques appear here during tracing.</div>`;
    if (elPayloadList) elPayloadList.innerHTML = `<div class="empty-state">No payloads carved yet. Processes performing W^X memory transitions or memfd execution appear here.</div>`;
    if (elPayloadCountTag) elPayloadCountTag.textContent = '0 dumps';
    if (elHexTitle) elHexTitle.textContent = 'Hex inspector: standby';
    if (elHexMeta) elHexMeta.textContent = 'No dump selected';
    if (elHexAuditBar) elHexAuditBar.classList.add('hidden');
    if (elHexEditor) elHexEditor.innerHTML = `<div class="empty-state">Select a carved payload on the left to inspect raw 16-byte memory hex and decoded ASCII output.</div>`;
    if (elBtnCopyHex) elBtnCopyHex.classList.add('hidden');
    if (elBtnDownloadDump) elBtnDownloadDump.classList.add('hidden');
    if (elTbodyNetwork) elTbodyNetwork.innerHTML = `<tr class="empty-row"><td colspan="6">No network socket activity observed yet.</td></tr>`;
    if (elTbodyEvasions) elTbodyEvasions.innerHTML = `<tr class="empty-row"><td colspan="6">No anti-analysis attempts detected yet.</td></tr>`;
    if (elDagCanvas) elDagCanvas.innerHTML = `<div class="empty-state">Launch a trace to explore the live process hierarchy, MITRE ATT&amp;CK threat branches, carved W^X payloads, and network endpoints.</div>`;
    if (elDagBadge) elDagBadge.textContent = 'Awaiting trace';
    if (elTabDagCount) elTabDagCount.textContent = '0';
    if (elHudDagScore) elHudDagScore.textContent = 'DAG 0/100';

    for (let i = 1; i <= 5; i++) {
      document.getElementById(`kc-stage-${i}`)?.classList.remove('active');
    }

    if (elBtnStop) elBtnStop.disabled = false;
    updateStatus('ready', 'Ready');
    elBtnStart?.classList.remove('hidden');
    elBtnStop?.classList.add('hidden');
    elModalCompletion?.classList.add('hidden');
  }

  function updateStatus(state, text) {
    if (elStatusText) elStatusText.textContent = text;
    if (elStatusChip) elStatusChip.className = `status-badge ${state}`;
  }

  // ── Telemetry Message Handler & Adaptive event renderer ────────────────────
  function handleTelemetryMessage(msg) {
    if (msg.type === 'snapshot') {
      if (!msg.run) return;
      const run = msg.run;
      resetSession();
      activeRunId = run.id;
      lastSequence = 0;
      selectPreset({path: run.target, name: run.name, lang: 'Target'}, false);
      currentTarget = run.target;
      currentTargetDisplay = run.name;
      if (elTargetName) elTargetName.textContent = run.name;
      rootPidObserved = run.root_pid || 0;
      for (const event of msg.events || []) {
        processSyscallEvent(event);
        lastSequence = Math.max(lastSequence, event.sequence || 0);
      }
      lastSequence = Math.max(lastSequence, msg.sequence || 0);
      if (run.metrics) {
        statSyscalls = run.metrics.syscalls;
        statEvasions = run.metrics.evasions;
        statPayloads = run.metrics.payloads;
        statThreats = run.metrics.threats;
        statScore = run.metrics.score;
        statLevel = run.metrics.threat_level;
        updateHUD(true);
      }
      if (run.event_count > (msg.events || []).length && elFooterStats) {
        elFooterStats.textContent += ' · showing recent events after reconnect';
      }
      if (run.status === 'completed' && run.summary) {
        finalizeAnalysis(run.summary.exit_code, run.summary.score, run.summary);
      } else {
        handleTelemetryMessage({type: 'status', status: run.status, run});
      }
      return;
    }
    if (msg.type === 'resync_required') { ws?.close(); return; }
    if (msg.type === 'error' || msg.type === 'stderr') {
      if (msg.run && ['preparing','running','stopping','finalizing'].includes(msg.run.status)) {
        handleTelemetryMessage({type:'status', status:msg.run.status, run:msg.run});
        updateStatus('running', msg.message || 'Command rejected');
        return;
      }
      isRunning = false;
      setProgressActive(false, 0);
      updateStatus('offline', msg.message || 'Analysis failed');
      elBtnStart?.classList.remove('hidden');
      elBtnStop?.classList.add('hidden');
      return;
    }
    if (msg.run_id && msg.run_id !== activeRunId) {
      resetSession();
      activeRunId = msg.run_id;
      lastSequence = 0;
    }
    if (msg.sequence && msg.sequence <= lastSequence) return;
    if (msg.sequence) lastSequence = msg.sequence;
    if (msg.type === 'status') {
      const busy = ['preparing', 'running', 'stopping', 'finalizing'].includes(msg.status);
      isRunning = busy;
      if (elBtnStop) elBtnStop.disabled = msg.status === 'stopping';
      elBtnStart?.classList.toggle('hidden', busy);
      elBtnStop?.classList.toggle('hidden', !busy);
      if (msg.status === 'completed') return; // The complete message owns final metrics.
      setProgressActive(busy, null);
      const labels = {preparing:'Preparing…', running:'Analyzing…', stopping:'Stopping…',
        finalizing:'Saving results…', stopped:'Stopped · partial results',
        timed_out:'Time limit reached · partial results', failed:'Analysis failed'};
      updateStatus(busy ? 'running' : 'ready', msg.run?.error || labels[msg.status] || msg.status);
      if (!busy) {
        streamQueue.length = 0;
        pendingCompletion = null;
        elVerdictStrip?.classList.add('hidden');
      }
      return;
    }
    if (msg.type === 'dismiss_modal' || msg.action === 'dismiss_modal') {
      elModalCompletion?.classList.add('hidden');
      elVerdictStrip?.classList.add('hidden');
      return;
    }
    if (msg.type === 'select_tab' || msg.action === 'select_tab') {
      const tabBtn = document.querySelector(`.seg-btn[data-tab="${msg.tab}"]`);
      if (tabBtn) tabBtn.click();
      return;
    }
    if (msg.type === 'init') {
      resetSession();
      isRunning = true;
      elBtnStart?.classList.add('hidden');
      elBtnStop?.classList.remove('hidden');
      setProgressActive(true, null);
      showPreFlightHero(false);
      rootPidObserved = msg.isolate ? 0 : (msg.root_pid || 0);
      if (rootPidObserved) {
        ensureLiveDagNode(rootPidObserved, 0, currentTargetDisplay || 'target');
      }
      updateStatus('running', msg.isolate ? 'Preparing sandbox…' : `Tracing PID ${msg.root_pid}`);
      return;
    }
    if (msg.type === 'complete') {
      const comp = { exitCode: msg.exit_code, score: msg.score, summary: msg };
      if (currentPace === 'smooth' && streamQueue.length > 0) {
        pendingCompletion = comp;
        if (!pacerRafId) pacerRafId = requestAnimationFrame(tickStreamPacer);
      } else {
        // Flush any remaining queued items immediately in non-smooth modes
        while (streamQueue.length > 0) {
          processSyscallEvent(streamQueue.shift(), false);
        }
        finalizeAnalysis(comp.exitCode, comp.score, comp.summary);
      }
      return;
    }
    if (msg.type === 'event') {
      if (currentPace === 'smooth') {
        if (totalEventsQueued === 0) smoothStartMs = performance.now();
        totalEventsQueued++;
        streamQueue.push(msg);
        if (!pacerRafId) pacerRafId = requestAnimationFrame(tickStreamPacer);
      } else {
        totalEventsQueued++;
        totalEventsRendered++;
        processSyscallEvent(msg, true);
        updateHUD(true);
      }
    }
  }

  function tickStreamPacer(now) {
    pacerRafId = null;

    if (streamQueue.length > 0) {
      let releaseCount = 1;
      if (pendingCompletion) {
        const elapsed = now - smoothStartMs;
        const remainingMs = Math.max(16, SMOOTH_DURATION_MS - elapsed);
        const framesLeft = Math.max(1, Math.round(remainingMs / 16.67));
        releaseCount = Math.max(1, Math.ceil(streamQueue.length / framesLeft));
      } else {
        // Live pacing before complete arrives: smooth steady cadence
        releaseCount = Math.max(1, Math.min(8, Math.ceil(streamQueue.length / 12)));
      }

      const fragment = document.createDocumentFragment();
      for (let i = 0; i < releaseCount && streamQueue.length > 0; i++) {
        const ev = streamQueue.shift();
        totalEventsRendered++;
        const tr = processSyscallEvent(ev, false);
        if (tr) fragment.appendChild(tr);
      }

      if (fragment.childNodes.length > 0 && elTbodySyscalls) {
        elTbodySyscalls.querySelector('.empty-row')?.remove();
        elTbodySyscalls.prepend(fragment);
        while (elTbodySyscalls.children.length > 350) {
          elTbodySyscalls.removeChild(elTbodySyscalls.lastChild);
        }
      }

      if (pendingCompletion && totalEventsQueued > 0) {
        setProgressActive(true, (totalEventsRendered / totalEventsQueued) * 100);
      }
    }

    const stillAnimatingStats = stepAnimatedHUD();

    if (streamQueue.length > 0) {
      pacerRafId = requestAnimationFrame(tickStreamPacer);
      return;
    }

    if (pendingCompletion) {
      const comp = pendingCompletion;
      pendingCompletion = null;
      finalizeAnalysis(comp.exitCode, comp.score, comp.summary);
      if (stillAnimatingStats) {
        pacerRafId = requestAnimationFrame(tickStreamPacer);
      }
      return;
    }

    if (stillAnimatingStats) {
      pacerRafId = requestAnimationFrame(tickStreamPacer);
    }
  }

  function stepAnimatedHUD() {
    const pairs = [
      ['syscalls', statSyscalls],
      ['evasions', statEvasions],
      ['payloads', statPayloads],
      ['threats', statThreats],
      ['score', statScore]
    ];
    let dirty = false;
    for (const [key, target] of pairs) {
      const cur = animStats[key];
      if (Math.abs(target - cur) < 0.6) {
        animStats[key] = target;
      } else {
        animStats[key] = cur + (target - cur) * 0.28;
        dirty = true;
      }
    }
    updateHUD(false);
    return dirty;
  }

  function processSyscallEvent(ev, appendDirectly = true) {
    if (ev.syscall === 'target_start') rootPidObserved = ev.pid;
    if (statSyscalls === 0) showPreFlightHero(false);
    if (!ev.is_exit && ev.syscall_nr >= 0) statSyscalls++;

    if (ev.regs && ev.syscall !== 'process_exit') {
      updateHardwareRegisters(ev.regs, ev.syscall);
    }

    const rowEl = buildSyscallRow(ev);
    if (appendDirectly && elTbodySyscalls) {
      elTbodySyscalls.querySelector('.empty-row')?.remove();
      elTbodySyscalls.prepend(rowEl);
      while (elTbodySyscalls.children.length > 350) {
        elTbodySyscalls.removeChild(elTbodySyscalls.lastChild);
      }
    }

    if (ev.is_spoof) {
      statEvasions++;
      addEvasionRow(ev);
    }
    if (ev.mitre_id && ev.mitre_id.trim() !== '') {
      statThreats++;
      addThreatCard(ev);
      updateKillChain(ev.mitre_id);
    }
    if (ev.is_dump && ev.dump_path) {
      statPayloads++;
      addPayloadCard(ev);
    }
    if (ev.syscall && (ev.syscall.includes('connect') || ev.syscall.includes('sendto') || ev.syscall.includes('socket'))) {
      statNetwork++;
      addNetworkRow(ev);
    }
    if (Number.isFinite(ev.threat_score) && ev.threat_score >= statScore) {
      statScore = ev.threat_score;
      statLevel = ev.threat_level || (statScore >= 75 ? 'CRITICAL' : statScore >= 25 ? 'SUSPICIOUS' : 'CLEAN');
    }

    updateLiveDagFromEvent(ev);
    if (activeTab === 'tab-dag' && !authoritativeDag) {
      const now = performance.now();
      if (now - lastLiveDagRenderMs > 260) {
        lastLiveDagRenderMs = now;
        renderDagTopology(buildLiveDagPayload());
      }
    }

    return rowEl;
  }

  // ── Live Progressive DAG Builder ────────────────────────────────────────
  function ensureLiveDagNode(pid, ppid = 0, name = null) {
    if (!pid) return null;
    if (!liveDagNodes.has(pid)) {
      liveDagNodes.set(pid, {
        pid,
        ppid,
        name: name || (pid === rootPidObserved ? (currentTargetDisplay || 'target') : `proc_${pid}`),
        score: 0,
        active: true,
        exit_code: 0,
        threats: 0,
        payloads: 0,
        threat_items_map: new Map(),
        payload_items: [],
        conns_map: new Map(),
        children: new Set()
      });
    }
    const node = liveDagNodes.get(pid);
    if (ppid && !node.ppid) node.ppid = ppid;
    if (name && node.name.startsWith('proc_')) node.name = name;
    return node;
  }

  function updateLiveDagFromEvent(ev) {
    const pid = ev.pid || rootPidObserved || 1;
    const node = ensureLiveDagNode(pid, 0, pid === rootPidObserved ? (currentTargetDisplay || 'target') : null);
    if (!node) return;

    if (ev.syscall === 'process_exit') {
      node.active = false;
      node.exit_code = ev.ret_val || 0;
    }

    if ((ev.syscall === 'clone' || ev.syscall === 'fork' || ev.syscall === 'vfork') && ev.ret_val > 0) {
      const childPid = ev.ret_val;
      node.children.add(childPid);
      ensureLiveDagNode(childPid, pid, `child_${childPid}`);
    }

    if (ev.threat_score && ev.threat_score > node.score) {
      node.score = ev.threat_score;
    }

    if (ev.mitre_id && ev.mitre_id.trim() !== '') {
      node.threats++;
      const existing = node.threat_items_map.get(ev.mitre_id);
      if (existing) {
        existing.count++;
        if (ev.severity === 'CRITICAL') existing.severity = 'CRITICAL';
        if (ev.narrative) existing.narrative = ev.narrative;
      } else {
        node.threat_items_map.set(ev.mitre_id, {
          mitre_id: ev.mitre_id,
          technique: ev.technique || ev.syscall || 'Technique',
          severity: (ev.severity || 'NOTICE').toUpperCase(),
          score: ev.threat_score || 0,
          count: 1,
          narrative: ev.narrative || ''
        });
      }
    }

    if (ev.is_dump && ev.dump_path) {
      node.payloads++;
      if (!node.payload_items.some(p => p.path === ev.dump_path)) {
        node.payload_items.push({
          path: ev.dump_path,
          size: ev.payload_size || 0,
          entropy: null,
          sha256: ev.sha256 || ''
        });
      }
    }

    if (ev.syscall && (ev.syscall.includes('connect') || ev.syscall.includes('sendto'))) {
      const narr = String(ev.narrative || '');
      const m = narr.match(/([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})/);
      if (m) {
        const key = `${m[1]}:${m[2]}`;
        if (!node.conns_map.has(key)) {
          node.conns_map.set(key, {
            ip: m[1],
            port: parseInt(m[2], 10),
            verdict: statScore >= 75 ? 'MALICIOUS' : statScore >= 25 ? 'SUSPICIOUS' : 'BENIGN'
          });
        }
      }
    }

    if (elTabDagCount) elTabDagCount.textContent = liveDagNodes.size;
  }

  function buildLiveDagPayload() {
    const nodes = [];
    for (const n of liveDagNodes.values()) {
      nodes.push({
        pid: n.pid,
        ppid: n.ppid,
        name: n.name,
        score: n.score,
        active: n.active,
        exit_code: n.exit_code,
        threats: n.threats,
        payloads: n.payloads,
        threat_items: Array.from(n.threat_items_map.values()),
        payload_items: n.payload_items.slice(),
        conns: Array.from(n.conns_map.values()),
        children: Array.from(n.children)
      });
    }
    return {
      process_count: nodes.length,
      percolated_score: statScore,
      kill_chain_stages: activeStages.size,
      nodes
    };
  }

  // ── Hardware Register Inspector ─────────────────────────────────────────
  function updateHardwareRegisters(regs, activeSyscall) {
    const regKeys = [
      'rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp',
      'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'rip'
    ];

    const elActive = document.getElementById('reg-active-syscall');
    if (elActive) elActive.textContent = activeSyscall || 'Active';

    regKeys.forEach(k => {
      const el = document.getElementById(`reg-${k}`);
      if (!el) return;
      const val = regs[k] || '0x0000000000000000';
      const changed = prevRegs[k] && prevRegs[k] !== val;
      el.textContent = val;
      el.classList.toggle('changed', changed);
    });
    prevRegs = { ...regs };

    if (regs.rflags) {
      const rf = parseInt(regs.rflags, 16) || 0;
      updateFlag('flag-cf', (rf & (1 << 0)) !== 0, 'CF');
      updateFlag('flag-zf', (rf & (1 << 6)) !== 0, 'ZF');
      updateFlag('flag-sf', (rf & (1 << 7)) !== 0, 'SF');
      updateFlag('flag-of', (rf & (1 << 11)) !== 0, 'OF');
      updateFlag('flag-tf', (rf & (1 << 8)) !== 0, 'TF');
      updateFlag('flag-if', (rf & (1 << 9)) !== 0, 'IF');
    }

    if (regs.rsp) {
      try {
        const rspInt = BigInt(regs.rsp);
        const elStack = document.getElementById('stack-view');
        if (elStack) {
          elStack.innerHTML = `
            <div class="stack-row"><span class="stack-addr">RSP+0x00</span><span class="stack-val">0x${(rspInt).toString(16).padStart(16, '0')}</span></div>
            <div class="stack-row"><span class="stack-addr">RSP+0x08</span><span class="stack-val">0x${(rspInt + 8n).toString(16).padStart(16, '0')}</span></div>
            <div class="stack-row"><span class="stack-addr">RSP+0x10</span><span class="stack-val">0x${(rspInt + 16n).toString(16).padStart(16, '0')}</span></div>
          `;
        }
      } catch (e) {}
    }
  }

  function updateFlag(id, isActive, name) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = `${name}: ${isActive ? 1 : 0}`;
    el.classList.toggle('active', isActive);
  }

  // ── Syscall Categorization & Filtering ──────────────────────────────────
  function classifySyscall(ev) {
    if (ev.is_spoof) return { cat: 'EVASION', cls: 'spoof' };
    const s = (ev.syscall || '').toLowerCase();
    if (s.includes('mmap') || s.includes('mprotect') || s.includes('brk') || s.includes('munmap') ||
        s.includes('mremap') || s.includes('madvise') || s.includes('process_vm') || ev.is_dump) {
      return { cat: 'MEMORY', cls: 'mem' };
    }
    if (s.includes('clone') || s.includes('fork') || s.includes('exec') || s.includes('exit') ||
        s.includes('wait') || s.includes('kill') || s.includes('prctl') || s.includes('ptrace')) {
      return { cat: 'PROCESS', cls: 'proc' };
    }
    if (s.includes('socket') || s.includes('connect') || s.includes('accept') || s.includes('bind') ||
        s.includes('listen') || s.includes('send') || s.includes('recv')) {
      return { cat: 'NETWORK', cls: 'net' };
    }
    if (s.includes('futex') || s.includes('poll') || s.includes('select') || s.includes('sleep')) {
      return { cat: 'SYNC', cls: 'sync' };
    }
    if (s.includes('open') || s.includes('close') || s.includes('read') || s.includes('write') ||
        s.includes('stat') || s.includes('access') || s.includes('getdents') || s.includes('unlink')) {
      return { cat: 'FS', cls: 'fs' };
    }
    return { cat: 'SYS', cls: 'sys' };
  }

  function rowMatchesActiveFilters(tr) {
    const catMatch = activeCategory === 'all' || tr.dataset.cat === activeCategory;
    const pidMatch = activePidFilter === null || tr.dataset.pid === String(activePidFilter);
    const q = (elFilterSyscalls?.value || '').trim().toLowerCase();
    const textMatch = !q || tr.textContent.toLowerCase().includes(q);
    return catMatch && pidMatch && textMatch;
  }

  function applySyscallFilters() {
    if (!elTbodySyscalls) return;
    const rows = elTbodySyscalls.rows;
    for (let i = 0; i < rows.length; i++) {
      const tr = rows[i];
      if (tr.classList.contains('empty-row')) continue;
      tr.style.display = rowMatchesActiveFilters(tr) ? '' : 'none';
    }
  }

  function setPidFilter(pid) {
    activePidFilter = pid;
    if (elPidFilterChip && elPidFilterText) {
      if (pid === null) {
        elPidFilterChip.classList.add('hidden');
      } else {
        elPidFilterText.textContent = `PID ${pid}`;
        elPidFilterChip.classList.remove('hidden');
      }
    }
    applySyscallFilters();
  }

  if (elBtnClearPidFilter) {
    elBtnClearPidFilter.onclick = () => setPidFilter(null);
  }

  function buildSyscallRow(ev) {
    const tr = document.createElement('tr');
    const { cat, cls } = classifySyscall(ev);
    tr.dataset.cat = cls;
    tr.dataset.pid = String(ev.pid || '');
    tr.className = 'row-enter';

    const timeMs = (ev.timestamp_ns / 1000000).toFixed(1);
    const params = ev.narrative || (ev.regs ? `RDI: ${ev.regs.rdi} RSI: ${ev.regs.rsi}` : '');

    let retHtml = `<span class="ret-val">${escapeHtml(ev.ret_val)}</span>`;
    if (ev.ret_val < 0) retHtml = `<span class="ret-err">${escapeHtml(ev.ret_val)}</span>`;
    else if (ev.ret_val === 0) retHtml = `<span class="ret-ok">0</span>`;

    tr.innerHTML = `
      <td class="mono col-time">${timeMs}</td>
      <td class="mono col-pid">${escapeHtml(ev.pid)}</td>
      <td><strong style="color:var(--text-primary)">${escapeHtml(ev.syscall)}</strong></td>
      <td><span class="badge-syscall ${cls}">${cat}</span></td>
      <td class="params-cell" title="${escapeHtml(params)}">${escapeHtml(params)}</td>
      <td class="mono col-ret">${retHtml}</td>
    `;

    tr.onclick = () => {
      document.querySelectorAll('#tbody-syscalls tr').forEach(r => r.classList.remove('selected'));
      tr.classList.add('selected');
      if (ev.regs && ev.syscall !== 'process_exit') updateHardwareRegisters(ev.regs, ev.syscall);
      if (elRegsInspector) {
        elRegsInspector.classList.remove('collapsed');
        if (elRegDrawerLabel) elRegDrawerLabel.textContent = 'Hide CPU Registers';
      }
    };

    if (!rowMatchesActiveFilters(tr)) tr.style.display = 'none';
    return tr;
  }

  function addThreatCard(ev) {
    if (!elThreatStream) return;
    elThreatStream.querySelector('.empty-state')?.remove();
    const sev = (ev.severity || 'NOTICE').toUpperCase();
    const sevClass = sev === 'CRITICAL' ? 'sev-critical' : sev === 'SUSPICIOUS' ? 'sev-suspicious' : '';
    const card = document.createElement('div');
    card.className = `threat-card ${sevClass}`;
    card.innerHTML = `
      <div class="threat-head">
        <span class="badge-sev ${sev}">${escapeHtml(sev)}</span>
        <span class="threat-mitre">${escapeHtml(ev.mitre_id)}</span>
        <span class="threat-pid">PID ${escapeHtml(ev.pid)}</span>
        <span class="threat-time mono">${(ev.timestamp_ns / 1000000).toFixed(1)} ms</span>
      </div>
      <div class="threat-desc"><strong>${escapeHtml(ev.technique || ev.syscall)}</strong> — ${escapeHtml(ev.narrative || 'Adversarial behavior intercepted.')}</div>
    `;
    elThreatStream.prepend(card);
    if (elThreatStream.children.length > 100) elThreatStream.removeChild(elThreatStream.lastChild);
  }

  function updateKillChain(mitreId) {
    let stageNum = 1;
    if (mitreId.startsWith('T1082') || mitreId.startsWith('T1083')) stageNum = 1;
    else if (mitreId.startsWith('T1497') || mitreId.startsWith('T1053')) stageNum = 2;
    else if (mitreId.startsWith('T1055') || mitreId.startsWith('T1027') || mitreId.startsWith('T1620')) stageNum = 3;
    else if (mitreId.startsWith('T1056') || mitreId.startsWith('T1003')) stageNum = 4;
    else if (mitreId.startsWith('T1071') || mitreId.startsWith('T1041')) stageNum = 5;

    activeStages.add(stageNum);
    document.getElementById(`kc-stage-${stageNum}`)?.classList.add('active');
  }

  // ── Payload Carver & Hex Inspector ──────────────────────────────────────
  function addPayloadCard(ev) {
    if (!elPayloadList) return;
    elPayloadList.querySelector('.empty-state')?.remove();
    dumpedPayloads.push(ev);
    if (elTabDumpCount) elTabDumpCount.textContent = dumpedPayloads.length;
    if (elPayloadCountTag) elPayloadCountTag.textContent = `${dumpedPayloads.length} ${dumpedPayloads.length === 1 ? 'dump' : 'dumps'}`;

    const card = document.createElement('div');
    card.className = 'payload-item';
    card.dataset.dumpPath = ev.dump_path;
    const filename = ev.dump_path.split('/').pop();
    card.innerHTML = `
      <div class="p-item-name">${escapeHtml(filename)}</div>
      <div class="p-item-sub"><span>${formatBytes(ev.payload_size)}</span><span>${escapeHtml((ev.sha256 || '').slice(0, 12))}</span></div>
    `;
    card.onclick = () => {
      document.querySelectorAll('.payload-item').forEach(c => c.classList.remove('active'));
      card.classList.add('active');
      loadHexView(ev);
    };
    elPayloadList.appendChild(card);
    if (!activePayload) card.click();
  }

  async function loadHexView(ev) {
    if (!ev || !ev.dump_path) return;
    activePayload = ev;
    const filename = ev.dump_path.split('/').pop();
    if (elHexTitle) elHexTitle.textContent = `Hex: ${filename}`;
    if (elHexMeta) elHexMeta.textContent = `${ev.payload_size} bytes, SHA-256 ${(ev.sha256 || '').slice(0, 16)}`;
    elBtnDownloadDump?.classList.remove('hidden');
    elBtnCopyHex?.classList.remove('hidden');

    document.querySelectorAll('.payload-item').forEach(c => {
      c.classList.toggle('active', c.dataset.dumpPath === ev.dump_path);
    });

    try {
      const res = await fetch(`/api/payload?path=${encodeURIComponent(ev.dump_path)}`);
      const data = await res.json();
      if (data.meta && elHexAuditBar) {
        const m = data.meta;
        elHexAuditBar.innerHTML = `
          <span class="s-chip on">H=${escapeHtml(m.shannon_entropy ?? '?')} (${escapeHtml(m.entropy_class || 'N/A')})</span>
          ${m.rust_elf_audit ? `<span class="s-chip on">Rust: ${escapeHtml(m.rust_elf_audit)}</span>` : ''}
          ${m.avx2_elf_magic_detected ? `<span class="s-chip on">AVX2 ELF64</span>` : ''}
          ${m.avx2_nop_sled_detected ? `<span class="s-chip on">AVX2 NOP-sled</span>` : ''}
          ${m.capa_capabilities && m.capa_capabilities !== 'None detected' ? `<span class="s-chip on">Capa: ${escapeHtml(m.capa_capabilities)}</span>` : ''}
        `;
        elHexAuditBar.classList.remove('hidden');
      } else {
        elHexAuditBar?.classList.add('hidden');
      }

      if (data.hex) {
        currentActiveHex = data.hex;
        renderHexEditor(data.hex);
      } else if (elHexEditor) {
        elHexEditor.innerHTML = `<div class="empty-state">No hex data returned: ${escapeHtml(data.error || 'unknown')}</div>`;
      }
    } catch (e) {
      if (elHexEditor) elHexEditor.innerHTML = `<div class="empty-state">Failed to load hex view: ${escapeHtml(e)}</div>`;
    }
  }

  function renderHexEditor(hexStr) {
    if (!elHexEditor) return;
    const bytes = [];
    for (let i = 0; i < hexStr.length; i += 2) bytes.push(hexStr.substr(i, 2));

    const rows = [];
    for (let i = 0; i < bytes.length; i += 16) {
      const chunk = bytes.slice(i, i + 16);
      const offset = i.toString(16).padStart(8, '0');
      const renderByte = (b) => {
        if (!b) return `<span class="hex-byte empty">..</span>`;
        const val = parseInt(b, 16);
        let cls = 'hex-byte';
        if (val === 0) cls += ' text-dim';
        else if (val === 0xcc || val === 0x90 || val === 0x0f) cls += ' exec-byte';
        else cls += ' non-zero';
        return `<span class="${cls}">${b}</span>`;
      };
      const bytesCol1 = chunk.slice(0, 8).map(renderByte).join(' ');
      const bytesCol2 = chunk.slice(8, 16).map(renderByte).join(' ');
      const ascii = chunk.map(b => {
        const val = parseInt(b, 16);
        return (val >= 32 && val <= 126) ? escapeHtml(String.fromCharCode(val)) : '.';
      }).join('');
      rows.push(`<div class="hex-line"><span class="hex-addr">${offset}</span><span class="hex-bytes-col">${bytesCol1}   ${bytesCol2}</span><span class="hex-ascii-col">${ascii}</span></div>`);
    }
    elHexEditor.innerHTML = rows.join('');
  }

  if (elBtnCopyHex) {
    elBtnCopyHex.onclick = () => {
      if (currentActiveHex) {
        navigator.clipboard.writeText(currentActiveHex);
        elBtnCopyHex.textContent = 'Copied';
        setTimeout(() => { elBtnCopyHex.textContent = 'Copy hex'; }, 1200);
      }
    };
  }

  if (elBtnDownloadDump) {
    elBtnDownloadDump.onclick = () => {
      if (activePayload && activePayload.dump_path) {
        const a = document.createElement('a');
        a.href = `/${activePayload.dump_path}`;
        a.download = activePayload.dump_path.split('/').pop();
        document.body.appendChild(a);
        a.click();
        a.remove();
      }
    };
  }

  // ── Network & Evasions Tables ───────────────────────────────────────────
  function addNetworkRow(ev) {
    if (!elTbodyNetwork) return;
    elTbodyNetwork.querySelector('.empty-row')?.remove();

    let domainStr = 'AF_INET';
    let typeStr = 'SOCK_STREAM';
    if (ev.regs) {
      const rdiVal = parseInt(ev.regs.rdi, 16);
      const rsiVal = parseInt(ev.regs.rsi, 16);
      if (rdiVal === 1) domainStr = 'AF_UNIX';
      else if (rdiVal === 2) domainStr = 'AF_INET (IPv4)';
      else if (rdiVal === 10) domainStr = 'AF_INET6 (IPv6)';
      else if (rdiVal === 16) domainStr = 'AF_NETLINK';

      const sockType = rsiVal & 0xf;
      if (sockType === 1) typeStr = 'SOCK_STREAM (TCP)';
      else if (sockType === 2) typeStr = 'SOCK_DGRAM (UDP)';
      else if (sockType === 3) typeStr = 'SOCK_RAW';
    }

    let statusText = 'ACTIVE';
    let statusColor = 'var(--sev-clean)';
    if (ev.ret_val === 0) statusText = 'ESTABLISHED';
    else if (ev.ret_val === -115) { statusText = 'EINPROGRESS'; statusColor = 'var(--accent)'; }
    else if (ev.ret_val < 0) { statusText = `BLOCKED (${ev.ret_val})`; statusColor = 'var(--sev-critical)'; }
    else if (ev.ret_val > 0) statusText = `FD ${ev.ret_val}`;

    const tr = document.createElement('tr');
    tr.className = 'row-enter';
    tr.innerHTML = `
      <td class="mono col-time">${(ev.timestamp_ns / 1000000).toFixed(1)}</td>
      <td class="mono col-pid">${escapeHtml(ev.pid)}</td>
      <td>${domainStr} / ${typeStr}</td>
      <td><strong style="color:var(--text-primary)">${escapeHtml(ev.narrative || 'Outbound socket')}</strong></td>
      <td><span class="badge-sev ${statScore >= 75 ? 'CRITICAL' : statScore >= 25 ? 'SUSPICIOUS' : 'NOTICE'}">${statScore >= 75 ? 'C2 suspect' : statScore >= 25 ? 'Suspicious' : 'Benign'}</span></td>
      <td class="mono" style="color:${statusColor}">${escapeHtml(statusText)}</td>
    `;
    elTbodyNetwork.prepend(tr);
  }

  function addEvasionRow(ev) {
    if (!elTbodyEvasions) return;
    elTbodyEvasions.querySelector('.empty-row')?.remove();

    let category = 'Evasion';
    let countermeasure = 'Spoofed (0 µs)';
    if (ev.mitre_id === 'T1497.003' || (ev.technique && ev.technique.includes('RDTSC'))) {
      category = 'Timing trap';
      countermeasure = 'RDTSC baseline spoofed';
    } else if (ev.mitre_id === 'T1497.001' || (ev.syscall && ev.syscall.includes('nanosleep'))) {
      category = 'Sleep bomb';
      countermeasure = 'Collapsed sleep to 0 µs';
    } else if (ev.mitre_id === 'T1057' || (ev.technique && ev.technique.includes('ptrace'))) {
      category = 'Anti-debug';
      countermeasure = 'Ptrace spoofed (0)';
    } else if (ev.technique) {
      category = ev.technique.slice(0, 18);
    }

    const tr = document.createElement('tr');
    tr.className = 'row-enter';
    tr.innerHTML = `
      <td class="mono col-time">${(ev.timestamp_ns / 1000000).toFixed(1)}</td>
      <td class="mono col-pid">${escapeHtml(ev.pid)}</td>
      <td><span class="badge-syscall spoof">${escapeHtml(category)}</span></td>
      <td><strong style="color:var(--text-primary)">${escapeHtml(ev.technique || ev.narrative || 'Anti-analysis check')}</strong></td>
      <td><span class="badge-sev NOTICE">${escapeHtml(countermeasure)}</span></td>
      <td><span class="ret-ok">Neutralized</span></td>
    `;
    elTbodyEvasions.prepend(tr);
  }

  // ── Interactive D3 v7 Behavioral Attack Tree (`tab-dag`) ────────────────
  function buildHierarchyData(dag) {
    const nodes = Array.isArray(dag?.nodes) ? dag.nodes : [];
    const byPid = new Map();
    nodes.forEach(n => byPid.set(n.pid, n));

    function makeProcessBranch(n, visited) {
      if (visited.has(n.pid)) return null;
      visited.add(n.pid);

      const children = [];

      // Child processes spawned by this PID
      const childPids = new Set(n.children || []);
      nodes.forEach(cand => {
        if (cand.ppid === n.pid && cand.pid !== n.pid) childPids.add(cand.pid);
      });
      childPids.forEach(cpid => {
        const childProc = byPid.get(cpid);
        if (childProc) {
          const branch = makeProcessBranch(childProc, visited);
          if (branch) children.push(branch);
        }
      });

      // (a) MITRE ATT&CK Threat Techniques
      const threatItems = Array.isArray(n.threat_items) ? n.threat_items : [];
      if (dagFilters.threats && (threatItems.length > 0 || (n.threats || 0) > 0)) {
        const tNodes = threatItems.length > 0
          ? threatItems.map(t => ({
              key: `threat-${n.pid}-${t.mitre_id}`,
              kind: 'threat',
              pid: n.pid,
              procName: n.name,
              title: t.mitre_id,
              sub: `${t.technique || 'Technique'} (${t.count || 1}x)`,
              severity: (t.severity || 'NOTICE').toUpperCase(),
              data: t
            }))
          : [{
              key: `threat-${n.pid}-summary`,
              kind: 'threat',
              pid: n.pid,
              procName: n.name,
              title: `${n.threats} MITRE IOCs`,
              sub: 'Behavioral detections',
              severity: n.score >= 75 ? 'CRITICAL' : 'SUSPICIOUS',
              data: { mitre_id: 'IOC', technique: 'Behavioral Detections', count: n.threats, score: n.score, narrative: 'Detected during trace.' }
            }];

        children.push({
          key: `grp-${n.pid}-threats`,
          kind: 'group',
          groupType: 'threats',
          pid: n.pid,
          title: `Threats (${tNodes.length})`,
          sub: 'MITRE ATT&CK techniques',
          children: tNodes
        });
      }

      // (b) Carved Memory Payloads
      const payloadItems = Array.isArray(n.payload_items) ? n.payload_items : [];
      if (dagFilters.payloads && (payloadItems.length > 0 || (n.payloads || 0) > 0)) {
        const pNodes = payloadItems.length > 0
          ? payloadItems.map((p, idx) => {
              const fname = (p.path || `dump_${idx}`).split('/').pop();
              const ent = (p.entropy !== null && p.entropy !== undefined) ? `H=${Number(p.entropy).toFixed(2)}` : 'W^X';
              return {
                key: `payload-${n.pid}-${p.path || idx}`,
                kind: 'payload',
                pid: n.pid,
                procName: n.name,
                title: fname,
                sub: `${formatBytes(p.size)} / ${ent}`,
                data: p
              };
            })
          : [{
              key: `payload-${n.pid}-summary`,
              kind: 'payload',
              pid: n.pid,
              procName: n.name,
              title: `W^X Payload (${n.payloads})`,
              sub: 'Carved executable region',
              data: { path: '', size: 0, entropy: null, sha256: '' }
            }];

        children.push({
          key: `grp-${n.pid}-payloads`,
          kind: 'group',
          groupType: 'payloads',
          pid: n.pid,
          title: `Payloads (${pNodes.length})`,
          sub: 'W^X memory extractions',
          children: pNodes
        });
      }

      // (c) Network Endpoints
      const conns = Array.isArray(n.conns) ? n.conns : [];
      if (dagFilters.network && conns.length > 0) {
        const cNodes = conns.map((c, idx) => ({
          key: `net-${n.pid}-${c.ip}:${c.port}-${idx}`,
          kind: 'network',
          pid: n.pid,
          procName: n.name,
          title: `${c.ip}:${c.port}`,
          sub: c.verdict || 'Endpoint',
          verdict: (c.verdict || 'BENIGN').toUpperCase(),
          data: c
        }));

        children.push({
          key: `grp-${n.pid}-network`,
          kind: 'group',
          groupType: 'network',
          pid: n.pid,
          title: `Network (${cNodes.length})`,
          sub: 'Outbound endpoints',
          children: cNodes
        });
      }

      return {
        key: `proc-${n.pid}`,
        kind: 'process',
        pid: n.pid,
        ppid: n.ppid,
        title: `${n.name} (${n.pid})`,
        sub: `Score ${n.score}/100, ${n.active ? 'active' : `exit ${n.exit_code ?? 0}`}`,
        score: n.score || 0,
        active: !!n.active,
        data: n,
        children: children.length > 0 ? children : undefined
      };
    }

    const visited = new Set();
    const rootChildren = [];
    // Attach top-level processes (ppid === 0 or ppid not present in nodes[])
    nodes.forEach(n => {
      if (!n.ppid || !byPid.has(n.ppid)) {
        const branch = makeProcessBranch(n, visited);
        if (branch) rootChildren.push(branch);
      }
    });
    // Fallback for any disconnected/cyclic nodes
    nodes.forEach(n => {
      if (!visited.has(n.pid)) {
        const branch = makeProcessBranch(n, visited);
        if (branch) rootChildren.push(branch);
      }
    });

    return {
      key: 'session-root',
      kind: 'root',
      title: currentTargetDisplay || (nodes[0]?.name || 'Target session'),
      sub: `Score ${dag.percolated_score}/100, ${nodes.length} process(es)`,
      score: dag.percolated_score || 0,
      data: dag,
      children: rootChildren
    };
  }

  function applyCollapseState(node) {
    if (node.children && node.children.length > 0) {
      node.children.forEach(applyCollapseState);
      if (collapsedDagKeys.has(node.data.key)) {
        node._children = node.children;
        node.children = null;
      }
    }
  }

  function getNodeColor(d) {
    const k = d.data.kind;
    if (k === 'root') return '#a3c9b2';
    if (k === 'process') {
      const s = d.data.score || 0;
      return s >= 75 ? '#e5484d' : s >= 25 ? '#a3c9b2' : '#79b992';
    }
    if (k === 'group') {
      if (d.data.groupType === 'threats') return '#e5484d';
      if (d.data.groupType === 'payloads') return '#b0bab3';
      return '#94b3a1';
    }
    if (k === 'threat') {
      return d.data.severity === 'CRITICAL' ? '#e5484d' : d.data.severity === 'SUSPICIOUS' ? '#a3c9b2' : '#94b3a1';
    }
    if (k === 'payload') return '#b0bab3';
    if (k === 'network') {
      return d.data.verdict === 'MALICIOUS' ? '#e5484d' : d.data.verdict === 'SUSPICIOUS' ? '#a3c9b2' : '#79b992';
    }
    return '#87958b';
  }

  function renderDagTopology(dag) {
    if (!elDagCanvas || !dag || !Array.isArray(dag.nodes) || dag.nodes.length === 0) return;

    if (elDagBadge) {
      elDagBadge.textContent = `Score ${dag.percolated_score}/100, ${dag.nodes.length} procs, ${dag.kill_chain_stages}/7 KC`;
    }
    if (elTabDagCount) elTabDagCount.textContent = dag.nodes.length;
    if (elHudDagScore) elHudDagScore.textContent = `DAG ${dag.percolated_score}/100`;

    if (typeof d3 === 'undefined') {
      elDagCanvas.innerHTML = `<div class="empty-state">D3 library not loaded.</div>`;
      return;
    }

    const treeData = buildHierarchyData(dag);
    const root = d3.hierarchy(treeData);
    applyCollapseState(root);

    const treeLayout = d3.tree().nodeSize([84, 290]);
    treeLayout(root);
    dagLastHierarchyNodes = root.descendants();

    const BOX_W = 224;
    const BOX_H = 58;

    elDagCanvas.innerHTML = '';
    const svg = d3.select(elDagCanvas)
      .append('svg')
      .attr('class', 'dag-svg');

    dagSvgSelection = svg;
    const gRoot = svg.append('g').attr('class', 'dag-zoom-layer');

    dagZoomBehavior = d3.zoom()
      .scaleExtent([0.25, 2.5])
      .on('zoom', (event) => {
        gRoot.attr('transform', event.transform);
      });

    svg.call(dagZoomBehavior);

    // Links using d3.linkHorizontal
    const linkGen = d3.linkHorizontal()
      .x(d => d.y)
      .y(d => d.x);

    gRoot.selectAll('.dag-link')
      .data(root.links())
      .enter()
      .append('path')
      .attr('class', d => {
        const tk = d.target.data.kind;
        const gt = d.target.data.groupType;
        if (tk === 'process') return 'dag-link link-process';
        if (tk === 'threat' || gt === 'threats') return 'dag-link link-threat';
        if (tk === 'payload' || gt === 'payloads') return 'dag-link link-payload';
        if (tk === 'network' || gt === 'network') return 'dag-link link-network';
        return 'dag-link';
      })
      .attr('d', d => linkGen({
        source: { x: d.source.x, y: d.source.y + BOX_W / 2 },
        target: { x: d.target.x, y: d.target.y - BOX_W / 2 }
      }));

    // Nodes
    const nodeGroups = gRoot.selectAll('.dag-node')
      .data(root.descendants())
      .enter()
      .append('g')
      .attr('class', d => `dag-node ${selectedDagNodeKey === d.data.key ? 'selected' : ''}`)
      .attr('data-node-key', d => d.data.key)
      .attr('transform', d => `translate(${d.y - BOX_W / 2}, ${d.x - BOX_H / 2})`)
      .on('click', (event, d) => {
        event.stopPropagation();
        selectedDagNodeKey = d.data.key;
        gRoot.selectAll('.dag-node').classed('selected', n => n.data.key === selectedDagNodeKey);
        openDagInspector(d);
      });

    // Main node rectangle
    nodeGroups.append('rect')
      .attr('class', 'dag-node-box')
      .attr('width', BOX_W)
      .attr('height', BOX_H)
      .attr('rx', 3);

    // Left semantic severity/category accent bar
    nodeGroups.append('rect')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', 3.5)
      .attr('height', BOX_H)
      .attr('fill', d => getNodeColor(d));

    // Kind tag (top right)
    nodeGroups.append('text')
      .attr('class', 'dag-node-badge')
      .attr('x', BOX_W - 10)
      .attr('y', 16)
      .attr('text-anchor', 'end')
      .attr('fill', d => getNodeColor(d))
      .text(d => {
        if (d.data.kind === 'root') return 'ROOT';
        if (d.data.kind === 'process') return `PID ${d.data.pid}`;
        if (d.data.kind === 'group') return 'BRANCH';
        if (d.data.kind === 'threat') return d.data.severity || 'IOC';
        if (d.data.kind === 'payload') return 'W^X';
        if (d.data.kind === 'network') return d.data.verdict || 'NET';
        return '';
      });

    // Primary title
    nodeGroups.append('text')
      .attr('class', 'dag-node-title')
      .attr('x', 12)
      .attr('y', 21)
      .text(d => {
        const t = String(d.data.title || '');
        return t.length > 21 ? `${t.slice(0, 19)}…` : t;
      });

    // Subtitle
    nodeGroups.append('text')
      .attr('class', 'dag-node-sub')
      .attr('x', 12)
      .attr('y', 39)
      .text(d => {
        const s = String(d.data.sub || '');
        return s.length > 30 ? `${s.slice(0, 28)}…` : s;
      });

    // Process score progress bar inside process/root nodes
    nodeGroups.filter(d => d.data.kind === 'process' || d.data.kind === 'root')
      .append('rect')
      .attr('x', 12)
      .attr('y', BOX_H - 9)
      .attr('width', BOX_W - 24)
      .attr('height', 3)
      .attr('fill', '#303732');

    nodeGroups.filter(d => d.data.kind === 'process' || d.data.kind === 'root')
      .append('rect')
      .attr('x', 12)
      .attr('y', BOX_H - 9)
      .attr('width', d => Math.max(0, Math.min(100, d.data.score || 0)) / 100 * (BOX_W - 24))
      .attr('height', 3)
      .attr('fill', d => getNodeColor(d));

    // Collapse / Expand handle on nodes that have children or _children
    const expandable = nodeGroups.filter(d => (d.children && d.children.length > 0) || (d._children && d._children.length > 0));
    const toggleBtn = expandable.append('g')
      .attr('class', 'dag-collapse-btn')
      .attr('transform', `translate(${BOX_W}, ${BOX_H / 2})`)
      .on('click', (event, d) => {
        event.stopPropagation();
        if (collapsedDagKeys.has(d.data.key)) {
          collapsedDagKeys.delete(d.data.key);
        } else {
          collapsedDagKeys.add(d.data.key);
        }
        renderDagTopology(authoritativeDag || buildLiveDagPayload());
      });

    toggleBtn.append('circle').attr('r', 8);
    toggleBtn.append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '0.35em')
      .text(d => (d._children ? '+' : '−'));

    fitDagToView(false);
  }

  function fitDagToView(animate = true) {
    if (!dagSvgSelection || !dagZoomBehavior || !elDagCanvas || dagLastHierarchyNodes.length === 0) return;
    const rect = elDagCanvas.getBoundingClientRect();
    const viewW = rect.width || 900;
    const viewH = rect.height || 500;

    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    dagLastHierarchyNodes.forEach(d => {
      const nx = d.y; // horizontal coordinate
      const ny = d.x; // vertical coordinate
      if (nx - 120 < minX) minX = nx - 120;
      if (nx + 120 > maxX) maxX = nx + 120;
      if (ny - 40 < minY) minY = ny - 40;
      if (ny + 40 > maxY) maxY = ny + 40;
    });

    const treeW = Math.max(240, maxX - minX);
    const treeH = Math.max(160, maxY - minY);
    const pad = 44;
    const scale = Math.min(1.15, Math.max(0.32, Math.min((viewW - pad * 2) / treeW, (viewH - pad * 2) / treeH)));
    const tx = viewW / 2 - ((minX + maxX) / 2) * scale;
    const ty = viewH / 2 - ((minY + maxY) / 2) * scale;
    const transform = d3.zoomIdentity.translate(tx, ty).scale(scale);

    if (animate) {
      dagSvgSelection.transition().duration(240).call(dagZoomBehavior.transform, transform);
    } else {
      dagSvgSelection.call(dagZoomBehavior.transform, transform);
    }
  }

  function openDagInspector(d) {
    if (!elDagInspector || !elDagInspBody || !elDagInspKind) return;
    const wasCollapsed = elDagInspector.classList.contains('collapsed');
    elDagInspector.classList.remove('collapsed');
    if (wasCollapsed) {
      setTimeout(() => fitDagToView(true), 240);
    }

    const info = d.data;
    elDagInspKind.textContent = info.kind.toUpperCase();

    if (info.kind === 'root') {
      const dag = info.data || {};
      elDagInspBody.innerHTML = `
        <div class="insp-section">
          <div class="insp-section-title">Session overview</div>
          <table class="insp-kv-table">
            <tr><th>Target</th><td class="mono">${escapeHtml(info.title)}</td></tr>
            <tr><th>Risk score</th><td class="mono">${escapeHtml(dag.percolated_score ?? 0)}/100</td></tr>
            <tr><th>Processes</th><td class="mono">${escapeHtml(dag.process_count ?? (dag.nodes?.length || 0))}</td></tr>
            <tr><th>Kill chain</th><td class="mono">${escapeHtml(dag.kill_chain_stages ?? 0)}/7 stages</td></tr>
          </table>
        </div>
      `;
      return;
    }

    if (info.kind === 'process') {
      const n = info.data || {};
      const threats = n.threat_items || [];
      const payloads = n.payload_items || [];
      const conns = n.conns || [];
      elDagInspBody.innerHTML = `
        <div class="insp-section">
          <div class="insp-section-title">Process telemetry</div>
          <table class="insp-kv-table">
            <tr><th>Executable</th><td class="mono">${escapeHtml(n.name)}</td></tr>
            <tr><th>PID / PPID</th><td class="mono">${escapeHtml(n.pid)} / ${escapeHtml(n.ppid)}</td></tr>
            <tr><th>State</th><td>${n.active ? 'Running' : `Exited (${escapeHtml(n.exit_code ?? 0)})`}</td></tr>
            <tr><th>Score</th><td class="mono">${escapeHtml(n.score ?? 0)}/100</td></tr>
            <tr><th>Counters</th><td class="mono">${escapeHtml(n.threats ?? 0)} IOCs, ${escapeHtml(n.payloads ?? 0)} dumps, ${conns.length} sockets</td></tr>
          </table>
        </div>
        <div class="insp-actions">
          <button type="button" class="btn btn-primary btn-sm" id="insp-act-filter-pid">Filter Syscalls by PID</button>
        </div>
        ${threats.length > 0 ? `
          <div class="insp-section">
            <div class="insp-section-title">MITRE techniques (${threats.length})</div>
            <div class="insp-item-list">
              ${threats.map(t => `<div class="insp-mini-row"><span class="mono">${escapeHtml(t.mitre_id)}</span><span>${escapeHtml(t.technique)} (${escapeHtml(t.count)}x)</span></div>`).join('')}
            </div>
          </div>
        ` : ''}
        ${payloads.length > 0 ? `
          <div class="insp-section">
            <div class="insp-section-title">Carved payloads (${payloads.length})</div>
            <div class="insp-item-list">
              ${payloads.map(p => `<div class="insp-mini-row"><span class="mono">${escapeHtml((p.path || '').split('/').pop())}</span><span class="mono">${formatBytes(p.size)}</span></div>`).join('')}
            </div>
          </div>
        ` : ''}
      `;
      document.getElementById('insp-act-filter-pid')?.addEventListener('click', () => {
        jumpToSyscallsByPid(n.pid);
      });
      return;
    }

    if (info.kind === 'group') {
      const items = d.children || d._children || [];
      elDagInspBody.innerHTML = `
        <div class="insp-section">
          <div class="insp-section-title">${escapeHtml(info.title)}</div>
          <table class="insp-kv-table">
            <tr><th>Parent PID</th><td class="mono">${escapeHtml(info.pid)}</td></tr>
            <tr><th>Category</th><td>${escapeHtml(info.groupType)}</td></tr>
            <tr><th>Items</th><td class="mono">${items.length}</td></tr>
          </table>
        </div>
        <div class="insp-section">
          <div class="insp-section-title">Branch members</div>
          <div class="insp-item-list">
            ${items.map(c => `<div class="insp-mini-row"><span class="mono">${escapeHtml(c.data.title)}</span><span>${escapeHtml(c.data.sub)}</span></div>`).join('')}
          </div>
        </div>
      `;
      return;
    }

    if (info.kind === 'threat') {
      const t = info.data || {};
      elDagInspBody.innerHTML = `
        <div class="insp-section">
          <div class="insp-section-title">MITRE ATT&amp;CK detection</div>
          <table class="insp-kv-table">
            <tr><th>MITRE ID</th><td class="mono">${escapeHtml(t.mitre_id)}</td></tr>
            <tr><th>Technique</th><td>${escapeHtml(t.technique)}</td></tr>
            <tr><th>Severity</th><td><span class="badge-sev ${escapeHtml((t.severity || 'NOTICE').toUpperCase())}">${escapeHtml(t.severity)}</span></td></tr>
            <tr><th>Hit count</th><td class="mono">${escapeHtml(t.count ?? 1)}</td></tr>
            <tr><th>Score weight</th><td class="mono">${escapeHtml(t.score ?? 0)}</td></tr>
            <tr><th>Process PID</th><td class="mono">${escapeHtml(info.pid)}</td></tr>
          </table>
        </div>
        <div class="insp-section">
          <div class="insp-section-title">Forensic narrative</div>
          <div class="insp-narrative">${escapeHtml(t.narrative || 'No additional narrative captured.')}</div>
        </div>
        <div class="insp-actions">
          <button type="button" class="btn btn-secondary btn-sm" id="insp-act-open-threats">View in Threat Radar</button>
          <button type="button" class="btn btn-secondary btn-sm" id="insp-act-filter-pid">Filter Syscalls by PID</button>
        </div>
      `;
      document.getElementById('insp-act-open-threats')?.addEventListener('click', () => switchTab('tab-threats'));
      document.getElementById('insp-act-filter-pid')?.addEventListener('click', () => jumpToSyscallsByPid(info.pid));
      return;
    }

    if (info.kind === 'payload') {
      const p = info.data || {};
      const entText = (p.entropy !== null && p.entropy !== undefined) ? Number(p.entropy).toFixed(2) : 'N/A';
      elDagInspBody.innerHTML = `
        <div class="insp-section">
          <div class="insp-section-title">Carved memory payload</div>
          <table class="insp-kv-table">
            <tr><th>Filename</th><td class="mono">${escapeHtml((p.path || info.title).split('/').pop())}</td></tr>
            <tr><th>Path</th><td class="mono">${escapeHtml(p.path || '—')}</td></tr>
            <tr><th>Size</th><td class="mono">${formatBytes(p.size)} (${escapeHtml(p.size ?? 0)} B)</td></tr>
            <tr><th>Entropy</th><td class="mono">${escapeHtml(entText)}</td></tr>
            <tr><th>SHA-256</th><td class="mono">${escapeHtml(p.sha256 || '—')}</td></tr>
            <tr><th>Process PID</th><td class="mono">${escapeHtml(info.pid)}</td></tr>
          </table>
        </div>
        <div class="insp-actions">
          <button type="button" class="btn btn-primary btn-sm" id="insp-act-open-hex">Open in Memory Hex</button>
          <button type="button" class="btn btn-secondary btn-sm" id="insp-act-filter-pid">Filter Syscalls by PID</button>
        </div>
      `;
      document.getElementById('insp-act-open-hex')?.addEventListener('click', () => {
        const matched = dumpedPayloads.find(dp => (p.path && dp.dump_path === p.path) || (p.sha256 && dp.sha256 === p.sha256))
          || (p.path ? { dump_path: p.path, payload_size: p.size || 0, sha256: p.sha256 || '' } : dumpedPayloads[0]);
        switchTab('tab-payloads');
        if (matched) loadHexView(matched);
      });
      document.getElementById('insp-act-filter-pid')?.addEventListener('click', () => jumpToSyscallsByPid(info.pid));
      return;
    }

    if (info.kind === 'network') {
      const c = info.data || {};
      elDagInspBody.innerHTML = `
        <div class="insp-section">
          <div class="insp-section-title">Network endpoint</div>
          <table class="insp-kv-table">
            <tr><th>Endpoint</th><td class="mono">${escapeHtml(`${c.ip}:${c.port}`)}</td></tr>
            <tr><th>Verdict</th><td><span class="badge-sev ${c.verdict === 'MALICIOUS' ? 'CRITICAL' : c.verdict === 'SUSPICIOUS' ? 'SUSPICIOUS' : 'NOTICE'}">${escapeHtml(c.verdict || 'BENIGN')}</span></td></tr>
            <tr><th>Process PID</th><td class="mono">${escapeHtml(info.pid)}</td></tr>
          </table>
        </div>
        <div class="insp-actions">
          <button type="button" class="btn btn-secondary btn-sm" id="insp-act-open-net">View in Network</button>
          <button type="button" class="btn btn-secondary btn-sm" id="insp-act-filter-pid">Filter Syscalls by PID</button>
        </div>
      `;
      document.getElementById('insp-act-open-net')?.addEventListener('click', () => switchTab('tab-network'));
      document.getElementById('insp-act-filter-pid')?.addEventListener('click', () => jumpToSyscallsByPid(info.pid));
    }
  }

  function jumpToSyscallsByPid(pid) {
    switchTab('tab-trace');
    showPreFlightHero(false);
    setPidFilter(pid);
  }

  if (elBtnCloseDagInsp) {
    elBtnCloseDagInsp.onclick = () => {
      elDagInspector?.classList.add('collapsed');
      setTimeout(() => fitDagToView(true), 240);
    };
  }
  if (elBtnDagZoomIn) {
    elBtnDagZoomIn.onclick = () => {
      if (dagSvgSelection && dagZoomBehavior) {
        dagSvgSelection.transition().duration(180).call(dagZoomBehavior.scaleBy, 1.25);
      }
    };
  }
  if (elBtnDagZoomOut) {
    elBtnDagZoomOut.onclick = () => {
      if (dagSvgSelection && dagZoomBehavior) {
        dagSvgSelection.transition().duration(180).call(dagZoomBehavior.scaleBy, 0.8);
      }
    };
  }
  if (elBtnDagFit) {
    elBtnDagFit.onclick = () => fitDagToView(true);
  }
  if (elBtnDagToggleAll) {
    elBtnDagToggleAll.onclick = () => {
      const dag = authoritativeDag || (liveDagNodes.size > 0 ? buildLiveDagPayload() : null);
      if (!dag) return;
      allBranchesCollapsed = !allBranchesCollapsed;
      collapsedDagKeys.clear();
      if (allBranchesCollapsed) {
        (dag.nodes || []).forEach(n => {
          collapsedDagKeys.add(`grp-${n.pid}-threats`);
          collapsedDagKeys.add(`grp-${n.pid}-payloads`);
          collapsedDagKeys.add(`grp-${n.pid}-network`);
        });
        elBtnDagToggleAll.textContent = 'Expand branches';
      } else {
        elBtnDagToggleAll.textContent = 'Collapse branches';
      }
      renderDagTopology(dag);
    };
  }

  document.querySelectorAll('.dag-filter-btn').forEach(btn => {
    btn.onclick = () => {
      const cat = btn.dataset.dagCat;
      if (!cat) return;
      dagFilters[cat] = !dagFilters[cat];
      btn.classList.toggle('active', dagFilters[cat]);
      const dag = authoritativeDag || (liveDagNodes.size > 0 ? buildLiveDagPayload() : null);
      if (dag) renderDagTopology(dag);
    };
  });

  // ── HUD & Metrics Update ────────────────────────────────────────────────
  function updateHUD(snap = false) {
    if (snap) {
      animStats.syscalls = statSyscalls;
      animStats.evasions = statEvasions;
      animStats.payloads = statPayloads;
      animStats.threats = statThreats;
      animStats.score = statScore;
    }

    const dispSys = Math.round(animStats.syscalls);
    const dispEva = Math.round(animStats.evasions);
    const dispPay = Math.round(animStats.payloads);
    const dispThr = Math.round(animStats.threats);
    const dispSco = Math.round(animStats.score);

    if (elPillSyscalls) elPillSyscalls.textContent = dispSys;
    if (elPillEvasions) elPillEvasions.textContent = dispEva;
    if (elPillPayloads) elPillPayloads.textContent = dispPay;
    if (elPillThreats) elPillThreats.textContent = dispThr;
    if (elPillKcProgress) elPillKcProgress.textContent = `${activeStages.size}/7 KC`;

    if (elTabThreatCount) elTabThreatCount.textContent = statThreats;
    if (elTabDumpCount) elTabDumpCount.textContent = statPayloads;
    if (elTabNetCount) elTabNetCount.textContent = statNetwork;
    if (elTabEvasionCount) elTabEvasionCount.textContent = statEvasions;

    if (elPillRiskScore) elPillRiskScore.textContent = `${dispSco}/100`;
    if (elPillRiskVerdict) {
      const label = statLevel.charAt(0) + statLevel.slice(1).toLowerCase();
      elPillRiskVerdict.textContent = label;
      elPillRiskVerdict.className = `metric-verdict ${statScore >= 75 ? 'tag-critical' : statScore >= 25 ? 'tag-suspicious' : 'tag-clean'}`;
    }

    if (elHeroRiskScore) elHeroRiskScore.textContent = dispSco;
    if (elHeroRiskVerdict) {
      const label = statLevel.charAt(0) + statLevel.slice(1).toLowerCase();
      elHeroRiskVerdict.textContent = label;
      elHeroRiskVerdict.className = `gauge-verdict ${statScore >= 75 ? 'tag-critical' : statScore >= 25 ? 'tag-suspicious' : 'tag-clean'}`;
    }

    if (elHeroRingFill) {
      const circum = 2 * Math.PI * 38;
      elHeroRingFill.style.strokeDashoffset = circum * (1 - (dispSco / 100));
      elHeroRingFill.style.stroke = statScore >= 75 ? 'var(--sev-critical)' : statScore >= 25 ? 'var(--accent)' : 'var(--sev-clean)';
    }

    if (elFooterStats) {
      elFooterStats.textContent = `${statSyscalls} syscalls, ${statEvasions} evasions, ${statPayloads} payloads`;
    }
  }

  // ── Non-Blocking Completion Handler ─────────────────────────────────────
  function finalizeAnalysis(exitCode, score, summary) {
    isRunning = false;
    setProgressActive(false, 100);
    updateStatus('ready', `Complete (exit ${exitCode})`);
    elBtnStart?.classList.remove('hidden');
    elBtnStop?.classList.add('hidden');

    statScore = Number(score) || 0;
    statLevel = summary?.threat_level || 'UNKNOWN';
    statSyscalls = summary?.syscalls ?? statSyscalls;
    statEvasions = summary?.evasions ?? statEvasions;
    statPayloads = summary?.payloads ?? statPayloads;
    statThreats = summary?.threats ?? statThreats;
    updateHUD(true);

    if (summary && summary.report_html) currentHtmlReport = summary.report_html;
    if (summary && summary.dag) {
      authoritativeDag = summary.dag;
      renderDagTopology(authoritativeDag);
    }
    if (summary && summary.syscalls && summary.duration_ms > 0) {
      const usPerCall = ((summary.duration_ms * 1000) / summary.syscalls).toFixed(1);
      const latEl = document.getElementById('hud-latency');
      if (latEl) latEl.textContent = `~${usPerCall} µs`;
    }

    // Build non-blocking Analysis Verdict Strip (NEVER auto-show #modal-completion)
    if (elVerdictStrip) {
      const sevKey = score >= 75 ? 'critical' : score >= 25 ? 'suspicious' : 'clean';
      const sevLabel = statLevel === 'CLEAN' ? 'No suspicious behavior observed' : statLevel.charAt(0) + statLevel.slice(1).toLowerCase();
      elVerdictStrip.className = `verdict-strip ${sevKey}`;

      if (elVerdictBadge) {
        elVerdictBadge.textContent = sevLabel;
        elVerdictBadge.className = `verdict-strip-badge tag-${sevKey}`;
      }
      if (elVerdictScore) elVerdictScore.textContent = `${score}/100`;

      const parts = [];
      if (statEvasions > 0) parts.push(`${statEvasions} evasion${statEvasions === 1 ? '' : 's'} neutralized`);
      if (statPayloads > 0) parts.push(`${statPayloads} W^X payload${statPayloads === 1 ? '' : 's'}`);
      if (statThreats > 0) parts.push(`${statThreats} IOCs (${activeStages.size}/7 kill-chain)`);

      if (elVerdictSummary) {
        if (parts.length > 0) {
          elVerdictSummary.textContent = `${parts.join(', ')}.`;
        } else {
          elVerdictSummary.textContent = `No categorized findings in this run (target exit ${exitCode}).`;
        }
      }
      if (elVerdictMetrics) {
        const dur = summary && summary.duration_ms ? `${summary.duration_ms.toFixed(1)} ms` : '0 ms';
        elVerdictMetrics.textContent = `${statSyscalls} syscalls, ${dur}`;
      }
      elVerdictStrip.classList.remove('hidden');
    }
  }

  if (elBtnVerdictDismiss) elBtnVerdictDismiss.onclick = () => elVerdictStrip?.classList.add('hidden');
  if (elBtnVerdictDag) elBtnVerdictDag.onclick = () => switchTab('tab-dag');
  if (elBtnVerdictReport) elBtnVerdictReport.onclick = openHtmlReport;

  if (elBtnCloseModal) elBtnCloseModal.onclick = () => elModalCompletion?.classList.add('hidden');
  if (elBtnModalClose) elBtnModalClose.onclick = () => elModalCompletion?.classList.add('hidden');

  // ── Bespoke Custom Dropdowns ────────────────────────────────────────────
  function closeAllCustomSelects(exceptEl = null) {
    document.querySelectorAll('.c-select').forEach(sel => {
      if (sel === exceptEl) return;
      sel.classList.remove('open');
      sel.querySelector('.c-select-menu')?.classList.add('hidden');
      sel.querySelector('.c-select-trigger')?.setAttribute('aria-expanded', 'false');
    });
  }

  function initCustomSelects() {
    document.querySelectorAll('.c-select').forEach(container => {
      const targetId = container.dataset.targetSelect;
      const nativeSelect = targetId ? document.getElementById(targetId) : null;
      const trigger = container.querySelector('.c-select-trigger');
      const menu = container.querySelector('.c-select-menu');
      const valSpan = container.querySelector('.c-select-val');
      const hintSpan = container.querySelector('.c-select-hint');
      const opts = container.querySelectorAll('.c-select-opt');
      if (!trigger || !menu) return;

      trigger.onclick = (e) => {
        e.stopPropagation();
        const willOpen = !container.classList.contains('open');
        closeAllCustomSelects(container);
        container.classList.toggle('open', willOpen);
        menu.classList.toggle('hidden', !willOpen);
        trigger.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      };

      opts.forEach(opt => {
        opt.onclick = (e) => {
          e.stopPropagation();
          const val = opt.dataset.value ?? '';
          const label = opt.dataset.label || opt.textContent.trim();
          const hint = opt.dataset.hint || '';
          opts.forEach(o => o.classList.toggle('active', o === opt));
          if (valSpan) valSpan.textContent = label;
          if (hintSpan) hintSpan.textContent = hint;
          if (nativeSelect) {
            nativeSelect.value = val;
            nativeSelect.dispatchEvent(new Event('change', { bubbles: true }));
          }
          closeAllCustomSelects();
        };
      });
    });

    document.addEventListener('click', () => closeAllCustomSelects());
  }

  // ── Dynamic Spotlight Walkthrough Tour & Shortcuts ──────────────────────
  const MANUAL_HIDE_KEY = 'systrap_hide_manual';
  const TOUR_STEPS = [
    {
      selector: '#tour-step-target',
      title: 'Choose a program',
      desc: 'Choose a saved program, enter an executable file path, or drop a file into the workspace (<code>Ctrl+K</code>).',
      placement: 'bottom'
    },
    {
      selector: '#tour-step-views',
      title: 'Explore the results',
      desc: 'Use the sidebar to inspect <strong>Syscall stream</strong> (<code>1</code>), <strong>Findings</strong> (<code>2</code>), <strong>Memory</strong> (<code>3</code>), <strong>Network</strong> (<code>4</code>), <strong>Evasions</strong> (<code>5</code>), and <strong>Process tree</strong> (<code>6</code>).',
      placement: 'right'
    },
    {
      selector: '#tour-step-policy',
      title: 'Analysis settings',
      desc: 'Choose how to inspect network traffic and handle evasion checks. Programs run in an isolated environment with a read-only root filesystem.',
      placement: 'right'
    },
    {
      selector: '#tour-step-actions',
      title: 'Run and save',
      desc: 'Click <strong>Start analysis</strong> (<code>Ctrl+Enter</code>) to begin tracing, open saved analysis reports, or revisit this guide via <strong>Guide</strong> (<code>?</code>).',
      placement: 'bottom-end'
    },
    {
      selector: '#tour-step-kpis',
      title: 'Run summary',
      desc: 'See the risk score, captured system calls, evasion checks and extracted files. Findings update as events arrive.',
      placement: 'bottom'
    },
    {
      selector: '#tour-step-stage',
      title: 'Inspect an event',
      desc: 'Filter captured syscalls by PID or category, select a row to inspect <code>x86-64</code> registers (<code>R</code>), inspect hex dumps, or explore the process tree.',
      placement: 'left-inside'
    }
  ];

  let tourActive = false;
  let tourIndex = 0;

  function syncTourCheckbox() {
    if (!elChkTourDontShow) return;
    try {
      elChkTourDontShow.checked = localStorage.getItem(MANUAL_HIDE_KEY) === '1';
    } catch (_) {}
  }

  function persistTourPref(hide) {
    try {
      if (hide) localStorage.setItem(MANUAL_HIDE_KEY, '1');
      else localStorage.removeItem(MANUAL_HIDE_KEY);
    } catch (_) {}
  }

  function buildTourDots() {
    if (!elTourDots) return;
    elTourDots.innerHTML = TOUR_STEPS.map((_, idx) =>
      `<span class="tour-dot ${idx === tourIndex ? 'active' : ''}"></span>`
    ).join('');
  }

  function positionTourStep(idx) {
    if (!tourActive || !elTourSpotlight || !elTourPopover) return;
    const step = TOUR_STEPS[idx] || TOUR_STEPS[0];
    const targetEl = document.querySelector(step.selector);
    if (!targetEl) return;

    const r = targetEl.getBoundingClientRect();
    const pad = step.placement === 'left-inside' ? 0 : 6;
    const spotTop = Math.max(4, r.top - pad);
    const spotLeft = Math.max(4, r.left - pad);
    const spotW = Math.min(window.innerWidth - spotLeft - 4, r.width + pad * 2);
    const spotH = Math.min(window.innerHeight - spotTop - 4, r.height + pad * 2);

    elTourSpotlight.style.top = `${spotTop}px`;
    elTourSpotlight.style.left = `${spotLeft}px`;
    elTourSpotlight.style.width = `${spotW}px`;
    elTourSpotlight.style.height = `${spotH}px`;

    // Measure popover placement accurately without offscreen clipping
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const popW = elTourPopover.offsetWidth || 348;
    const popH = elTourPopover.offsetHeight || 220;
    const gap = 16;

    let top = spotTop + spotH + gap;
    let left = spotLeft;

    if (step.placement === 'right') {
      left = spotLeft + spotW + gap;
      top = Math.min(vh - popH - 16, Math.max(16, spotTop + 4));
    } else if (step.placement === 'bottom-end') {
      left = spotLeft + spotW - popW;
      top = spotTop + spotH + gap;
    } else if (step.placement === 'left-inside') {
      left = spotLeft + Math.max(24, (spotW - popW) * 0.5);
      top = spotTop + Math.max(24, (spotH - popH) * 0.32);
    } else {
      left = spotLeft + (spotW - popW) * 0.5;
      top = spotTop + spotH + gap;
    }

    left = Math.max(14, Math.min(vw - popW - 14, left));
    top = Math.max(14, Math.min(vh - popH - 14, top));

    elTourPopover.style.left = `${left}px`;
    elTourPopover.style.top = `${top}px`;
  }

  function renderTourStep() {
    const step = TOUR_STEPS[tourIndex];
    if (!step) return;
    if (elTourStepBadge) {
      elTourStepBadge.textContent = `${String(tourIndex + 1).padStart(2, '0')} / ${String(TOUR_STEPS.length).padStart(2, '0')}`;
    }
    if (elTourTitle) elTourTitle.textContent = step.title;
    if (elTourDesc) elTourDesc.innerHTML = step.desc;
    if (elBtnTourPrev) elBtnTourPrev.disabled = (tourIndex === 0);
    if (elBtnTourNext) elBtnTourNext.textContent = (tourIndex === TOUR_STEPS.length - 1) ? 'Finish' : 'Next';
    buildTourDots();
    requestAnimationFrame(() => positionTourStep(tourIndex));
  }

  function startTour(startAt = 0) {
    if (!elTourLayer) return;
    closeAllCustomSelects();
    tourActive = true;
    tourIndex = Math.max(0, Math.min(TOUR_STEPS.length - 1, startAt));
    syncTourCheckbox();
    elTourLayer.classList.remove('hidden');
    renderTourStep();
  }

  function closeTour() {
    if (!elTourLayer) return;
    tourActive = false;
    if (elChkTourDontShow) {
      persistTourPref(!!elChkTourDontShow.checked);
    }
    elTourLayer.classList.add('hidden');
  }

  if (elBtnOpenManual) elBtnOpenManual.onclick = () => startTour(0);
  if (elBtnTourClose) elBtnTourClose.onclick = closeTour;
  if (elBtnTourSkip) elBtnTourSkip.onclick = closeTour;
  if (elTourBackdrop) elTourBackdrop.onclick = closeTour;
  if (elBtnTourPrev) {
    elBtnTourPrev.onclick = () => {
      if (tourIndex > 0) {
        tourIndex--;
        renderTourStep();
      }
    };
  }
  if (elBtnTourNext) {
    elBtnTourNext.onclick = () => {
      if (tourIndex < TOUR_STEPS.length - 1) {
        tourIndex++;
        renderTourStep();
      } else {
        closeTour();
      }
    };
  }
  if (elChkTourDontShow) {
    elChkTourDontShow.onchange = () => persistTourPref(!!elChkTourDontShow.checked);
  }
  window.addEventListener('resize', () => {
    if (tourActive) positionTourStep(tourIndex);
  });

  const TAB_KEYS = ['tab-trace', 'tab-threats', 'tab-payloads', 'tab-network', 'tab-evasions', 'tab-dag'];

  window.addEventListener('keydown', (e) => {
    const tag = document.activeElement?.tagName;
    const isTyping = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';

    if (e.key === 'Escape') {
      closeAllCustomSelects();
      closeTour();
      closePresetsDrawer();
      elModalCompletion?.classList.add('hidden');
      elRegsInspector?.classList.add('collapsed');
      if (elRegDrawerLabel) elRegDrawerLabel.textContent = 'Show registers';
      elDagInspector?.classList.add('collapsed');
      return;
    }

    if (tourActive) {
      if (e.key === 'ArrowRight') {
        e.preventDefault();
        elBtnTourNext?.click();
        return;
      }
      if (e.key === 'ArrowLeft') {
        e.preventDefault();
        elBtnTourPrev?.click();
        return;
      }
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (elPresetsDrawer?.classList.contains('open')) closePresetsDrawer();
      else openPresetsDrawer();
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      if (isRunning) stopAnalysis();
      else startAnalysis();
      return;
    }

    if (isTyping || e.ctrlKey || e.metaKey || e.altKey) return;

    if (e.key === '?') {
      e.preventDefault();
      if (tourActive) closeTour();
      else startTour(0);
      return;
    }

    if (e.key === 'r' || e.key === 'R') {
      e.preventDefault();
      toggleRegistersInspector();
      return;
    }

    const num = parseInt(e.key, 10);
    if (num >= 1 && num <= 6) {
      e.preventDefault();
      switchTab(TAB_KEYS[num - 1]);
    }
  });

  async function openHtmlReport() {
    if (!currentHtmlReport) { updateStatus('ready', 'Run an analysis to create a report'); return; }
    const tab = window.open('about:blank', '_blank');
    try {
      const response = await fetch('/api/open-report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: currentHtmlReport })
      });
      const result = await response.json();
      if (!response.ok || !result.success) throw new Error(result.error || 'Report unavailable');
      if (tab) { tab.opener = null; tab.location = result.url; }
      else updateStatus('ready', 'Allow pop-ups to open the report');
    } catch (e) {
      tab?.close();
      updateStatus('offline', 'Report unavailable: ' + e.message);
    }
  }

  if (elBtnReport) elBtnReport.onclick = openHtmlReport;
  if (elBtnModalOpenHtml) elBtnModalOpenHtml.onclick = openHtmlReport;

  function switchTab(targetId) {
    document.querySelectorAll('.seg-btn').forEach(b => {
      b.classList.toggle('active', b.dataset.tab === targetId);
    });
    document.querySelectorAll('.tab-view').forEach(p => {
      p.classList.toggle('active', p.id === targetId);
    });
    activeTab = targetId;
    if (targetId === 'tab-payloads' && dumpedPayloads.length > 0) {
      loadHexView(activePayload || dumpedPayloads[0]);
    }
    if (targetId === 'tab-dag') {
      const dag = authoritativeDag || (liveDagNodes.size > 0 ? buildLiveDagPayload() : null);
      if (dag) renderDagTopology(dag);
    }
  }

  document.querySelectorAll('.seg-btn').forEach(btn => {
    btn.onclick = () => switchTab(btn.dataset.tab);
  });

  document.querySelectorAll('.cat-btn').forEach(btn => {
    btn.onclick = () => {
      document.querySelectorAll('.cat-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeCategory = btn.dataset.cat;
      applySyscallFilters();
    };
  });

  document.querySelectorAll('.filter-pill').forEach(pill => {
    pill.onclick = () => {
      document.querySelectorAll('.filter-pill').forEach(p => p.classList.remove('active'));
      pill.classList.add('active');
      activePresetFilter = pill.dataset.filter;
      renderPresets();
    };
  });

  if (elFilterSyscalls) {
    let filterTimer = null;
    elFilterSyscalls.oninput = () => {
      if (filterTimer) clearTimeout(filterTimer);
      filterTimer = setTimeout(applySyscallFilters, 55);
    };
  }

  initCustomSelects();

  let hideManualOnBoot = false;
  try {
    hideManualOnBoot = localStorage.getItem(MANUAL_HIDE_KEY) === '1';
  } catch (_) {}
  if (!hideManualOnBoot) {
    setTimeout(() => startTour(0), 220);
  }

  fetch('/api/session').then(response => {
    if (!response.ok) throw new Error('Studio session unavailable');
    connectWebSocket();
    loadEngineStatus();
    loadPresets();
  }).catch(error => updateStatus('offline', error.message));
})();
