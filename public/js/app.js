// firodata-rs — Zero-bundler native ES module enhancements:
// brand title auto-fit, theme toggle, live /ws indicator, map mount, and interactive tools forms.

// 0. Auto-fit long instance brand titles in the 248px sidebar
const brandNameEl = document.querySelector('.brand .name');
function fitBrandName() {
  if (!brandNameEl) return;
  brandNameEl.classList.remove('is-wrapped');
  brandNameEl.style.fontSize = '';
  brandNameEl.removeAttribute('title');
  const avail = brandNameEl.clientWidth;
  const needed = brandNameEl.scrollWidth;
  if (avail <= 0 || needed <= avail) return;
  const fullText = (brandNameEl.textContent || '').trim();
  const scaled = Math.floor(((17 * avail) / needed) * 2) / 2;
  if (scaled >= 12) {
    brandNameEl.style.fontSize = `${scaled}px`;
    if (brandNameEl.scrollWidth > brandNameEl.clientWidth && scaled - 0.5 >= 11.5) {
      brandNameEl.style.fontSize = `${scaled - 0.5}px`;
    }
    if (brandNameEl.scrollWidth > brandNameEl.clientWidth) {
      brandNameEl.classList.add('is-wrapped');
      brandNameEl.style.fontSize = '';
      if (fullText) brandNameEl.title = fullText;
    }
  } else {
    brandNameEl.classList.add('is-wrapped');
    if (fullText) brandNameEl.title = fullText;
  }
}
fitBrandName();
if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(fitBrandName).catch(() => {});
}
if (typeof window.addEventListener === 'function') {
  window.addEventListener('resize', fitBrandName);
}

// 1. Dark / light theme toggle
const themeBtn = document.querySelector('[data-theme-toggle]');
function syncThemeGlyph() {
  if (!themeBtn) return;
  const light = document.documentElement.dataset.theme === 'light';
  themeBtn.textContent = light ? '☀' : '☾';
}
syncThemeGlyph();
if (themeBtn) {
  themeBtn.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('theme', next); } catch (_) {}
    syncThemeGlyph();
    window.dispatchEvent(new CustomEvent('firo:theme', { detail: next }));
  });
}

// 2. Mount world map when present
const mapEl = document.getElementById('world-map');
const mapDataEl = document.getElementById('world-map-data');
if (mapEl && mapDataEl && window.FiroWorldMap) {
  try {
    const nodes = JSON.parse(mapDataEl.textContent || '[]');
    window.FiroWorldMap.mount(mapEl, nodes);
  } catch (err) {
    console.error('Failed mounting world map:', err);
  }
}

// 3. Live Mempool auto-refresh (/mempool) backed by /api/v1/mempool + /ws events
const mempoolRoot = document.querySelector('[data-mempool-live]');
const TX_TYPE_LABELS = {
  0: 'Standard',
  1: 'ProRegTx',
  2: 'ProUpServTx',
  3: 'ProUpRegTx',
  4: 'ProUpRevTx',
  5: 'CbTx',
  6: 'QuorumCommit',
  7: 'Spork',
  8: 'Lelantus',
  9: 'Spark V1',
  10: 'Spark Name',
  11: 'Spark V2',
};

function fmtInt(n) {
  return Math.max(0, Math.trunc(Number(n) || 0)).toLocaleString('en-US');
}

function fmtFiro(sat) {
  const n = Math.max(0, Math.trunc(Number(sat) || 0));
  const whole = Math.floor(n / 1e8);
  const frac = String(n % 1e8).padStart(8, '0');
  return `${whole.toLocaleString('en-US')}.${frac}`;
}

function shortHash(hexStr) {
  const s = String(hexStr || '');
  return s.length <= 18 ? s : `${s.slice(0, 10)}…${s.slice(-8)}`;
}

function fmtUtc(ts) {
  const n = Number(ts) || 0;
  if (!n) return '—';
  return new Date(n * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
}

function renderMempool(snap) {
  if (!mempoolRoot || !snap || typeof snap !== 'object') return;
  const countEl = mempoolRoot.querySelector('[data-mp-count]');
  const bytesEl = mempoolRoot.querySelector('[data-mp-bytes]');
  const feesEl = mempoolRoot.querySelector('[data-mp-fees]');
  const islockEl = mempoolRoot.querySelector('[data-mp-islock]');
  const panelEl = document.querySelector('[data-mp-panel]');
  if (!panelEl) return;

  if (countEl) countEl.textContent = fmtInt(snap.tx_count);
  if (bytesEl) bytesEl.textContent = fmtInt(snap.total_bytes);
  if (feesEl) feesEl.textContent = fmtFiro(snap.total_fees_sat);
  if (islockEl) islockEl.textContent = fmtInt(snap.islock_count);

  const txs = Array.isArray(snap.txs) ? snap.txs : [];
  if (txs.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = 'Mempool is currently empty — waiting for new transactions over P2P.';
    panelEl.replaceChildren(empty);
    return;
  }

  const wrap = document.createElement('div');
  wrap.className = 'table-wrap';
  const table = document.createElement('table');
  table.className = 'data';

  const thead = document.createElement('thead');
  const headRow = document.createElement('tr');
  for (const [label, cls] of [
    ['Txid', ''],
    ['Type', ''],
    ['Total Out (FIRO)', 'num'],
    ['Fee (FIRO)', 'num'],
    ['Size', 'num'],
    ['First Seen', ''],
  ]) {
    const th = document.createElement('th');
    if (cls) th.className = cls;
    th.textContent = label;
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');
  for (const tx of txs) {
    const tr = document.createElement('tr');

    const tdTxid = document.createElement('td');
    tdTxid.className = 'mono';
    const a = document.createElement('a');
    a.className = 'link';
    const txidStr = String(tx.txid || '');
    a.href = `/tx/${encodeURIComponent(txidStr)}`;
    a.textContent = shortHash(txidStr);
    tdTxid.appendChild(a);
    tr.appendChild(tdTxid);

    const tdType = document.createElement('td');
    const typeBadge = document.createElement('span');
    typeBadge.className = 'badge';
    typeBadge.textContent = TX_TYPE_LABELS[tx.tx_type] || 'Special';
    tdType.appendChild(typeBadge);
    if (tx.is_locked) {
      tdType.appendChild(document.createTextNode(' '));
      const lockBadge = document.createElement('span');
      lockBadge.className = 'badge badge-green';
      lockBadge.textContent = 'ISLOCK';
      tdType.appendChild(lockBadge);
    }
    if (tx.spark_mints > 0) {
      tdType.appendChild(document.createTextNode(' '));
      const mintBadge = document.createElement('span');
      mintBadge.className = 'badge badge-crimson';
      mintBadge.textContent = `${fmtInt(tx.spark_mints)} Spark Mint`;
      tdType.appendChild(mintBadge);
    }
    tr.appendChild(tdType);

    const tdOut = document.createElement('td');
    tdOut.className = 'num';
    tdOut.textContent = fmtFiro(tx.total_out_sat);
    tr.appendChild(tdOut);

    const tdFee = document.createElement('td');
    tdFee.className = 'num';
    tdFee.textContent = fmtFiro(tx.fee_sat);
    tr.appendChild(tdFee);

    const tdSize = document.createElement('td');
    tdSize.className = 'num';
    tdSize.textContent = `${fmtInt(tx.size)} B`;
    tr.appendChild(tdSize);

    const tdSeen = document.createElement('td');
    tdSeen.className = 'mono text-muted';
    tdSeen.style.fontSize = '12px';
    tdSeen.textContent = fmtUtc(tx.first_seen);
    tr.appendChild(tdSeen);

    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
  panelEl.replaceChildren(wrap);
}

let mpRefreshTimer = null;
let mpInFlight = false;
let mpDirty = false;

async function refreshMempoolNow() {
  if (!mempoolRoot) return;
  if (mpInFlight) {
    mpDirty = true;
    return;
  }
  mpInFlight = true;
  try {
    const resp = await fetch('/api/v1/mempool', { cache: 'no-store' });
    if (resp.ok) {
      renderMempool(await resp.json());
    }
  } catch (_) {
    // Ignore transient network errors; next WS event or reconnect will refresh.
  } finally {
    mpInFlight = false;
    if (mpDirty) {
      mpDirty = false;
      scheduleMempoolRefresh();
    }
  }
}

function scheduleMempoolRefresh() {
  if (!mempoolRoot || mpRefreshTimer !== null) return;
  mpRefreshTimer = setTimeout(() => {
    mpRefreshTimer = null;
    refreshMempoolNow();
  }, 400);
}

if (mempoolRoot) {
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      scheduleMempoolRefresh();
    }
  });
}

// 4. Live WebSocket feed (/ws) — updates live status pill, sidebar heights & soft-refreshes /mempool
const liveLabel = document.querySelector('[data-ws-label]');
const syncDotEl = document.querySelector('[data-sync-dot]');
const syncLabelEl = document.querySelector('[data-sync-label]');
const indexedHeightEl = document.querySelector('[data-indexed-height]');
const headerHeightEl = document.querySelector('[data-header-height]');
let knownHeaderHeight = 0;
let wsConnectedOnce = false;

function applyLiveHeights(indexedHeight, headerHeight, syncingFlag) {
  const idx = Number.isFinite(indexedHeight) ? Math.max(0, Math.trunc(indexedHeight)) : 0;
  if (Number.isFinite(headerHeight) && headerHeight >= 0) {
    knownHeaderHeight = Math.max(knownHeaderHeight, Math.trunc(headerHeight));
  }
  if (idx > knownHeaderHeight) {
    knownHeaderHeight = idx;
  }
  if (liveLabel) {
    liveLabel.textContent = idx > 0 ? `Block #${fmtInt(idx)}` : 'Live';
  }
  if (indexedHeightEl) {
    indexedHeightEl.textContent = fmtInt(idx);
  }
  if (headerHeightEl && knownHeaderHeight > 0) {
    headerHeightEl.textContent = fmtInt(knownHeaderHeight);
  }
  const syncing =
    typeof syncingFlag === 'boolean'
      ? syncingFlag
      : knownHeaderHeight > 0 && idx < knownHeaderHeight;
  if (syncDotEl) {
    syncDotEl.classList.toggle('syncing', syncing);
  }
  if (syncLabelEl) {
    syncLabelEl.textContent = syncing ? 'Syncing' : 'Synced';
  }
}

function connectWs() {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${location.host}/ws`);
  ws.addEventListener('open', () => {
    if (liveLabel && (!liveLabel.textContent || liveLabel.textContent === 'Reconnecting…')) {
      liveLabel.textContent = 'Live';
    }
    if (wsConnectedOnce && mempoolRoot) {
      scheduleMempoolRefresh();
    }
    wsConnectedOnce = true;
  });
  ws.addEventListener('message', (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'hello') {
        applyLiveHeights(
          Number(msg.indexed_height),
          Number(msg.header_height),
          typeof msg.syncing === 'boolean' ? msg.syncing : undefined,
        );
      } else if (msg.type === 'new_block') {
        applyLiveHeights(Number(msg.height), undefined, undefined);
        if (mempoolRoot) scheduleMempoolRefresh();
      } else if (msg.type === 'chain_lock') {
        if (liveLabel) liveLabel.textContent = `ChainLock #${fmtInt(msg.height)}`;
      } else if (msg.type === 'mempool_tx' || msg.type === 'instant_send_lock') {
        if (mempoolRoot) scheduleMempoolRefresh();
      }
    } catch (_) {}
  });
  ws.addEventListener('close', () => {
    if (liveLabel) liveLabel.textContent = 'Reconnecting…';
    setTimeout(connectWs, 5000);
  });
}
if (liveLabel && typeof WebSocket !== 'undefined') {
  connectWs();
}

// 5. Interactive Tools page forms (raw tx decode, broadcast, verify message)
function wireJsonForm(formId, outId, endpoint) {
  const form = document.getElementById(formId);
  const out = document.getElementById(outId);
  if (!form || !out) return;
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    out.hidden = false;
    out.textContent = 'Working…';
    const body = Object.fromEntries(new FormData(form).entries());
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const text = await resp.text();
      try {
        const data = JSON.parse(text);
        out.textContent = JSON.stringify(data, null, 2);
      } catch (_) {
        const detail = text.trim() || resp.statusText || 'request failed';
        out.textContent = `HTTP ${resp.status}: ${detail}`;
      }
    } catch (err) {
      out.textContent = `Request failed: ${err}`;
    }
  });
}
wireJsonForm('tool-decode-form', 'tool-decode-out', '/api/v1/tools/decode');
wireJsonForm('tool-broadcast-form', 'tool-broadcast-out', '/api/v1/tools/broadcast');
wireJsonForm('tool-verify-form', 'tool-verify-out', '/api/v1/tools/verify-message');
