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

function fmtUsdPrice(usd) {
  const n = Number(usd);
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n >= 10000) return `$${Math.round(n).toLocaleString('en-US')}`;
  if (n >= 1) {
    return `$${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }
  return `$${n.toFixed(4)}`;
}

function applyLivePrice(firoUsd, firoBtc) {
  if (typeof document.querySelectorAll !== 'function') return;
  if (Number.isFinite(firoUsd) && firoUsd > 0) {
    const text = fmtUsdPrice(firoUsd);
    for (const el of document.querySelectorAll('[data-firo-usd]')) {
      el.textContent = text;
    }
  }
  if (Number.isFinite(firoBtc) && firoBtc > 0) {
    const text = firoBtc.toFixed(8);
    for (const el of document.querySelectorAll('[data-firo-btc]')) {
      el.textContent = text;
    }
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
        if (msg.firo_usd != null || msg.firo_btc != null) {
          applyLivePrice(Number(msg.firo_usd), Number(msg.firo_btc));
        }
      } else if (msg.type === 'price') {
        applyLivePrice(Number(msg.firo_usd), Number(msg.firo_btc));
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

// 6. Ctrl+K / Cmd+K Spotlight command palette & universal search
(function initCommandPalette() {
  const scrim = document.getElementById('cmd-palette');
  const input = document.getElementById('cmd-input');
  const list = document.getElementById('cmd-list');
  const escBtn = document.getElementById('cmd-esc');
  const chordToast = document.getElementById('cmd-chord');
  const kbdHint = document.querySelector('[data-cmd-kbd]');
  const topSearchForm = document.querySelector('.topbar .search');
  const topSearchInput = topSearchForm ? topSearchForm.querySelector('input[name="q"]') : null;

  const isApple = typeof navigator !== 'undefined'
    && /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '');
  if (kbdHint) {
    kbdHint.textContent = isApple ? '⌘K' : '^K';
  }
  if (!scrim || !input || !list) return;

  const STATIC_ITEMS = [
    { title: 'Dashboard', subtitle: 'Overview, latest blocks, mempool & Spark KPIs', href: '/', group: 'Pages', chip: 'Page', chord: 'd', keywords: 'home overview main' },
    { title: 'Blocks', subtitle: 'Browse FiroPoW, MTP & Legacy blocks', href: '/blocks', group: 'Pages', chip: 'Page', chord: 'b', keywords: 'chain height firopow mtp' },
    { title: 'Mempool', subtitle: 'Live unconfirmed transactions & InstantSend locks', href: '/mempool', group: 'Pages', chip: 'Page', chord: 'm', keywords: 'unconfirmed islock pending' },
    { title: 'Spark Shielded Pool', subtitle: 'Live Spark pool balance, flows & recent mint/spend events', href: '/spark', group: 'Pages', chip: 'Page', chord: 'p', keywords: 'spark privacy pool shielded mint spend' },
    { title: 'Spark Names', subtitle: 'On-chain Spark alias directory & search', href: '/names', group: 'Pages', chip: 'Page', chord: 's', keywords: 'alias spark privacy directory' },
    { title: 'Rich List', subtitle: 'Top funded transparent addresses & balance distribution', href: '/richlist', group: 'Pages', chip: 'Page', chord: 'r', keywords: 'richlist wealth distribution top holders' },
    { title: 'Masternodes', subtitle: 'Deterministic Masternode List & LLMQ quorums', href: '/masternodes', group: 'Pages', chip: 'Page', chord: 'l', keywords: 'mn llmq chainlock evo' },
    { title: 'Charts', subtitle: 'Historical issuance, fees, Spark mints & difficulty', href: '/charts', group: 'Pages', chip: 'Page', chord: 'c', keywords: 'graphs metrics' },
    { title: 'World Map', subtitle: 'Global P2P node & Masternode distribution', href: '/map', group: 'Network', chip: 'Map', chord: 'w', keywords: 'geo peers globe' },
    { title: 'Nodes', subtitle: 'Searchable directory of reachable P2P nodes', href: '/map/nodes', group: 'Network', chip: 'Nodes', chord: 'n', keywords: 'peers onion tor' },
    { title: 'Tools — Decode / Broadcast / Verify', subtitle: 'Decode raw tx hex, broadcast to P2P & verify message', href: '/tools', group: 'Tools & Actions', chip: 'Tools', keywords: 'rawtx broadcast verify message signature' },
    { title: 'API Reference', subtitle: 'REST /api/v1 & live WebSocket documentation', href: '/api', group: 'Tools & Actions', chip: 'API', keywords: 'json rest websocket' },
    { title: 'Toggle Dark / Light Theme', subtitle: 'Switch color scheme immediately', action: 'theme', group: 'Tools & Actions', chip: 'Theme', dot: 'alt', keywords: 'dark light mode appearance' },
    { title: 'Firo Documentation', subtitle: 'docs.firo.one — opens in a new tab', href: 'https://docs.firo.one/', external: true, group: 'Tools & Actions', chip: '↗', keywords: 'docs guide help reference' },
  ];
  const CHORD_ROUTES = new Map(
    STATIC_ITEMS.filter((it) => it.chord).map((it) => [it.chord, it]),
  );
  const CHORD_KEYS_HINT = STATIC_ITEMS
    .filter((it) => it.chord)
    .map((it) => it.chord.toUpperCase())
    .join(' ');

  let items = [];
  let selectedIdx = 0;
  let chordPending = false;
  let chordTimer = null;

  function clearChord() {
    chordPending = false;
    if (chordTimer !== null) {
      clearTimeout(chordTimer);
      chordTimer = null;
    }
    if (chordToast) chordToast.hidden = true;
  }

  function currentTipHeight() {
    const el = document.querySelector('[data-indexed-height]');
    const digits = (el?.textContent || '').replace(/[^\d]/g, '');
    return digits ? Number(digits) : null;
  }

  function detectChainEntity(q) {
    if (/^\d{1,9}$/.test(q)) {
      const h = Number(q);
      return {
        title: `Open Block #${fmtInt(h)}`,
        subtitle: `/block/${q}`,
        href: `/block/${q}`,
        group: 'Direct Lookup',
        chip: 'Block',
        dot: 'accent',
      };
    }
    if (/^[0-9a-fA-F]{64}$/.test(q)) {
      return {
        title: `Inspect Hash ${q.slice(0, 12)}…${q.slice(-8)}`,
        subtitle: 'Resolve block hash or transaction ID via /search',
        href: `/search?q=${encodeURIComponent(q)}`,
        group: 'Direct Lookup',
        chip: 'Hash / Tx',
        dot: 'accent',
      };
    }
    if (/^(a|Z|3|4|T|EXX|EXT|EXD|EXR)[1-9A-HJ-NP-Za-km-z]{24,42}$/.test(q)) {
      return {
        title: `Inspect Address ${q.slice(0, 14)}…${q.slice(-6)}`,
        subtitle: 'Open Firo address summary & history via /search',
        href: `/search?q=${encodeURIComponent(q)}`,
        group: 'Direct Lookup',
        chip: 'Address',
        dot: 'accent',
      };
    }
    if (/^(\d{1,3}\.){3}\d{1,3}(:\d+)?$/.test(q) || /^\[?[0-9a-fA-F:]+:[0-9a-fA-F:]+\]?(:\d+)?$/.test(q) || q.toLowerCase().includes('.onion')) {
      return {
        title: `Inspect Node ${q}`,
        subtitle: 'Lookup peer in crawled P2P network map via /search',
        href: `/search?q=${encodeURIComponent(q)}`,
        group: 'Direct Lookup',
        chip: 'Node',
        dot: 'accent',
      };
    }
    return null;
  }

  function buildItems(raw) {
    const q = (raw || '').trim();
    const ql = q.toLowerCase();
    const out = [];

    if (q) {
      const entity = detectChainEntity(q);
      if (entity) out.push(entity);
    }

    const tip = currentTipHeight();
    const tipItem = tip !== null
      ? {
          title: `Latest Block (#${fmtInt(tip)})`,
          subtitle: `Jump to current indexed tip -> /block/${tip}`,
          href: `/block/${tip}`,
          group: 'Tools & Actions',
          chip: 'Tip',
          dot: 'alt',
          keywords: 'latest tip head best block',
        }
      : null;

    const toolsIdx = STATIC_ITEMS.findIndex((it) => it.group === 'Tools & Actions');
    const catalog = tipItem
      ? [
          ...STATIC_ITEMS.slice(0, toolsIdx >= 0 ? toolsIdx : STATIC_ITEMS.length),
          tipItem,
          ...STATIC_ITEMS.slice(toolsIdx >= 0 ? toolsIdx : STATIC_ITEMS.length),
        ]
      : STATIC_ITEMS;

    const curPath = typeof window !== 'undefined' && window.location ? window.location.pathname : '';
    const qlNorm = ql.replace(/\s+/g, ' ');
    const scored = [];
    for (let i = 0; i < catalog.length; i += 1) {
      const item = catalog[i];
      const titleL = item.title.toLowerCase();
      const chordExact = Boolean(item.chord && (qlNorm === `g${item.chord}` || qlNorm === `g ${item.chord}`));
      const hay = `${titleL} ${(item.subtitle || '').toLowerCase()} ${(item.keywords || '').toLowerCase()} ${(item.href || '').toLowerCase()}`;
      if (!ql || chordExact || hay.includes(ql)) {
        const rank = !ql ? 0 : chordExact ? 0 : titleL.startsWith(ql) ? 1 : titleL.includes(ql) ? 2 : 3;
        scored.push({
          rank,
          order: i,
          item: {
            ...item,
            chip: !q && item.href && item.href === curPath ? 'Current' : item.chip,
          },
        });
      }
    }
    if (ql) {
      scored.sort((a, b) => a.rank - b.rank || a.order - b.order);
    }
    for (const entry of scored) out.push(entry.item);

    if (q && !out.some((x) => x.group === 'Direct Lookup')) {
      out.push({
        title: `Search explorer for "${q}"`,
        subtitle: `/search?q=${q}`,
        href: `/search?q=${encodeURIComponent(q)}`,
        group: 'Direct Lookup',
        chip: '↵',
        dot: 'accent',
      });
    }

    return out;
  }

  function updateSelectedVisuals() {
    const rows = list.querySelectorAll('.cmd-row');
    rows.forEach((row, i) => {
      const isSel = i === selectedIdx;
      row.classList.toggle('selected', isSel);
      row.setAttribute('aria-selected', isSel ? 'true' : 'false');
    });
  }

  function runItem(item) {
    if (!item) return;
    closePalette();
    if (item.action === 'theme') {
      if (themeBtn) themeBtn.click();
      return;
    }
    if (item.external && item.href) {
      if (typeof window.open === 'function') {
        window.open(item.href, '_blank', 'noopener,noreferrer');
      }
      return;
    }
    if (item.href && window.location) {
      window.location.assign(item.href);
    }
  }

  function renderList(query) {
    items = buildItems(query);
    selectedIdx = Math.max(0, Math.min(selectedIdx, Math.max(0, items.length - 1)));
    list.textContent = '';

    let lastGroup = null;
    items.forEach((item, idx) => {
      if (item.group !== lastGroup) {
        lastGroup = item.group;
        const g = document.createElement('div');
        g.className = 'cmd-group';
        g.textContent = item.group;
        list.appendChild(g);
      }

      const row = document.createElement('button');
      row.type = 'button';
      row.className = `cmd-row${idx === selectedIdx ? ' selected' : ''}`;
      row.setAttribute('role', 'option');
      row.setAttribute('aria-selected', idx === selectedIdx ? 'true' : 'false');

      const main = document.createElement('div');
      main.className = 'cmd-row-main';

      const head = document.createElement('div');
      head.className = 'cmd-row-head';

      const dot = document.createElement('span');
      dot.className = `cmd-dot${item.dot ? ` ${item.dot}` : ''}`;
      head.appendChild(dot);

      const title = document.createElement('span');
      title.className = 'cmd-row-title';
      title.textContent = item.title;
      head.appendChild(title);
      main.appendChild(head);

      if (item.subtitle) {
        const sub = document.createElement('span');
        sub.className = 'cmd-row-sub';
        sub.textContent = item.subtitle;
        main.appendChild(sub);
      }
      row.appendChild(main);

      if (item.chip) {
        const chip = document.createElement('span');
        chip.className = 'cmd-chip';
        chip.textContent = item.chip;
        row.appendChild(chip);
      }

      row.addEventListener('mouseenter', () => {
        selectedIdx = idx;
        updateSelectedVisuals();
      });
      row.addEventListener('click', () => runItem(item));
      list.appendChild(row);
    });
  }

  function openPalette(prefill) {
    clearChord();
    const initial = typeof prefill === 'string'
      ? prefill
      : (topSearchInput && topSearchInput.value ? topSearchInput.value : '');
    scrim.hidden = false;
    input.value = initial;
    selectedIdx = 0;
    renderList(initial);
    if (typeof input.focus === 'function') input.focus();
    if (initial && typeof input.select === 'function') input.select();
  }

  function closePalette() {
    scrim.hidden = true;
    if (typeof input.blur === 'function') input.blur();
  }

  if (topSearchForm) {
    topSearchForm.addEventListener('click', (e) => {
      e.preventDefault();
      openPalette();
    });
  }
  if (topSearchInput) {
    topSearchInput.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown' || (e.key === 'Enter' && !topSearchInput.value.trim())) {
        e.preventDefault();
        openPalette();
      }
    });
  }

  input.addEventListener('input', () => {
    selectedIdx = 0;
    renderList(input.value);
  });

  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (items.length > 0) {
        selectedIdx = (selectedIdx + 1) % items.length;
        updateSelectedVisuals();
        const active = list.querySelectorAll('.cmd-row')[selectedIdx];
        if (active && typeof active.scrollIntoView === 'function') {
          active.scrollIntoView({ block: 'nearest' });
        }
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (items.length > 0) {
        selectedIdx = (selectedIdx - 1 + items.length) % items.length;
        updateSelectedVisuals();
        const active = list.querySelectorAll('.cmd-row')[selectedIdx];
        if (active && typeof active.scrollIntoView === 'function') {
          active.scrollIntoView({ block: 'nearest' });
        }
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (items[selectedIdx]) runItem(items[selectedIdx]);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      closePalette();
    }
  });

  if (escBtn) {
    escBtn.addEventListener('click', closePalette);
  }
  scrim.addEventListener('click', (e) => {
    if (e.target === scrim) closePalette();
  });

  if (typeof document.addEventListener === 'function') {
    document.addEventListener('click', () => {
      if (chordPending) clearChord();
    });
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'k' || e.key === 'K')) {
        e.preventDefault();
        clearChord();
        if (scrim.hidden) openPalette();
        else closePalette();
        return;
      }
      if (e.key === 'Escape') {
        if (!scrim.hidden) {
          e.preventDefault();
          closePalette();
        } else if (chordPending) {
          e.preventDefault();
          clearChord();
        }
        return;
      }
      if (!scrim.hidden || e.ctrlKey || e.metaKey || e.altKey) return;

      const active = document.activeElement;
      const tag = (active?.tagName || '').toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || active?.isContentEditable) {
        return;
      }

      if (e.key === '/') {
        e.preventDefault();
        clearChord();
        openPalette('');
        return;
      }

      if (e.repeat) return;
      const key = (e.key || '').toLowerCase();
      if (chordPending) {
        clearChord();
        const target = CHORD_ROUTES.get(key);
        if (target) {
          e.preventDefault();
          runItem(target);
        }
        return;
      }
      if (key === 'g') {
        e.preventDefault();
        chordPending = true;
        if (chordToast) {
          chordToast.textContent = `G … ${CHORD_KEYS_HINT}`;
          chordToast.hidden = false;
        }
        chordTimer = setTimeout(clearChord, 1000);
      }
    });
  }
})();
