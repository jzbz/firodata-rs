// firodata-rs — Zero-dependency dotted-continent equirectangular world map
// Modeled on map.dcr.pw with Firo crimson (nodes), ember (Masternodes), and
// violet (IPv6) markers, wheel zoom, drag pan, hover tooltips, and layer filters.
(function () {
  'use strict';

  const CONTINENTS = [
    [[71,-156],[70,-128],[66,-95],[68,-74],[58,-64],[47,-52],[45,-66],[40,-74],[31,-81],[25,-81],[18,-94],[15,-97],[20,-105],[23,-110],[32,-117],[40,-124],[48,-125],[58,-138],[62,-148],[71,-156]],
    [[12,-71],[10,-61],[5,-52],[-5,-35],[-23,-41],[-34,-54],[-52,-69],[-44,-74],[-18,-70],[-5,-81],[2,-78],[8,-77],[12,-71]],
    [[37,-6],[34,10],[32,22],[31,33],[12,43],[11,51],[-1,42],[-26,33],[-34,26],[-34,19],[-22,14],[-5,9],[5,-4],[8,-13],[15,-17],[21,-17],[28,-12],[37,-6]],
    [[71,24],[68,40],[60,30],[54,38],[45,40],[40,28],[41,20],[37,15],[36,-6],[43,-9],[48,-5],[50,2],[58,5],[62,5],[71,24]],
    [[78,68],[80,105],[73,140],[66,170],[60,162],[52,142],[43,132],[35,127],[30,122],[22,108],[10,105],[8,98],[7,80],[20,72],[24,67],[25,57],[30,48],[40,50],[50,58],[62,62],[72,64],[78,68]],
    [[-11,131],[-12,142],[-20,149],[-28,153],[-38,146],[-38,140],[-32,134],[-31,115],[-22,114],[-14,127],[-11,131]],
    [[83,-30],[80,-18],[70,-22],[60,-44],[68,-52],[76,-58],[81,-45],[83,-30]],
    [[58,-5],[57,-2],[51,1],[50,-5],[54,-6],[58,-5]],
    [[45,142],[43,145],[35,140],[33,131],[37,137],[45,142]],
  ];

  const LON_MIN = -168, LON_MAX = 192, LAT_MIN = -56, LAT_MAX = 80;
  const NS = 'http://www.w3.org/2000/svg';
  const CRIMSON = '#f0566b', EMBER = '#f2a84b', VIOLET = '#b59bff';
  const MAX_ZOOM = 6;

  let isLandCached = null;
  function buildIsLand() {
    if (isLandCached) return isLandCached;
    const mW = 720, mH = 360;
    const cv = document.createElement('canvas');
    cv.width = mW; cv.height = mH;
    const mc = cv.getContext('2d');
    mc.fillStyle = '#fff';
    for (const poly of CONTINENTS) {
      mc.beginPath();
      poly.forEach(([lat, lon], i) => {
        const mx = (lon + 180) / 360 * mW;
        const my = (90 - lat) / 180 * mH;
        if (i === 0) mc.moveTo(mx, my); else mc.lineTo(mx, my);
      });
      mc.closePath();
      mc.fill();
    }
    const data = mc.getImageData(0, 0, mW, mH).data;
    isLandCached = (lon, lat) => {
      const mx = Math.floor((lon + 180) / 360 * mW);
      const my = Math.floor((90 - lat) / 180 * mH);
      if (mx < 0 || mx >= mW || my < 0 || my >= mH) return false;
      return data[(my * mW + mx) * 4 + 3] > 128;
    };
    return isLandCached;
  }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"]/g,
      (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  }

  function renderMap(host, allNodes, filterMode) {
    if (host._firoAbort) host._firoAbort.abort();
    const ac = new AbortController();
    host._firoAbort = ac;
    const signal = ac.signal;

    const nodes = allNodes.filter((n) => {
      if (!n || (n.lat === 0 && n.lon === 0)) return false;
      if (filterMode === 'mn') return n.is_masternode;
      if (filterMode === 'v4') return n.net_type === 'ipv4';
      if (filterMode === 'v6') return n.net_type === 'ipv6';
      return true;
    });

    host.innerHTML = '';
    const W = host.clientWidth || 1000;
    const H = host.clientHeight || 460;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const light = document.documentElement.dataset.theme === 'light';
    const solo = nodes.length === 1;

    const baseX = (lon) => ((((lon - LON_MIN) % 360) + 360) % 360) / (LON_MAX - LON_MIN) * W;
    const baseY = (lat) => (LAT_MAX - lat) / (LAT_MAX - LAT_MIN) * H;

    const cv = document.createElement('canvas');
    cv.width = W * dpr; cv.height = H * dpr;
    cv.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;';
    host.appendChild(cv);
    const ctx = cv.getContext('2d');
    ctx.scale(dpr, dpr);

    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;';
    host.appendChild(svg);

    const tip = document.createElement('div');
    tip.className = 'map-tip';
    tip.hidden = true;
    host.appendChild(tip);

    const isLand = buildIsLand();
    const landPts = [];
    const step = 4.0;
    for (let lat = LAT_MIN; lat <= LAT_MAX; lat += step) {
      for (let lon = LON_MIN; lon <= LON_MAX; lon += step) {
        const wLon = ((lon + 180) % 360 + 360) % 360 - 180;
        if (isLand(wLon, lat)) landPts.push([baseX(lon), baseY(lat)]);
      }
    }

    let k = solo ? 2.4 : 1.0;
    let tx = solo ? W / 2 - baseX(nodes[0].lon) * k : 0;
    let ty = solo ? H / 2 - baseY(nodes[0].lat) * k : 0;

    // Build persistent SVG markers and attach hover/click listeners once per renderMap()
    // so pan/zoom frames update attributes in place without DOM teardown or listener growth.
    const markers = nodes.map((n) => {
      const bx = baseX(n.lon);
      const by = baseY(n.lat);
      const color = n.is_masternode ? EMBER : (n.net_type === 'ipv6' ? VIOLET : CRIMSON);

      const g = document.createElementNS(NS, 'g');
      g.style.cursor = 'pointer';

      const halo = document.createElementNS(NS, 'circle');
      halo.setAttribute('r', solo ? '11' : '6.5');
      halo.setAttribute('fill', color);
      halo.setAttribute('fill-opacity', '0.24');
      g.appendChild(halo);

      const dot = document.createElementNS(NS, 'circle');
      dot.setAttribute('r', solo ? '4.5' : '3');
      dot.setAttribute('fill', color);
      g.appendChild(dot);

      g.addEventListener('mouseenter', () => {
        const sx = bx * k + tx;
        const sy = by * k + ty;
        const loc = [n.city, n.country_name].filter(Boolean).join(', ') || 'Unknown location';
        const role = n.is_masternode ? 'Masternode' : 'Full Node';
        tip.innerHTML = `<div class="mono" style="font-weight:600">${esc(n.key)}</div>` +
          `<div style="color:var(--muted)">${esc(loc)} · ${esc(role)}</div>` +
          `<div class="mono" style="font-size:11px;margin-top:2px">${esc(n.user_agent || 'Unknown')} · ${Number(n.latency_ms).toLocaleString('en-US')}ms</div>`;
        tip.hidden = false;
        tip.style.left = Math.min(W - 240, Math.max(10, sx + 12)) + 'px';
        tip.style.top = Math.min(H - 80, Math.max(10, sy - 20)) + 'px';
      }, { signal });
      g.addEventListener('mouseleave', () => { tip.hidden = true; }, { signal });
      g.addEventListener('click', () => {
        window.location.href = '/map/node/' + encodeURIComponent(n.key);
      }, { signal });

      svg.appendChild(g);
      return { bx, by, g, halo, dot };
    });

    function clamp() {
      if (k <= 1) { k = 1; tx = 0; ty = 0; return; }
      tx = Math.min(0, Math.max(W - W * k, tx));
      ty = Math.min(0, Math.max(H - H * k, ty));
    }

    let rafId = 0;
    signal.addEventListener('abort', () => {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
    });

    function draw() {
      rafId = 0;
      clamp();
      ctx.clearRect(0, 0, W, H);
      ctx.fillStyle = light ? 'rgba(100, 35, 50, 0.20)' : 'rgba(255, 224, 232, 0.16)';
      const r = Math.max(1.2, 1.55 * Math.sqrt(k));
      ctx.beginPath();
      for (let i = 0; i < landPts.length; i++) {
        const sx = landPts[i][0] * k + tx;
        const sy = landPts[i][1] * k + ty;
        if (sx < -4 || sx > W + 4 || sy < -4 || sy > H + 4) continue;
        ctx.moveTo(sx + r, sy);
        ctx.arc(sx, sy, r, 0, Math.PI * 2);
      }
      ctx.fill();

      for (let i = 0; i < markers.length; i++) {
        const m = markers[i];
        const sx = m.bx * k + tx;
        const sy = m.by * k + ty;
        if (sx < -12 || sx > W + 12 || sy < -12 || sy > H + 12) {
          m.g.style.display = 'none';
          continue;
        }
        m.g.style.display = '';
        const xs = sx.toFixed(1);
        const ys = sy.toFixed(1);
        m.halo.setAttribute('cx', xs);
        m.halo.setAttribute('cy', ys);
        m.dot.setAttribute('cx', xs);
        m.dot.setAttribute('cy', ys);
      }
    }

    function scheduleDraw() {
      if (!rafId) {
        rafId = requestAnimationFrame(draw);
      }
    }

    // Zoom controls
    const controls = document.createElement('div');
    controls.className = 'map-zoom';
    const zoomBy = (factor, cx, cy) => {
      const next = Math.min(MAX_ZOOM, Math.max(1, k * factor));
      const ratio = next / k;
      tx = cx - (cx - tx) * ratio;
      ty = cy - (cy - ty) * ratio;
      k = next;
      scheduleDraw();
    };
    const mkBtn = (label, fn) => {
      const b = document.createElement('button');
      b.type = 'button'; b.textContent = label;
      b.addEventListener('click', fn, { signal });
      return b;
    };
    controls.appendChild(mkBtn('+', () => zoomBy(1.4, W / 2, H / 2)));
    controls.appendChild(mkBtn('−', () => zoomBy(1 / 1.4, W / 2, H / 2)));
    controls.appendChild(mkBtn('↺', () => { k = 1; tx = 0; ty = 0; scheduleDraw(); }));
    host.appendChild(controls);

    host.addEventListener('wheel', (e) => {
      e.preventDefault();
      const rect = host.getBoundingClientRect();
      zoomBy(e.deltaY < 0 ? 1.25 : 0.8, e.clientX - rect.left, e.clientY - rect.top);
    }, { passive: false, signal });

    let dragging = false, sx0 = 0, sy0 = 0, tx0 = 0, ty0 = 0;
    host.addEventListener('pointerdown', (e) => {
      if (e.target.closest('button')) return;
      dragging = true; sx0 = e.clientX; sy0 = e.clientY; tx0 = tx; ty0 = ty;
      host.classList.add('is-dragging');
    }, { signal });
    window.addEventListener('pointermove', (e) => {
      if (!dragging) return;
      tx = tx0 + (e.clientX - sx0);
      ty = ty0 + (e.clientY - sy0);
      scheduleDraw();
    }, { signal });
    window.addEventListener('pointerup', () => {
      dragging = false;
      host.classList.remove('is-dragging');
    }, { signal });

    draw();
  }

  window.FiroWorldMap = {
    mount(host, nodes) {
      let currentFilter = 'all';
      const redraw = () => renderMap(host, nodes, currentFilter);
      redraw();
      window.addEventListener('resize', redraw);
      window.addEventListener('firo:theme', redraw);
      document.querySelectorAll('[data-map-filter]').forEach((btn) => {
        btn.addEventListener('click', () => {
          currentFilter = btn.dataset.mapFilter || 'all';
          document.querySelectorAll('[data-map-filter]').forEach((b) => b.classList.remove('active'));
          btn.classList.add('active');
          redraw();
        });
      });
    },
  };
})();
