(() => {
  'use strict';

  const csrfMeta = document.querySelector('meta[name="tsubasa-csrf"]');
  const CSRF = csrfMeta ? csrfMeta.content : '';

  const state = {
    refreshMs: 2000,
    hideIP: true,
    timer: null,
    lastOverview: null,
    expandedPaths: new Set(),
    busyNodes: new Set(),
    activeSettingsNode: null,
    activeFlowsNode: null,
    activeLogsNode: null,
    logsTimer: null,
    lastFlows: [],
    lastLogsArr: [],
    lastLogsText: '',
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtBytes(n) {
    const v = Number(n) || 0;
    if (v < 1024) return `${v.toFixed(0)} B`;
    if (v < 1048576) return `${(v / 1024).toFixed(1)} KB`;
    if (v < 1073741824) return `${(v / 1048576).toFixed(2)} MB`;
    return `${(v / 1073741824).toFixed(2)} GB`;
  }

  function fmtBps(n) {
    const v = Number(n) || 0;
    if (v < 1024) return `${v.toFixed(0)} B/s`;
    if (v < 1048576) return `${(v / 1024).toFixed(1)} KB/s`;
    return `${(v / 1048576).toFixed(2)} MB/s`;
  }

  function fmtMBFromKB(kb) {
    return `${((Number(kb) || 0) / 1024).toFixed(1)} MB`;
  }

  function fmtUptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const rs = s % 60;
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${rs}s`;
    return `${rs}s`;
  }

  function fmtMS(ms) {
    const n = Number(ms);
    if (!Number.isFinite(n) || n <= 0) return '-';
    return n < 10 ? `${n.toFixed(1)}ms` : `${Math.round(n)}ms`;
  }

  function toast(msg, kind = 'ok', ms = 3200) {
    const wrap = $('toastWrap');
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    wrap.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, ms);
  }

  async function apiGet(url) {
    const res = await fetch(url, { cache: 'no-store' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  async function apiPost(url, payload) {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Tsubasa-CSRF': CSRF,
      },
      body: JSON.stringify(payload || {}),
    });
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch { data = { error: text }; }
    if (!res.ok) {
      throw new Error(data.error || data.output || text || `HTTP ${res.status}`);
    }
    return data;
  }

  // Theme
  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', theme === 'light' ? '#f1f5f9' : '#0b0f17');
    localStorage.setItem('tsubasa_theme', theme);
  }

  function initTheme() {
    const saved = localStorage.getItem('tsubasa_theme');
    if (saved === 'light' || saved === 'dark') {
      applyTheme(saved);
    } else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
      applyTheme('light');
    } else {
      applyTheme('dark');
    }
  }

  // Hide-IP Privacy Mode (ON by default)
  const EYE_OPEN_SVG = '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle>';
  const EYE_OFF_SVG = '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"></path><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"></path><path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"></path><line x1="1" y1="1" x2="23" y2="23"></line>';

  function applyPrivacy(hide) {
    state.hideIP = !!hide;
    localStorage.setItem('tsubasa_hide_ip', state.hideIP ? 'true' : 'false');
    const btn = $('privacyBtn');
    const icon = $('privacyIcon');
    if (btn) {
      btn.classList.toggle('active', state.hideIP);
      btn.setAttribute('aria-pressed', state.hideIP ? 'true' : 'false');
      btn.title = state.hideIP ? '当前已隐藏 IP（点击显示）' : '当前已显示 IP（点击隐藏）';
    }
    if (icon) {
      icon.innerHTML = state.hideIP ? EYE_OFF_SVG : EYE_OPEN_SVG;
    }
    const exitsEl = $('f_exits');
    if (exitsEl) {
      exitsEl.classList.toggle('masked-input', state.hideIP);
    }
  }

  function initPrivacy() {
    const saved = localStorage.getItem('tsubasa_hide_ip');
    applyPrivacy(saved !== 'false');
  }

  function maskPublicIPs(input) {
    const str = String(input ?? '');
    if (!state.hideIP || !str) return str;
    // Mask IPv4 except 127.0.0.1 and tunnel internal 10.9.x.x
    let out = str.replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, (m, a, b) => {
      if (m === '127.0.0.1') return m;
      if (a === '10' && b === '9') return m;
      const octs = m.split('.').map(Number);
      if (octs.some((n) => n > 255)) return m;
      return '•••.•••.•••';
    });
    // Mask bracketed IPv6 except [::1]
    out = out.replace(/\[([0-9a-fA-F:]+)\]/g, (m, addr) => {
      if (!addr.includes(':') || addr === '::1') return m;
      return '[•••]';
    });
    // Mask bare IPv6 (guard against matching HH:MM:SS timestamps)
    out = out.replace(/\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b/g, (m) => {
      if (m === '::1' || m === '::') return m;
      const hasDouble = m.includes('::');
      const hasHex = /[a-fA-F]/.test(m);
      const colons = (m.match(/:/g) || []).length;
      if (!hasDouble && !hasHex && colons < 3) return m;
      return '•••';
    });
    return out;
  }

  function formatEndpoint(ep) {
    const raw = String(ep || '').trim();
    if (!raw || !state.hideIP) return raw;
    if (raw.startsWith('[')) {
      const idx = raw.indexOf(']:');
      if (idx > 0) {
        const host = raw.slice(1, idx);
        const port = raw.slice(idx + 2);
        return host === '::1' ? raw : `•••:${port}`;
      }
      return '•••';
    }
    const lastColon = raw.lastIndexOf(':');
    if (lastColon > 0) {
      const host = raw.slice(0, lastColon);
      const port = raw.slice(lastColon + 1);
      if (host === '127.0.0.1' || host === 'localhost') return raw;
      if (/^10\.9\.\d+\.\d+$/.test(host)) return raw;
      return `•••.•••.•••:${port}`;
    }
    return '•••.•••.•••';
  }

  function toggleHideIP() {
    applyPrivacy(!state.hideIP);
    if (state.lastOverview) renderOverview(state.lastOverview);
    if (state.activeFlowsNode) renderFlowsList();
    if (state.activeLogsNode) renderLogsList(state.lastLogsArr);
    toast(state.hideIP ? '已隐藏服务器 IP' : '已显示服务器 IP', 'ok', 1800);
  }

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  }

  // Sparkline SVG
  function buildSparkline(history) {
    const pts = Array.isArray(history) ? history : [];
    const w = 240;
    const h = 34;
    if (pts.length < 2) {
      return `<svg class="sparkline" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
        <line x1="0" y1="${h - 2}" x2="${w}" y2="${h - 2}" stroke="var(--border)" stroke-width="1"/>
      </svg>`;
    }
    let maxVal = 1024;
    for (const p of pts) {
      if (p.up > maxVal) maxVal = p.up;
      if (p.down > maxVal) maxVal = p.down;
    }
    const step = w / Math.max(pts.length - 1, 1);
    const toPath = (key) => pts.map((p, i) => {
      const x = (i * step).toFixed(1);
      const y = (h - 2 - ((Number(p[key]) || 0) / maxVal) * (h - 5)).toFixed(1);
      return `${i === 0 ? 'M' : 'L'}${x},${y}`;
    }).join(' ');
    const downLine = toPath('down');
    const upLine = toPath('up');
    const downArea = `${downLine} L${w},${h} L0,${h} Z`;
    return `<svg class="sparkline" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      <path d="${downArea}" fill="var(--emerald-soft)"/>
      <path d="${downLine}" fill="none" stroke="var(--emerald)" stroke-width="1.6" vector-effect="non-scaling-stroke"/>
      <path d="${upLine}" fill="none" stroke="var(--cyan)" stroke-width="1.4" vector-effect="non-scaling-stroke"/>
    </svg>`;
  }

  function stateMeta(s) {
    switch (s) {
      case 'running': return { label: '运行中', cls: 'badge-ok', dot: 'dot-ok' };
      case 'waiting': return { label: '等待握手', cls: 'badge-warn', dot: 'dot-warn' };
      case 'error': return { label: '异常', cls: 'badge-err', dot: 'dot-err' };
      default: return { label: '已停止', cls: 'badge-off', dot: 'dot-off' };
    }
  }

  function renderOverview(data) {
    state.lastOverview = data;
    const sum = data.summary || {};
    const panel = data.panel || {};
    const sys = data.system || {};
    const settings = data.settings || {};

    $('connDot').className = 'pulse-dot dot-ok';
    const d = new Date(data.timestamp || Date.now());
    $('connText').textContent = `已同步 ${d.toTimeString().slice(0, 8)}`;

    $('sumOnline').textContent = `${sum.running || 0} / ${sum.total || 0}`;
    const subParts = [];
    if (sum.waiting) subParts.push(`等待 ${sum.waiting}`);
    if (sum.error) subParts.push(`异常 ${sum.error}`);
    if (sum.stopped) subParts.push(`停止 ${sum.stopped}`);
    $('sumOnlineSub').textContent = subParts.length ? subParts.join(' · ') : '全部正常';

    $('sumDown').textContent = `↓ ${fmtBps(sum.total_down_bps)}`;
    $('sumUp').textContent = `↑ ${fmtBps(sum.total_up_bps)}`;
    $('sumRSS').textContent = fmtMBFromKB(sum.total_rss_kb);
    $('sumCPU').textContent = `CPU ${(Number(sum.total_cpu_pct) || 0).toFixed(1)}% · 上限 ${settings.go_mem_limit || '96MiB'}`;

    $('sumPanel').textContent = `${fmtMBFromKB(panel.rss_kb)} · PID ${panel.pid || '-'}`;
    $('sumSys').textContent = `可用 ${fmtMBFromKB(sys.mem_available_kb)} · 负载 ${(Number(sys.load1) || 0).toFixed(2)}`;

    const bootBadges = [];
    bootBadges.push(`<span class="badge ${settings.autostart_sidecar ? 'badge-ok' : 'badge-off'}">Sidecar自启 ${settings.autostart_sidecar ? 'ON' : 'OFF'}</span>`);
    bootBadges.push(`<span class="badge ${settings.autostart_webui ? 'badge-ok' : 'badge-off'}">WebUI自启 ${settings.autostart_webui ? 'ON' : 'OFF'}</span>`);
    $('bootBadges').innerHTML = bootBadges.join('');

    const grid = $('nodesGrid');
    const nodes = Array.isArray(data.nodes) ? data.nodes : [];
    if (nodes.length === 0) {
      grid.innerHTML = `<div class="empty-state">未在配置目录中发现 <code>yamabiko-*.toml</code> 节点文件</div>`;
      return;
    }

    // Always clear placeholder empty-state banner once nodes are ready.
    grid.querySelectorAll('.empty-state').forEach((el) => el.remove());

    // Preserve existing cards in place to avoid flicker on 2s polls.
    const existingIds = new Set();
    const children = Array.from(grid.children);
    for (const n of nodes) {
      existingIds.add(n.id);
      let card = children.find((el) => el.dataset && el.dataset.node === n.id);
      if (!card) {
        card = document.createElement('article');
        card.className = 'node-card';
        card.dataset.node = n.id;
        grid.appendChild(card);
      }
      card.className = `node-card state-${n.state}`;
      card.innerHTML = renderNodeCardInner(n);
      bindCardEvents(card, n);
    }
    grid.querySelectorAll('.node-card').forEach((el) => {
      if (!existingIds.has(el.dataset.node)) el.remove();
    });
  }

  function renderNodeCardInner(n) {
    const sm = stateMeta(n.state);
    const busy = state.busyNodes.has(n.id);
    const st = n.stats || null;
    const proc = n.proc || null;

    const securedBadge = st && st.secured
      ? `<span class="badge badge-ok">🔒 已加密</span>`
      : (n.running ? `<span class="badge badge-warn">未建立会话</span>` : '');
    const verBadge = n.version ? `<span class="badge badge-indigo">${esc(n.version)}</span>` : '';
    const lookLabel = n.look && n.look !== 'none' ? n.look.toUpperCase() : (n.obfs_enabled ? 'OBFS' : '裸传');
    const socksBadge = n.socks_port
      ? `<span class="meta-pill">${esc(n.socks_listen)} ${n.socks_ok ? '<span class="c-down">✓</span>' : '<span class="c-err">✗</span>'}</span>`
      : '';
    const ctrlBadge = n.control_addr
      ? `<span class="meta-pill">ctrl:${esc(n.control_addr.replace(/^127\.0\.0\.1:/, ''))}${n.control_via ? ` (${esc(n.control_via)})` : ''}</span>`
      : '';

    let alertHTML = '';
    if (n.pending_restart && n.pending_restart.length > 0) {
      alertHTML += `<div class="alert alert-warn">🔄 部分热改设置需重启生效：<code>${esc(n.pending_restart.join(', '))}</code></div>`;
    }
    if (n.pending_problem) {
      alertHTML += `<div class="alert alert-error">⚠️ 设置应用提示：${esc(maskPublicIPs(n.pending_problem))}</div>`;
    }
    if (n.waiting && n.waiting.problem) {
      alertHTML += `<div class="alert alert-warn">⏳ 等待连接 ${esc(n.waiting.name || '')}：${esc(maskPublicIPs(n.waiting.problem))}</div>`;
    }
    if (n.error) {
      alertHTML += `<div class="alert alert-error">控制接口错误：${esc(maskPublicIPs(n.error))}</div>`;
    }

    const rttMain = st ? fmtMS(st.rtt_ms) : '-';
    const rttSub = st ? `min ${fmtMS(st.min_rtt_ms)}` : '';
    const lossText = st ? `${Number(st.loss_pct || 0).toFixed(2)}%` : '-';
    const lossCls = st && st.loss_pct >= 5 ? 'c-err' : (st && st.loss_pct >= 1 ? 'c-warn' : '');
    const bwText = st ? `${Number(st.btlbw_mbps || 0).toFixed(1)} Mbps` : '-';
    const fecText = st ? `${st.recovered || 0} / ${st.delivered || 0}` : '-';
    const wireText = st ? `${st.max_wire || '-'}` : '-';
    const winText = st ? `${st.window_lo || 0}-${st.window_hi || 0}` : '-';

    const rssBytes = proc ? proc.rss_kb * 1024 : 0;
    const limitBytes = n.mem_limit_bytes || 96 * 1024 * 1024;
    const pct = Math.min(100, Math.round((rssBytes / limitBytes) * 100));
    const fillCls = pct >= 85 ? 'err' : (pct >= 65 ? 'warn' : '');

    const resHTML = proc ? `
      <div class="res-box">
        <div class="res-head">
          <span class="tabular">内存 ${fmtMBFromKB(proc.rss_kb)} / ${Math.round(limitBytes / 1048576)} MB (${pct}%)</span>
          <span class="tabular">CPU ${Number(proc.cpu_pct || 0).toFixed(1)}% · ${Number(proc.cpu_sec || 0).toFixed(1)}s</span>
        </div>
        <div class="progress-track"><div class="progress-fill ${fillCls}" style="width:${pct}%"></div></div>
        <div class="res-tags">
          <span>PID:${proc.pid}</span>
          <span>FD:${proc.fd_count}</span>
          <span>Thr:${proc.threads}</span>
          <span>Vm:${fmtMBFromKB(proc.vm_size_kb)}</span>
          <span>Up:${fmtUptime(proc.uptime_sec)}</span>
          <span>${esc(proc.uid)}:${esc(proc.gid)}</span>
        </div>
      </div>
    ` : `<div class="res-tags"><span>进程未运行 · 内存上限 ${Math.round(limitBytes / 1048576)} MB</span></div>`;

    let pathsHTML = '';
    if (Array.isArray(n.paths) && n.paths.length > 0) {
      const expanded = state.expandedPaths.has(n.id);
      const aliveCount = n.paths.filter((p) => !p.dead).length;
      const items = expanded ? `<div class="paths-grid">${n.paths.map((p) => {
        const cls = p.dead ? 'path-dead' : (p.active ? 'path-active' : '');
        const flags = [
          p.active ? '<span class="c-down">TX</span>' : '',
          p.active_in ? '<span class="c-up">RX</span>' : '',
          p.dead ? '<span class="c-err">DEAD</span>' : '',
        ].filter(Boolean).join(' ') || '<span style="color:var(--text-dim)">IDLE</span>';
        const lossOut = p.loss != null ? `${(p.loss * 100).toFixed(1)}%` : '-';
        const lossIn = p.loss_in != null ? `${(p.loss_in * 100).toFixed(1)}%` : '-';
        return `<div class="path-pill ${cls}">
          <div class="path-head"><span>#${p.id}</span><span>${flags}</span></div>
          <div>RTT ${p.rtt_ms || 0}ms · 丢 ${lossOut}/${lossIn}</div>
          <div style="color:var(--text-dim)">包 ${p.sent || 0}/${p.received || 0}</div>
        </div>`;
      }).join('')}</div>` : '';
      pathsHTML = `<div>
        <button type="button" class="paths-toggle" data-action="toggle-paths">
          <span>多路状态矩阵（存活 ${aliveCount}/${n.paths.length}）</span>
          <span>${expanded ? '收起 ▲' : '展开 ▼'}</span>
        </button>
        ${items}
      </div>`;
    }

    return `
      <div class="node-head">
        <div class="node-title-wrap">
          <div class="node-name-row">
            <span class="node-name">${esc(n.display_name || n.id)}</span>
            <span class="node-id-tag">${esc(n.id)}</span>
          </div>
          <div class="status-row">
            <span class="badge ${sm.cls}"><span class="pulse-dot ${sm.dot}"></span>${sm.label}</span>
            ${securedBadge}
            ${verBadge}
            <span class="badge badge-cyan">${esc(n.transport)} · ${esc(lookLabel)} · ${n.config_paths || 1}路</span>
            ${n.fec_enabled ? '<span class="badge badge-ok">FEC</span>' : ''}
            ${n.cc_enabled ? '<span class="badge badge-warn">CC</span>' : ''}
            ${n.max_rate ? `<span class="badge badge-off">${esc(n.max_rate)}</span>` : ''}
          </div>
        </div>
        <label class="switch" title="${n.running ? '停止节点' : '启动节点'}">
          <input type="checkbox" data-action="switch" ${n.running ? 'checked' : ''} ${busy ? 'disabled' : ''}>
          <span class="slider"></span>
        </label>
      </div>

      <div class="meta-line">
        ${n.endpoint ? `<button type="button" class="meta-pill meta-pill-btn" data-action="toggle-ip" title="点击切换隐藏/显示 IP">🎯 ${esc(formatEndpoint(n.endpoint))}</button>` : ''}
        ${socksBadge}
        ${ctrlBadge}
      </div>

      ${alertHTML}

      <div class="kpi-grid tabular">
        <div class="kpi-cell"><div class="kpi-k">RTT / Min</div><div class="kpi-v">${rttMain}</div>${rttSub ? `<div class="kpi-sub">${rttSub}</div>` : ''}</div>
        <div class="kpi-cell"><div class="kpi-k">丢包率</div><div class="kpi-v ${lossCls}">${lossText}</div></div>
        <div class="kpi-cell"><div class="kpi-k">估计带宽</div><div class="kpi-v">${bwText}</div></div>
        <div class="kpi-cell"><div class="kpi-k">FEC 恢复 / 送达</div><div class="kpi-v">${fecText}</div></div>
        <div class="kpi-cell"><div class="kpi-k">MaxWire</div><div class="kpi-v">${wireText}</div></div>
        <div class="kpi-cell"><div class="kpi-k">Drop Window</div><div class="kpi-v">${winText}</div></div>
      </div>

      <div class="traffic-box">
        <div class="traffic-top tabular">
          <div class="traffic-rates">
            <span class="c-down">↓ ${fmtBps(n.down_bps)}</span>
            <span class="c-up">↑ ${fmtBps(n.up_bps)}</span>
          </div>
          <div class="traffic-totals">
            累计 ↓${st ? fmtBytes(st.bytes_down) : '0 B'} · ↑${st ? fmtBytes(st.bytes_up) : '0 B'}
          </div>
        </div>
        ${buildSparkline(n.history)}
      </div>

      ${resHTML}
      ${pathsHTML}

      <div class="card-actions">
        <button class="btn btn-sm" type="button" data-action="restart" ${busy ? 'disabled' : ''}>重启</button>
        <button class="btn btn-sm" type="button" data-action="settings">设置</button>
        <button class="btn btn-sm" type="button" data-action="flows">连接流</button>
        <button class="btn btn-sm" type="button" data-action="logs">日志</button>
      </div>
    `;
  }

  function bindCardEvents(card, n) {
    const sw = card.querySelector('[data-action="switch"]');
    if (sw) {
      sw.addEventListener('change', async () => {
        const want = sw.checked ? 'start' : 'stop';
        await doNodeAction(n.id, n.display_name, want);
      });
    }
    const restartBtn = card.querySelector('[data-action="restart"]');
    if (restartBtn) {
      restartBtn.addEventListener('click', () => doNodeAction(n.id, n.display_name, 'restart'));
    }
    const settingsBtn = card.querySelector('[data-action="settings"]');
    if (settingsBtn) {
      settingsBtn.addEventListener('click', () => openSettingsDrawer(n.id, n.display_name));
    }
    const flowsBtn = card.querySelector('[data-action="flows"]');
    if (flowsBtn) {
      flowsBtn.addEventListener('click', () => openFlowsDrawer(n.id, n.display_name));
    }
    const logsBtn = card.querySelector('[data-action="logs"]');
    if (logsBtn) {
      logsBtn.addEventListener('click', () => openLogsDrawer(n.id, n.display_name));
    }
    const pathsBtn = card.querySelector('[data-action="toggle-paths"]');
    if (pathsBtn) {
      pathsBtn.addEventListener('click', () => {
        if (state.expandedPaths.has(n.id)) state.expandedPaths.delete(n.id);
        else state.expandedPaths.add(n.id);
        if (state.lastOverview) renderOverview(state.lastOverview);
      });
    }
    const ipBtn = card.querySelector('[data-action="toggle-ip"]');
    if (ipBtn) {
      ipBtn.addEventListener('click', toggleHideIP);
    }
  }

  async function doNodeAction(id, label, action) {
    const verb = action === 'start' ? '启动' : (action === 'stop' ? '停止' : '重启');
    state.busyNodes.add(id);
    if (state.lastOverview) renderOverview(state.lastOverview);
    try {
      const res = await apiPost(`/api/nodes/${encodeURIComponent(id)}/action`, { action });
      toast(`${label || id} ${verb}成功 (${res.duration_ms || 0}ms)`, 'ok');
    } catch (err) {
      toast(`${label || id} ${verb}失败：${err.message}`, 'err', 4800);
    } finally {
      state.busyNodes.delete(id);
      await fetchOverview();
    }
  }

  async function doAllAction(action) {
    if (action === 'stop' && !window.confirm('确认停止全部土拨鼠节点？')) return;
    const verb = action === 'start' ? '全部启动' : (action === 'stop' ? '全部停止' : '全部重启');
    try {
      const res = await apiPost('/api/all/action', { action });
      if (res.ok) toast(`${verb}完成`, 'ok');
      else toast(`${verb}部分失败，请查看节点状态`, 'warn', 4500);
    } catch (err) {
      toast(`${verb}失败：${err.message}`, 'err', 4500);
    } finally {
      await fetchOverview();
    }
  }

  async function fetchOverview() {
    try {
      const data = await apiGet('/api/overview');
      renderOverview(data);
    } catch (err) {
      $('connDot').className = 'pulse-dot dot-err';
      $('connText').textContent = `连接断开: ${err.message}`;
    }
  }

  function startPolling() {
    if (state.timer) clearInterval(state.timer);
    state.timer = null;
    if (state.refreshMs > 0) {
      state.timer = setInterval(fetchOverview, state.refreshMs);
    }
  }

  // Drawers
  function showDrawer(id) {
    ['settingsDrawer', 'flowsDrawer', 'logsDrawer', 'globalDrawer'].forEach((d) => {
      if (d === id) $(d).classList.remove('hidden');
      else $(d).classList.add('hidden');
    });
    $('backdrop').classList.remove('hidden');
  }

  function closeAllDrawers() {
    ['settingsDrawer', 'flowsDrawer', 'logsDrawer', 'globalDrawer'].forEach((d) => $(d).classList.add('hidden'));
    $('backdrop').classList.add('hidden');
    state.activeSettingsNode = null;
    state.activeFlowsNode = null;
    state.activeLogsNode = null;
    if (state.logsTimer) {
      clearInterval(state.logsTimer);
      state.logsTimer = null;
    }
  }

  // Settings Interlocks
  function syncTransportLookInterlocks(changed) {
    const tp = $('f_transport').value;
    const lookSel = $('f_look');
    const obfsChk = $('f_obfs_enabled');
    const quicOpt = lookSel.querySelector('option[value="quic"]');
    const tlsOpt = lookSel.querySelector('option[value="tls"]');

    if (tp === 'faketcp') {
      quicOpt.disabled = true;
      tlsOpt.disabled = false;
      if (lookSel.value === 'quic') lookSel.value = 'tls';
      $('lookHelp').textContent = 'faketcp 仅允许 tls 或 none，已自动禁用 quic。';
    } else {
      quicOpt.disabled = false;
      tlsOpt.disabled = true;
      if (lookSel.value === 'tls') lookSel.value = 'quic';
      $('lookHelp').textContent = `${tp} 仅允许 quic 或 none，已自动禁用 tls。`;
    }

    if (changed === 'look' && lookSel.value !== 'none' && obfsChk.checked) {
      obfsChk.checked = false;
      toast('已自动关闭 [obfs] 字节混淆（与 look 伪装互斥）', 'warn', 2600);
    }
    if (changed === 'obfs' && obfsChk.checked && lookSel.value !== 'none') {
      lookSel.value = 'none';
      toast('已自动关闭 look 伪装（与 [obfs] 混淆互斥）', 'warn', 2600);
    }
    if (lookSel.value !== 'none' && obfsChk.checked) {
      obfsChk.checked = false;
    }
    $('obfsPrefixWrap').classList.toggle('hidden', !obfsChk.checked);
  }

  async function openSettingsDrawer(id, label) {
    state.activeSettingsNode = id;
    $('settingsTitle').textContent = `设置 · ${label || id}`;
    $('settingsMeta').textContent = '正在读取配置...';
    $('settingsError').classList.add('hidden');
    $('settingsHint').classList.add('hidden');
    $('f_password').value = '';
    showDrawer('settingsDrawer');

    try {
      const data = await apiGet(`/api/nodes/${encodeURIComponent(id)}/config`);
      const f = data.fields || {};
      $('settingsMeta').textContent = `${data.file} · ${data.hot_reloadable ? '⚡ 支持在线热生效' : '💾 离线校验写入'}`;
      $('saveHotBtn').disabled = !data.hot_reloadable;
      $('saveHotBtn').title = data.hot_reloadable ? '通过 Unix Socket 立即热生效' : '节点未运行或无控制套接字，请使用保存或保存并重启';

      $('f_transport').value = f.transport || 'udp';
      $('f_look').value = f.look || 'none';
      $('f_look_name').value = f.look_name || '';
      $('f_server_ports').value = Array.isArray(f.server_ports) ? f.server_ports.join(', ') : '';
      $('f_obfs_enabled').checked = !!f.obfs_enabled;
      $('f_obfs_prefix').value = f.obfs_prefix || '';
      $('f_renew_flows').checked = f.renew_flows !== false;

      if (Array.isArray(f.look_cut) && f.look_cut.length > 0) {
        $('lookCutWrap').textContent = `当前探测到被干扰域名（已自动跳过）：${f.look_cut.join(', ')}`;
        $('lookCutWrap').classList.remove('hidden');
      } else {
        $('lookCutWrap').classList.add('hidden');
      }

      $('f_paths').value = f.paths || 1;
      $('f_max_rate').value = f.max_rate || '';
      $('f_keepalive').value = f.keepalive || '15s';
      $('f_mtu').value = f.mtu || 1452;
      $('f_window').value = f.window || 'auto';
      $('f_policy').value = f.policy || 'auto';
      $('f_reorder').checked = f.reorder !== false;
      $('f_reorder_hold').value = f.reorder_hold || '';
      $('f_reorder_depth').value = f.reorder_depth || 0;
      $('f_calibrate').checked = f.calibrate !== false;
      $('f_pmtu').checked = f.pmtu !== false;
      $('f_streams_tcp').checked = f.streams_tcp !== false;
      $('f_streams_udp').checked = !!f.streams_udp;
      $('f_hop').value = f.hop || '';
      $('f_report').value = f.report || '';

      $('f_fec_enabled').checked = !!f.fec_enabled;
      $('f_fec_gen').value = f.fec_gen || 16;
      $('f_fec_min').value = f.fec_min ?? 0;
      $('f_fec_target').value = f.fec_target || 0;
      $('f_fec_harq').checked = f.fec_harq !== false;
      $('f_cc_enabled').checked = !!f.cc_enabled;
      $('f_autotune').value = f.autotune || '';

      $('f_exits').value = Array.isArray(f.exits) ? f.exits.join('\n') : '';
      $('f_exits').classList.toggle('masked-input', state.hideIP);
      $('f_socks_listen').value = f.socks_listen || '';
      $('f_control').value = f.control || '';
      $('f_tun_addr').value = f.tun_addr || '';
      $('f_apps_smart_dns').value = f.apps_smart_dns || '';
      $('f_conn_window').value = f.conn_window || '';
      $('f_metrics').value = f.metrics || '';
      $('f_verbose').checked = !!f.verbose;

      syncTransportLookInterlocks();
    } catch (err) {
      $('settingsError').textContent = `读取配置失败：${err.message}`;
      $('settingsError').classList.remove('hidden');
    }
  }

  function collectSettingsPayload() {
    const exits = $('f_exits').value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    const portsRaw = $('f_server_ports').value.trim();
    let serverPorts = [];
    if (portsRaw) {
      serverPorts = portsRaw.split(/[,\s]+/).map((p) => parseInt(p, 10)).filter((p) => p > 0 && p <= 65535);
    }
    const fields = {
      transport: $('f_transport').value,
      look: $('f_look').value,
      look_name: $('f_look_name').value.trim(),
      server_ports: serverPorts,
      obfs_enabled: $('f_obfs_enabled').checked,
      obfs_prefix: $('f_obfs_prefix').value.trim(),
      renew_flows: $('f_renew_flows').checked,
      paths: parseInt($('f_paths').value, 10) || 1,
      max_rate: $('f_max_rate').value.trim(),
      keepalive: $('f_keepalive').value.trim(),
      mtu: parseInt($('f_mtu').value, 10) || 1452,
      window: $('f_window').value.trim() || 'auto',
      policy: $('f_policy').value.trim() || 'auto',
      reorder: $('f_reorder').checked,
      reorder_hold: $('f_reorder_hold').value.trim(),
      reorder_depth: parseInt($('f_reorder_depth').value, 10) || 0,
      calibrate: $('f_calibrate').checked,
      pmtu: $('f_pmtu').checked,
      streams_tcp: $('f_streams_tcp').checked,
      streams_udp: $('f_streams_udp').checked,
      hop: $('f_hop').value.trim(),
      report: $('f_report').value.trim(),
      fec_enabled: $('f_fec_enabled').checked,
      fec_gen: parseInt($('f_fec_gen').value, 10) || 16,
      fec_min: parseInt($('f_fec_min').value, 10) || 0,
      fec_target: parseFloat($('f_fec_target').value) || 0,
      fec_harq: $('f_fec_harq').checked,
      cc_enabled: $('f_cc_enabled').checked,
      autotune: $('f_autotune').value.trim(),
      exits,
      socks_listen: $('f_socks_listen').value.trim(),
      control: $('f_control').value.trim(),
      tun_addr: $('f_tun_addr').value.trim(),
      apps_smart_dns: $('f_apps_smart_dns').value.trim(),
      conn_window: $('f_conn_window').value.trim(),
      metrics: $('f_metrics').value.trim(),
      verbose: $('f_verbose').checked,
    };
    const pw = $('f_password').value;
    if (pw) fields.password = pw;
    return fields;
  }

  async function submitSettings(apply) {
    const id = state.activeSettingsNode;
    if (!id) return;
    $('settingsError').classList.add('hidden');
    $('settingsHint').classList.add('hidden');
    const btns = ['saveOnlyBtn', 'saveRestartBtn', 'saveHotBtn'];
    btns.forEach((b) => { $(b).disabled = true; });
    try {
      const fields = collectSettingsPayload();
      const res = await apiPost(`/api/nodes/${encodeURIComponent(id)}/config`, { fields, apply });
      toast(res.note || '设置已保存', res.needs_restart ? 'warn' : 'ok', 4200);
      if (res.needs_restart) {
        $('settingsHint').textContent = `已保存；以下修改需重启节点后生效：${res.note}`;
        $('settingsHint').classList.remove('hidden');
      } else {
        closeAllDrawers();
      }
      await fetchOverview();
    } catch (err) {
      $('settingsError').textContent = err.message;
      $('settingsError').classList.remove('hidden');
    } finally {
      btns.forEach((b) => { $(b).disabled = false; });
    }
  }

  // Flows Drawer
  async function openFlowsDrawer(id, label) {
    state.activeFlowsNode = id;
    $('flowsTitle').textContent = `活跃连接 · ${label || id}`;
    $('flowsMeta').textContent = '正在读取...';
    $('flowsFilter').value = '';
    $('flowsBody').innerHTML = '<div class="empty-state">加载中...</div>';
    showDrawer('flowsDrawer');
    await loadFlows();
  }

  async function loadFlows() {
    const id = state.activeFlowsNode;
    if (!id) return;
    try {
      const data = await apiGet(`/api/nodes/${encodeURIComponent(id)}/flows`);
      state.lastFlows = Array.isArray(data.flows) ? data.flows : [];
      $('flowsMeta').textContent = `共 ${state.lastFlows.length} 条 · 来源 ${data.via || '-'}`;
      renderFlowsList();
    } catch (err) {
      $('flowsBody').innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
    }
  }

  function renderFlowsList() {
    const q = $('flowsFilter').value.trim().toLowerCase();
    const list = q
      ? state.lastFlows.filter((f) => `${f.name || ''} ${f.site || ''} ${f.addr || ''} ${f.proto || ''} ${f.by || ''}`.toLowerCase().includes(q))
      : state.lastFlows;
    if (!list.length) {
      $('flowsBody').innerHTML = '<div class="empty-state">当前没有匹配的活跃连接</div>';
      return;
    }
    $('flowsBody').innerHTML = list.map((f) => {
      const target = maskPublicIPs(f.name || f.site || f.addr || '-');
      const sub = (f.name || f.site) && f.addr ? maskPublicIPs(f.addr) : '';
      return `<div class="flow-item">
        <div class="flow-top">
          <span class="flow-target">${esc(target)}</span>
          <span class="badge ${f.refused ? 'badge-err' : 'badge-cyan'}">${esc((f.proto || '').toUpperCase())}</span>
        </div>
        <div class="flow-meta">
          ${sub ? `<span>${esc(sub)}</span>` : ''}
          ${f.counted ? `<span>↓${fmtBytes(f.down)} ↑${fmtBytes(f.up)}</span>` : ''}
          <span>存活 ${fmtUptime((f.age_ms || 0) / 1000)}</span>
          ${f.exit ? `<span>出口:${esc(f.exit)}</span>` : ''}
          ${f.by ? `<span>规则:${esc(f.by)}</span>` : ''}
          ${f.problem ? `<span class="c-err">${esc(maskPublicIPs(f.problem))}</span>` : ''}
        </div>
      </div>`;
    }).join('');
  }

  function renderLogsList(arr) {
    const box = $('logsBody');
    const list = Array.isArray(arr) ? arr : [];
    state.lastLogsText = list.map((l) => maskPublicIPs(l.text)).join('\n');
    if (!list.length) {
      box.textContent = '（暂无日志输出）';
      return;
    }
    const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
    box.innerHTML = list.map((l) => {
      const t = maskPublicIPs(String(l.text || ''));
      const cls = /err|fail|fatal|panic/i.test(t) ? 'log-err'
        : (/warn/i.test(t) ? 'log-warn' : (/ready|\[OK\]|secured/i.test(t) ? 'log-ok' : ''));
      return `<div class="log-line"><span class="log-num">${l.n}</span><span class="${cls}">${esc(t)}</span></div>`;
    }).join('');
    if (nearBottom) box.scrollTop = box.scrollHeight;
  }

  // Logs Drawer
  async function openLogsDrawer(id, label) {
    state.activeLogsNode = id;
    state.lastLogsArr = [];
    $('logsTitle').textContent = id === '__panel__' ? '面板日志 · tsubasa-webui' : `实时日志 · ${label || id}`;
    $('logsMeta').textContent = '正在读取...';
    $('logsBody').textContent = '加载中...';
    showDrawer('logsDrawer');
    await loadLogs();
    if (state.logsTimer) clearInterval(state.logsTimer);
    state.logsTimer = setInterval(() => {
      if (state.activeLogsNode && $('logsAutoChk').checked) loadLogs();
    }, 2000);
  }

  async function loadLogs() {
    const id = state.activeLogsNode;
    if (!id) return;
    const lines = $('logsLinesSel').value || '150';
    try {
      const url = id === '__panel__'
        ? `/api/panel/logs?lines=${encodeURIComponent(lines)}`
        : `/api/nodes/${encodeURIComponent(id)}/logs?lines=${encodeURIComponent(lines)}`;
      const data = await apiGet(url);
      const arr = Array.isArray(data.lines) ? data.lines : [];
      state.lastLogsArr = arr;
      $('logsMeta').textContent = `显示最近 ${arr.length} 行 · 来源 ${data.via || '-'}`;
      renderLogsList(arr);
    } catch (err) {
      $('logsBody').textContent = `读取日志失败: ${err.message}`;
    }
  }

  // Global Settings
  async function openGlobalDrawer() {
    $('globalError').classList.add('hidden');
    showDrawer('globalDrawer');
    try {
      const data = await apiGet('/api/settings/global');
      const g = data.settings || {};
      $('g_mem_limit').value = g.go_mem_limit || '96MiB';
      $('g_auto_sidecar').checked = !!g.autostart_sidecar;
      $('g_auto_webui').checked = !!g.autostart_webui;
      $('g_boot_path').textContent = g.boot_script_path || '-';
      $('g_boot_state').innerHTML = g.boot_script_ready
        ? '<span class="badge badge-ok">已安装可执行</span>'
        : '<span class="badge badge-warn">未安装</span>';
      $('g_listen').textContent = g.webui_listen || '-';
      $('g_webui_mem').textContent = g.webui_mem_limit || '32MiB';
      syncMemPresetHighlight();
    } catch (err) {
      $('globalError').textContent = err.message;
      $('globalError').classList.remove('hidden');
    }
  }

  function syncMemPresetHighlight() {
    const val = $('g_mem_limit').value.trim();
    $('memPresets').querySelectorAll('.pill-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.val === val);
    });
  }

  async function saveGlobalSettings() {
    $('globalError').classList.add('hidden');
    try {
      const payload = {
        go_mem_limit: $('g_mem_limit').value.trim(),
        autostart_sidecar: $('g_auto_sidecar').checked,
        autostart_webui: $('g_auto_webui').checked,
      };
      await apiPost('/api/settings/global', payload);
      toast('全局设置已保存（GOMEMLIMIT 重启节点后生效）', 'ok', 3500);
      closeAllDrawers();
      await fetchOverview();
    } catch (err) {
      $('globalError').textContent = err.message;
      $('globalError').classList.remove('hidden');
    }
  }

  // Event bindings
  function init() {
    initTheme();
    initPrivacy();

    window.addEventListener('error', (ev) => {
      if (ev && ev.message) toast(`页面异常: ${ev.message}`, 'err', 4500);
    });
    window.addEventListener('unhandledrejection', (ev) => {
      const msg = ev && ev.reason ? (ev.reason.message || String(ev.reason)) : '未知异常';
      toast(`请求异常: ${msg}`, 'err', 4500);
    });

    $('refreshModeBtn').addEventListener('click', () => {
      if (state.refreshMs === 2000) {
        state.refreshMs = 5000;
        $('refreshModeBtn').textContent = '5s';
      } else if (state.refreshMs === 5000) {
        state.refreshMs = 0;
        $('refreshModeBtn').textContent = '暂停';
      } else {
        state.refreshMs = 2000;
        $('refreshModeBtn').textContent = '2s';
      }
      startPolling();
    });

    $('privacyBtn').addEventListener('click', toggleHideIP);

    $('themeBtn').addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme');
      applyTheme(cur === 'dark' ? 'light' : 'dark');
    });

    $('globalSettingsBtn').addEventListener('click', openGlobalDrawer);
    $('startAllBtn').addEventListener('click', () => doAllAction('start'));
    $('restartAllBtn').addEventListener('click', () => doAllAction('restart'));
    $('stopAllBtn').addEventListener('click', () => doAllAction('stop'));

    $('backdrop').addEventListener('click', closeAllDrawers);
    document.querySelectorAll('[data-close]').forEach((btn) => {
      btn.addEventListener('click', closeAllDrawers);
    });

    // Settings tabs
    document.querySelectorAll('.tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        const key = tab.dataset.tab;
        document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t === tab));
        document.querySelectorAll('.tab-pane').forEach((p) => p.classList.toggle('active', p.dataset.pane === key));
      });
    });

    $('f_transport').addEventListener('change', () => syncTransportLookInterlocks('transport'));
    $('f_look').addEventListener('change', () => syncTransportLookInterlocks('look'));
    $('f_obfs_enabled').addEventListener('change', () => syncTransportLookInterlocks('obfs'));

    $('saveOnlyBtn').addEventListener('click', () => submitSettings('save'));
    $('saveRestartBtn').addEventListener('click', () => submitSettings('restart'));
    $('saveHotBtn').addEventListener('click', () => submitSettings('hot'));

    $('flowsFilter').addEventListener('input', renderFlowsList);
    $('flowsRefreshBtn').addEventListener('click', loadFlows);

    $('logsLinesSel').addEventListener('change', loadLogs);
    $('logsRefreshBtn').addEventListener('click', loadLogs);
    $('logsCopyBtn').addEventListener('click', async () => {
      const text = state.lastLogsText || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        try {
          await navigator.clipboard.writeText(text);
          toast('已复制日志到剪贴板', 'ok', 2000);
          return;
        } catch {
          // Fall through to execCommand fallback over HTTP.
        }
      }
      if (fallbackCopy(text)) {
        toast('已复制日志到剪贴板', 'ok', 2000);
      } else {
        toast('复制失败，请手动选择复制', 'warn', 2400);
      }
    });

    $('memPresets').querySelectorAll('.pill-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        $('g_mem_limit').value = btn.dataset.val;
        syncMemPresetHighlight();
      });
    });
    $('g_mem_limit').addEventListener('input', syncMemPresetHighlight);
    $('panelLogsBtn').addEventListener('click', () => openLogsDrawer('__panel__', '面板日志'));
    $('saveGlobalBtn').addEventListener('click', saveGlobalSettings);

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeAllDrawers();
    });

    fetchOverview();
    startPolling();
  }

  init();
})();
