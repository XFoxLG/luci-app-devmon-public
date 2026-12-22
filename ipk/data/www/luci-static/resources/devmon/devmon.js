/* luci-app-devmon page logic (vanilla ES5, no framework, no CDN).
   Contract with devmon_page.htm: this file owns all behavior under
   #devmon-root; the template only provides structure and data-* URLs.
   Server contract: one combined status endpoint (collect+watch), one events
   endpoint, one POST mark endpoint. All requests stay on this router. */
(function () {
  'use strict';

  var root = document.getElementById('devmon-root');
  if (!root) { return; }

  var URLS = {
    status: root.getAttribute('data-url-status') || '',
    events: root.getAttribute('data-url-events') || '',
    eventDownload: root.getAttribute('data-url-event') || '',
    mark: root.getAttribute('data-url-mark') || '',
    policy: root.getAttribute('data-url-policy') || '',
    policyPreview: root.getAttribute('data-url-policy-preview') || '',
    policySave: root.getAttribute('data-url-policy-save') || '',
    identity: root.getAttribute('data-url-identity') || '',
    policyDevice: root.getAttribute('data-url-policy-device') || '',
    shapingSave: root.getAttribute('data-url-shaping-save') || '',
    engineSave: root.getAttribute('data-url-engine-save') || '',
    capacity: root.getAttribute('data-url-capacity') || '',
    usage: root.getAttribute('data-url-usage') || '',
    upnp: root.getAttribute('data-url-upnp') || '',
    statsExport: root.getAttribute('data-url-stats-export') || '',
    statsSwitch: root.getAttribute('data-url-stats-switch') || '',
    statsSave: root.getAttribute('data-url-stats-save') || '',
    statsBackup: root.getAttribute('data-url-stats-backup') || '',
    statsRestore: root.getAttribute('data-url-stats-restore') || ''
  };
  var CSRF_TOKEN = root.getAttribute('data-token') || '';
  var POLL_STATUS_SEC = 4;   /* 15 req/min; events add ~2 req/min */
  var POLL_EVENTS_SEC = 30;
  var FIRST_DATA_GRACE_SEC = 8;
  var WATCH_STALE_SEC = 25;

  /* Identity anchors from the registry, matched to devices by MAC first
     (case-insensitive) then by IP. Refreshed alongside the status poll. */
  var ANCHOR_KIND_LABELS = { mac: '真实 MAC', hostname: '主机名', ip: 'IP' };
  var ANCHOR_CONFIDENCE_LABELS = { high: '高', medium: '中', low: '低' };

  /* ---------------- small helpers ---------------- */
  function el(id) { return document.getElementById(id); }
  function esc(s) {
    var d = document.createElement('span');
    d.textContent = (s === null || s === undefined) ? '' : String(s);
    return d;
  }
  function fmtRate(bytesPerSec) {
    if (!bytesPerSec || bytesPerSec <= 0) { return '0 B/s'; }
    if (bytesPerSec < 1024) { return bytesPerSec + ' B/s'; }
    if (bytesPerSec < 1048576) { return (bytesPerSec / 1024).toFixed(1) + ' KiB/s'; }
    return (bytesPerSec / 1048576).toFixed(2) + ' MiB/s';
  }
  function fmtKbit(kbit) {
    var value = Number(kbit || 0);
    if (!isFinite(value) || value <= 0) { return '-'; }
    return (value / 1000).toFixed(2) + ' Mbit/s';
  }
  function fmtBytes(bytes) {
    if (!bytes || bytes <= 0) { return '0 B'; }
    var units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    var i = 0;
    while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i = i + 1; }
    return (i === 0 ? bytes : bytes.toFixed(1)) + ' ' + units[i];
  }
  function fmtAge(sec) {
    if (sec === null || sec === undefined || sec < 0) { return ''; }
    if (sec < 60) { return sec + ' 秒前'; }
    if (sec < 3600) { return Math.floor(sec / 60) + ' 分钟前'; }
    return Math.floor(sec / 3600) + ' 小时前';
  }
  function toLocalTime(utcStr) {
    if (!utcStr) { return '-'; }
    var ms = Date.parse(utcStr.indexOf('Z') >= 0 ? utcStr : utcStr + 'Z');
    if (isNaN(ms)) { return utcStr; }
    var d = new Date(ms);
    function p2(n) { return (n < 10 ? '0' : '') + n; }
    return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) +
      ' ' + p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds());
  }
  function setText(node, text) {
    if (node && node.textContent !== text) { node.textContent = text; }
  }
  function setStateClass(node, cls) {
    if (!node) { return; }
    if (node.className !== cls) { node.className = cls; }
  }

  /* ---------------- notices: deduped, bounded, traceable ----------------
     Session-only log (max 50). Same key within 120s merges into one entry
     with a repeat count, so flapping states do not flood the reader. */
  var notices = [];
  function addNotice(key, text, level) {
    var nowSec = Math.floor(Date.now() / 1000);
    var i;
    for (i = 0; i < notices.length; i++) {
      if (notices[i].key === key && nowSec - notices[i].lastTs < 120) {
        notices[i].count = notices[i].count + 1;
        notices[i].lastTs = nowSec;
        renderNotices();
        return;
      }
    }
    notices.unshift({ key: key, text: text, level: level || 'info',
      count: 1, firstTs: nowSec, lastTs: nowSec });
    if (notices.length > 50) { notices.length = 50; }
    var live = el('devmon-live');
    if (live) { live.textContent = '提示：' + text; }
    renderNotices();
  }
  function renderNotices() {
    var list = el('devmon-notices');
    if (!list) { return; }
    list.textContent = '';
    if (!notices.length) {
      var li0 = document.createElement('li');
      li0.appendChild(esc('本次打开页面暂无新提示。历史异常请看下方事件列表。'));
      list.appendChild(li0);
      return;
    }
    var i;
    for (i = 0; i < notices.length; i++) {
      var n = notices[i];
      var li = document.createElement('li');
      var t = document.createElement('span');
      t.className = 'devmon-notice-time';
      t.textContent = toLocalTime(new Date(n.lastTs * 1000).toISOString().replace(/\.\d+Z$/, 'Z'));
      li.appendChild(t);
      li.appendChild(esc(n.text + (n.count > 1 ? '（' + n.count + ' 次）' : '')));
      list.appendChild(li);
    }
  }

  /* ---------------- state ---------------- */
  var S = {
    paused: false,
    hidden: (typeof document.hidden === 'undefined') ? false : document.hidden,
    inFlight: false,
    eventsRequestGeneration: 0,
    backoffSec: 0,
    tickCount: 0,
    eventsTick: 0,
    firstDataAt: 0,
    collect: null,
    watch: null,
    policy: null,
    lastError: '',
    collectTs: 0,
    watchTs: 0,
    prevWatchState: '',
    prevEventId: '',
    prevDegraded: '',
    eventDetails: {},
    expandedKey: null,
    sortMode: 'default',
    filterMode: 'all',
    search: '',
    seenCollectErrors: {},
    identity: [],
    identityTs: 0,
    identityInFlight: false,
    deviceActionInFlight: false,
    policyRuntime: null,
    policyShaping: null,
    policyAutorate: null,
    policyRules: [],
    policyDirty: false,
    policyEngine: 'legacy',
    capacityTick: 0,
    usage: null,
    usageTs: 0,
    usageTick: 0,
    upnp: null,
    upnpTs: 0,
    upnpTick: 0,
    tab: 'devices',
    rows: {}   /* key -> {tr, detailTr, cells, order} */
  };

  function banner(id, text, mode) {
    var b = el(id);
    if (!b) { return; }
    if (!text) { b.className = 'devmon-banner'; b.textContent = ''; return; }
    b.className = 'devmon-banner devmon-show' + (mode === 'info' ? ' devmon-info' : '');
    b.textContent = text;
  }

  /* ---------------- polling (single in-flight, backoff on failure) -------- */
  function fetchStatus(force) {
    if (S.inFlight) { return; }
    if (!force && (S.paused || S.hidden)) { return; }
    S.inFlight = true;
    var xhr = new XMLHttpRequest();
    xhr.open('GET', URLS.status + (URLS.status.indexOf('?') >= 0 ? '&' : '?') + 'ts=' + Date.now(), true);
    xhr.timeout = 8000;
    xhr.onload = function () {
      S.inFlight = false;
      if (xhr.status === 200) {
        try { applyStatus(JSON.parse(xhr.responseText)); S.backoffSec = 0; S.lastError = ''; }
        catch (e) { failStatus('返回数据解析失败'); }
      } else {
        failStatus('请求失败（HTTP ' + xhr.status + '）');
      }
    };
    xhr.ontimeout = function () { S.inFlight = false; failStatus('请求超时'); };
    xhr.onerror = function () { S.inFlight = false; failStatus('请求失败'); };
    xhr.send();
  }
  function failStatus(text) {
    S.lastError = text;
    S.backoffSec = S.backoffSec < 8 ? 8 : Math.min(S.backoffSec * 2, 30);
    banner('devmon-collect-banner', text + '：服务可能未运行（/etc/init.d/devmon）。页面会自动重试，后台记录不受此页影响。');
  }
  function fetchEvents() {
    if (!URLS.events) { return; }
    S.eventsRequestGeneration = S.eventsRequestGeneration + 1;
    var requestGeneration = S.eventsRequestGeneration;
    var xhr = new XMLHttpRequest();
    xhr.open('GET', URLS.events + (URLS.events.indexOf('?') >= 0 ? '&' : '?') + 'ts=' + Date.now(), true);
    xhr.timeout = 8000;
    xhr.onload = function () {
      if (requestGeneration === S.eventsRequestGeneration && xhr.status === 200) {
        try { renderEvents(JSON.parse(xhr.responseText)); } catch (e) { /* keep old list */ }
      }
    };
    xhr.send();
  }
  function fetchIdentity() {
    if (!URLS.identity || S.identityInFlight) { return; }
    S.identityInFlight = true;
    var xhr = new XMLHttpRequest();
    xhr.open('GET', URLS.identity + (URLS.identity.indexOf('?') >= 0 ? '&' : '?') + 'ts=' + Date.now(), true);
    xhr.timeout = 8000;
    xhr.onload = function () {
      S.identityInFlight = false;
      if (xhr.status !== 200) { return; }
      try {
        var data = JSON.parse(xhr.responseText);
        S.identity = data.devices || [];
        S.identityTs = Math.floor(Date.now() / 1000);
        /* Re-render expanded rows so 身份锚定 / 禁网状态 stay current. */
        var key;
        for (key in S.rows) { updateDetail(key); }
      } catch (e) { /* keep old identity */ }
    };
    xhr.onerror = function () { S.identityInFlight = false; };
    xhr.ontimeout = function () { S.identityInFlight = false; };
    xhr.send();
  }

  /* ---------------- combined status -> UI ---------------- */
  function applyStatus(payload) {
    if (!S.firstDataAt) { S.firstDataAt = Math.floor(Date.now() / 1000); }
    var collect = payload.collect || null;
    var watch = payload.watch || null;
    if (collect && collect.meta) { S.collect = collect; S.collectTs = Math.floor(Date.now() / 1000); }
    if (watch && typeof watch.ts === 'number') { S.watch = watch; S.watchTs = Math.floor(Date.now() / 1000); }
    if (payload.policy && typeof payload.policy === 'object') { S.policy = payload.policy; }
    renderSummary();
    renderWatch();
    if (S.collect) { renderDevices(S.collect.devices || [], (S.collect.meta || {}).threshold_conn || 300); }
    if (S.collect && S.collect.meta && S.collect.meta.errors && S.collect.meta.errors.length) {
      var errKey = S.collect.meta.errors.join(',');
      if (!S.seenCollectErrors[errKey]) {
        S.seenCollectErrors[errKey] = true;
        addNotice('collect-err:' + errKey, '采集器提示：' + S.collect.meta.errors.join('、'), 'warn');
      }
    }
    banner('devmon-collect-banner', '');
  }

  function renderSummary() {
    var c = S.collect;
    var g = (c && c.global) || {};
    var ct = g.conntrack || {};
    var wan = g.wan || {};
    var nowSec = Math.floor(Date.now() / 1000);
    setText(el('devmon-ct'), (ct.cur || 0) + ' / ' + (ct.max || 0) +
      (ct.max ? '（' + Math.round((ct.cur || 0) * 100 / ct.max) + '%）' : ''));
    setText(el('devmon-wanrx'), fmtRate(wan.rx_bps));
    setText(el('devmon-wantx'), fmtRate(wan.tx_bps));
    var configuredInterval = c && c.meta ? (c.meta.interval || 3) : 0;
    var effectiveInterval = c && c.meta
      ? (c.meta.effective_interval || configuredInterval) : 0;
    setText(el('devmon-collect-interval'),
      effectiveInterval > 0
        ? effectiveInterval + ' 秒' + (effectiveInterval > configuredInterval
          ? '（配置 ' + configuredInterval + ' 秒）' : '')
        : '-');
    setText(el('devmon-updated'),
      c && c.meta && c.meta.ts ? fmtAge(nowSec - S.collectTs) + '（' + toLocalTime(new Date((c.meta.ts) * 1000).toISOString()) + '）' : '等待数据');
    var st = el('devmon-collect-state');
    if (st) {
      if (!c) { setStateClass(st, 'devmon-state-idle'); setText(st, '等待首次数据'); }
      else if (nowSec - S.collectTs > ((c.meta.effective_interval || c.meta.interval || 3) * 3 + 10)) {
        setStateClass(st, 'devmon-state-err'); setText(st, '数据过期');
      } else { setStateClass(st, 'devmon-state-ok'); setText(st, '采集中'); }
    }
  }

  /* ---------------- capacity ledger (passive hourly WAN peaks) ----------
     Rows from devmon-capacity.sh: [hour, down_kbit, up_kbit, samples,
     method]. The bars cover the last 24 whole hours; the hour in progress is
     merged with the live rate from the regular status feed so the bar still
     moves between the hourly writes. */
  function fmtMbit(kbit) {
    if (!kbit || kbit <= 0) { return '0'; }
    if (kbit < 1000) { return Math.round(kbit) + ' kbit/s'; }
    return (kbit / 1000).toFixed(kbit < 10000 ? 1 : 0) + ' Mbit/s';
  }
  function hourLabel(hourEpoch) {
    var d = new Date(hourEpoch * 1000);
    function p2(n) { return (n < 10 ? '0' : '') + n; }
    return p2(d.getHours()) + ':00';
  }
  function fetchCapacity() {
    if (!URLS.capacity) { return; }
    var xhr = new XMLHttpRequest();
    xhr.open('GET', URLS.capacity + (URLS.capacity.indexOf('?') >= 0 ? '&' : '?') + 'ts=' + Date.now(), true);
    xhr.timeout = 8000;
    xhr.onload = function () {
      if (xhr.status === 200) {
        try { renderCapacity(JSON.parse(xhr.responseText)); } catch (e) { /* keep the old view */ }
      }
    };
    xhr.send();
  }
  function renderCapacity(data) {
    var bars = el('devmon-capacity-bars');
    var summary = el('devmon-capacity-summary');
    if (!bars) { return; }
    var rows = (data && data.rows) || [];
    var byHour = {};
    var i, r;
    for (i = 0; i < rows.length; i++) {
      r = rows[i];
      if (!r || r.length < 5) { continue; }
      var h = Number(r[0]);
      if (!h) { continue; }
      byHour[h] = [Number(r[1]) || 0, Number(r[2]) || 0, Number(r[3]) || 0];
    }
    var nowSec = Math.floor(Date.now() / 1000);
    var curHour = Math.floor(nowSec / 3600) * 3600;
    if (S.collect && S.collect.global && S.collect.global.wan
        && S.collect.global.wan.valid === 2 && S.collectTs) {
      var liveHour = Math.floor(S.collectTs / 3600) * 3600;
      var live = byHour[liveHour] || [0, 0, 0];
      live[0] = Math.max(live[0], Math.round((S.collect.global.wan.rx_bps || 0) * 8 / 1000));
      live[1] = Math.max(live[1], Math.round((S.collect.global.wan.tx_bps || 0) * 8 / 1000));
      byHour[liveHour] = live;
    }
    var weekStart = curHour - 7 * 24 * 3600;
    var weekMax = 0;
    var hh;
    for (hh in byHour) {
      if (!Object.prototype.hasOwnProperty.call(byHour, hh)) { continue; }
      if (Number(hh) >= weekStart && byHour[hh][0] > weekMax) { weekMax = byHour[hh][0]; }
    }
    /* Two passes on purpose: first collect the slots and the window maximum,
       then draw. Scaling each bar against a running maximum would draw the
       earlier bars too tall the moment a later hour beats them. */
    var slots = [];
    var maxDown = 0;
    var covered = 0;
    for (i = 0; i < 24; i++) {
      var slotHour = curHour - (23 - i) * 3600;
      var v = byHour[slotHour] || null;
      slots.push({ hour: slotHour, v: v });
      if (v) {
        covered = covered + 1;
        if (v[0] > maxDown) { maxDown = v[0]; }
      }
    }
    var bestHour = '';
    var bestDown = 0;
    bars.innerHTML = '';
    for (i = 0; i < slots.length; i++) {
      var s = slots[i];
      var bar = document.createElement('span');
      bar.className = 'devmon-bar' + (s.v ? '' : ' devmon-bar-empty');
      if (s.v && s.v[0] > 0 && maxDown > 0) {
        bar.style.height = Math.max(2, Math.round(s.v[0] * 100 / maxDown)) + '%';
      }
      bar.title = hourLabel(s.hour) + (s.v
        ? '：↓' + fmtMbit(s.v[0]) + ' ↑' + fmtMbit(s.v[1]) + '（样本 ' + s.v[2] + '）'
        : '：无数据');
      bars.appendChild(bar);
      if (s.v && s.v[0] > bestDown) { bestDown = s.v[0]; bestHour = hourLabel(s.hour); }
    }
    if (summary) {
      if (!covered && !weekMax) {
        setText(summary, '还没有记录：每小时写一行，等一小时后再来看。');
      } else {
        var text = covered
          ? '24 小时峰值 ↓' + fmtMbit(bestDown) + (bestHour ? '（' + bestHour + '）' : '') +
            ' · 覆盖 ' + covered + '/24 小时'
          : '24 小时内没有记录';
        if (weekMax > 0) { text += ' · 7 天最高 ↓' + fmtMbit(weekMax); }
        setText(summary, text);
      }
    }
  }

  /* ---------------- per-device usage ledger (devmon-stats.sh) ----------
     Rows arrive ip-keyed: today's live totals plus the month to date. Labels
     are joined here from the device table the page already has, so the server
     never has to know hostnames for the ledger. */
  function fetchUsage() {
    if (!URLS.usage) { return; }
    var xhr = new XMLHttpRequest();
    xhr.open('GET', URLS.usage + (URLS.usage.indexOf('?') >= 0 ? '&' : '?') + 'ts=' + Date.now(), true);
    xhr.timeout = 8000;
    var failed = function (message) {
      var tbody = el('devmon-usage-rows');
      var loading = el('devmon-usage-loading');
      if (loading && loading.parentNode) { loading.parentNode.removeChild(loading); }
      setText(el('devmon-usage-updated'), '加载失败');
      if (!S.usage && tbody) {
        tbody.textContent = '';
        var tr = document.createElement('tr');
        var td = document.createElement('td');
        td.colSpan = 6;
        td.textContent = '流量统计暂时不可用：' + message;
        tr.appendChild(td);
        tbody.appendChild(tr);
      }
    };
    xhr.onload = function () {
      if (xhr.status === 200) {
        try {
          S.usage = JSON.parse(xhr.responseText);
          S.usageTs = Math.floor(Date.now() / 1000);
        } catch (e) {
          failed('响应格式错误');
          return;
        }
        renderUsage();
      } else {
        failed('HTTP ' + xhr.status);
      }
    };
    xhr.onerror = function () { failed('网络请求失败'); };
    xhr.ontimeout = function () { failed('请求超时'); };
    xhr.onabort = function () { failed('请求已取消'); };
    xhr.send();
  }

  function usageLabel(ip) {
    var devs = (S.collect && S.collect.devices) || [];
    var i;
    for (i = 0; i < devs.length; i++) {
      if (devs[i].ip === ip) {
        var host = devs[i].hostname;
        return (host && host !== '(unnamed)') ? host : ip;
      }
    }
    return ip + '（未登记）';
  }

  function renderUsage() {
    var tbody = el('devmon-usage-rows');
    if (!tbody) { return; }
    var loading = el('devmon-usage-loading');
    if (loading && loading.parentNode) { loading.parentNode.removeChild(loading); }
    var data = S.usage || { today: {}, month: {}, month_days: 0, day: '' };
    var today = data.today || {};
    var month = data.month || {};
    renderStats(data);
    var ips = [];
    var seen = {};
    var ip;
    for (ip in month) {
      if (!Object.prototype.hasOwnProperty.call(month, ip) || seen[ip]) { continue; }
      seen[ip] = true; ips.push(ip);
    }
    for (ip in today) {
      if (!Object.prototype.hasOwnProperty.call(today, ip) || seen[ip]) { continue; }
      seen[ip] = true; ips.push(ip);
    }
    ips.sort(function (a, b) {
      var am = month[a] || [0, 0];
      var bm = month[b] || [0, 0];
      return (bm[0] + bm[1]) - (am[0] + am[1]);
    });

    setText(el('devmon-usage-day'), data.day || '-');
    setText(el('devmon-usage-monthdays'), (data.month_days || 0) + ' 天');
    setText(el('devmon-usage-updated'),
      S.usageTs ? fmtAge(Math.floor(Date.now() / 1000) - S.usageTs) : '等待数据');
    var rxNote = el('devmon-usage-rxnote');
    if (rxNote) {
      setText(rxNote, data.rx_supported === false
        ? '这台路由器没有 WAN 侧 ifb 计数口，下行暂时统计不了：下面"今日/本月下行"显示为 —，账本只累计上行。'
        : '');
    }

    tbody.textContent = '';
    if (!ips.length) {
      var tr0 = document.createElement('tr');
      var td0 = document.createElement('td');
      td0.colSpan = 6;
      td0.textContent = '暂无流量记录：需要统一引擎（engine=net）且设备已经产生流量，接入后约一个采集周期出现。';
      tr0.appendChild(td0);
      tbody.appendChild(tr0);
      return;
    }
    var i;
    for (i = 0; i < ips.length; i++) {
      ip = ips[i];
      var t = today[ip] || [0, 0];
      var m = month[ip] || [0, 0];
      var tr = document.createElement('tr');
      var nameTd = document.createElement('td');
      nameTd.textContent = usageLabel(ip);
      tr.appendChild(nameTd);
      var ipTd = document.createElement('td');
      ipTd.className = 'devmon-col-sm-hide';
      ipTd.textContent = ip;
      tr.appendChild(ipTd);
      var values = [t[0], t[1], m[0], m[1]];
      for (var k = 0; k < 4; k++) {
        var td = document.createElement('td');
        td.className = 'num';
        var downColumn = (k === 0 || k === 2);
        td.textContent = (downColumn && data.rx_supported === false)
          ? '—'
          : fmtBytes(Number(values[k]) || 0);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  function confidenceLabel(value) {
    var map = {
      exact: '精确',
      observed: '直接观测',
      inferred: '端口推断',
      unknown: '未知'
    };
    return map[value] || value || '-';
  }

  function familyLabel(value) {
    return value === 'ipv6' ? 'IPv6' : (value === '-mixed' ? '混合' : 'IPv4');
  }

  function renderStats(data) {
    var stats = data.stats || {};
    var config = data.stats_config || {};
    var backendInput = el('devmon-stats-backend-input');
    var protocolBox = el('devmon-stats-protocol');
    var domainBox = el('devmon-stats-domains');
    var topnInput = el('devmon-stats-topn');
    var flushInput = el('devmon-stats-flush');
    var retentionInput = el('devmon-stats-retention');
    if (backendInput) { backendInput.value = config.backend || 'auto'; }
    if (protocolBox) { protocolBox.checked = config.protocol_enabled === '1'; }
    if (domainBox) { domainBox.checked = config.domain_history === '1'; }
    if (topnInput) { topnInput.value = String(config.topn || 50); }
    if (flushInput) { flushInput.value = String(config.flush_interval || 3600); }
    if (retentionInput) { retentionInput.value = String(config.retention_days || 90); }
    var totalBackend = stats.total_backend || stats.backend || '-';
    var classificationBackend = stats.classification_backend || 'unknown';
    setText(el('devmon-stats-backend'), totalBackend);
    setText(el('devmon-stats-classification-backend'), classificationBackend);
    setText(el('devmon-stats-coverage'),
      (stats.coverage_pct === undefined ? '-' : String(stats.coverage_pct) + '%'));
    var shadow = Number(stats.shadow_seconds || 0);
    setText(el('devmon-stats-shadow'),
      shadow > 0 ? (shadow >= 86400 ? (shadow / 86400).toFixed(1) + ' 天' : Math.floor(shadow / 3600) + ' 小时') : '-');
    setText(el('devmon-stats-cost'),
      Number(stats.poll_cost_ts) > 0 && Number(stats.poll_ms) >= 0
        ? '上一完整轮 ' + Number(stats.poll_ms) + ' ms · ' +
          new Date(Number(stats.poll_cost_ts) * 1000).toLocaleString()
        : '尚无完整轮耗时测量');
    setText(el('devmon-stats-budget'),
      stats.daily_write_budget === undefined
        ? '-'
        : fmtBytes(Number(stats.daily_write_bytes) || 0) + ' / ' +
          fmtBytes(Number(stats.daily_write_budget) || 0));
    var detailBytes = Number(stats.detail_history_bytes || 0);
    var domainBytes = Number(stats.domain_history_bytes || 0);
    var detailBudget = Number(stats.detail_history_budget || 0);
    var domainBudget = Number(stats.domain_history_budget || 0);
    setText(el('devmon-stats-history'),
      (detailBudget || domainBudget)
        ? fmtBytes(detailBytes + domainBytes) + ' / ' + fmtBytes(detailBudget + domainBudget)
        : '-');
    var exactReady = stats.exact_ebpf === true && stats.ready === true;
    var readiness = '未通过，nlbwmon 保持运行';
    if (classificationBackend === 'disabled') {
      readiness = '协议分类已关闭；设备总量使用 ' + totalBackend + '，nlbwmon 保持运行';
    } else if (exactReady) {
      readiness = '已通过，可切换';
    } else if (stats.ready === true) {
      readiness = '影子观察达标；精确后端未提供，不能切换';
    } else if (stats.exact_ebpf !== true) {
      readiness = '影子观察中；精确后端未提供，nlbwmon 保持运行';
    }
    setText(el('devmon-stats-ready'), readiness);

    var appBody = el('devmon-app-rows');
    if (appBody) {
      var appLoading = el('devmon-app-loading');
      if (appLoading && appLoading.parentNode) { appLoading.parentNode.removeChild(appLoading); }
      appBody.textContent = '';
      var apps = (data.applications || []).slice(0, 500);
      if (!apps.length) {
        var empty = document.createElement('tr');
        var emptyTd = document.createElement('td');
        emptyTd.colSpan = 6;
        emptyTd.textContent = classificationBackend === 'disabled'
          ? '协议分类已关闭；设备总量仍由 ' + totalBackend + ' 正常累计。'
        : stats.exact_ebpf === false
          ? '尚无可确认的分类流量。'
          : '当前没有协议分类记录。';
        empty.appendChild(emptyTd);
        appBody.appendChild(empty);
      } else {
        var i, r, tr, cells, k;
        for (i = 0; i < apps.length; i++) {
          r = apps[i];
          tr = document.createElement('tr');
          cells = [
            usageLabel(String(r.ip || '')),
            familyLabel(r.family),
            String(r.application || '-'),
            fmtBytes(Number(r.down) || 0),
            fmtBytes(Number(r.up) || 0),
            confidenceLabel(r.confidence)
          ];
          for (k = 0; k < cells.length; k++) {
            var td = document.createElement('td');
            if (k === 3 || k === 4) { td.className = 'num'; }
            if (k === 1) { td.className = 'devmon-col-sm-hide'; }
            td.textContent = cells[k];
            tr.appendChild(td);
          }
          appBody.appendChild(tr);
        }
      }
    }
    var appNote = el('devmon-app-note');
    if (appNote) {
      setText(appNote, data.detail_error ? '历史分类读取失败，' + data.detail_error : classificationBackend === 'disabled'
        ? '协议分类已关闭。'
        : '分类只统计可见流量，不代表完整用量。');
      var appRows = (data.detail_rows || {}).applications || {};
      if (appRows.truncated === true) {
        setText(appNote, appNote.textContent + ' 当前显示 ' + appRows.shown + ' / ' + appRows.total +
          ' 条，表内合计只覆盖这些行。导出应用可取得完整记录。');
      }
      appNote.setAttribute('role', 'status');
    }

    var domainBody = el('devmon-domain-rows');
    if (domainBody) {
      var domainLoading = el('devmon-domain-loading');
      if (domainLoading && domainLoading.parentNode) { domainLoading.parentNode.removeChild(domainLoading); }
      domainBody.textContent = '';
      var domains = (data.domains || []).slice(0, 500);
      if (!domains.length) {
        var dr = document.createElement('tr');
        var dtd = document.createElement('td');
        dtd.colSpan = 4;
        dtd.textContent = '暂无可信域名记录。';
        dr.appendChild(dtd);
        domainBody.appendChild(dr);
      } else {
        for (var j = 0; j < domains.length; j++) {
          var d = domains[j];
          var dtr = document.createElement('tr');
          var vals = [
            usageLabel(String(d.ip || '')), String(d.domain || '-'),
            fmtBytes(Number(d.down) || 0), fmtBytes(Number(d.up) || 0)
          ];
          for (var n = 0; n < vals.length; n++) {
            var dcell = document.createElement('td');
            if (n >= 2) { dcell.className = 'num'; }
            dcell.textContent = vals[n];
            dtr.appendChild(dcell);
          }
          domainBody.appendChild(dtr);
        }
      }
      var domainRows = (data.detail_rows || {}).domains || {};
      if (domainRows.truncated === true) {
        var limitRow = document.createElement('tr');
        var limitCell = document.createElement('td');
        limitCell.colSpan = 4;
        limitCell.setAttribute('role', 'status');
        limitCell.textContent = '当前显示 ' + domainRows.shown + ' / ' + domainRows.total +
          ' 条，表内合计只覆盖这些行。导出域名可取得完整记录。';
        limitRow.appendChild(limitCell);
        domainBody.appendChild(limitRow);
      }
    }
  }

  function saveStatsSettings() {
    if (!URLS.statsSave) { return; }
    var status = el('devmon-stats-save-status');
    var form = new FormData();
    form.append('token', CSRF_TOKEN);
    form.append('stats_backend', (el('devmon-stats-backend-input') || {}).value || 'auto');
    form.append('stats_protocol_enabled',
      el('devmon-stats-protocol') && el('devmon-stats-protocol').checked ? '1' : '0');
    form.append('stats_domain_history',
      el('devmon-stats-domains') && el('devmon-stats-domains').checked ? '1' : '0');
    form.append('stats_detail_topn', (el('devmon-stats-topn') || {}).value || '50');
    form.append('stats_detail_flush_interval', (el('devmon-stats-flush') || {}).value || '3600');
    form.append('stats_detail_retention_days', (el('devmon-stats-retention') || {}).value || '90');
    setText(status, '正在保存统计设置…');
    var xhr = new XMLHttpRequest();
    xhr.open('POST', URLS.statsSave, true);
    xhr.timeout = 20000;
    xhr.onload = function () {
      var data = null;
      try { data = JSON.parse(xhr.responseText); } catch (e) { /* handled below */ }
      if (!data || !data.saved) {
        setText(status, '保存失败：' + ((data && data.error) || ('HTTP ' + xhr.status)));
        return;
      }
      setText(status, '已保存，下一轮采集生效。');
      setTimeout(fetchUsage, 1200);
    };
    xhr.ontimeout = xhr.onerror = function () { setText(status, '保存请求失败，设置未确认修改。'); };
    xhr.send(form);
  }

  function restoreStatsBackup() {
    var input = el('devmon-stats-restore-file');
    var status = el('devmon-stats-switch-status');
    if (!URLS.statsRestore || !input || !input.files || !input.files[0]) {
      setText(status, '请先选择 devmon 备份 JSON 文件。');
      return;
    }
    var file = input.files[0];
    if (file.size > 1572864) {
      setText(status, '备份文件过大，拒绝载入。');
      return;
    }
    var reader = new FileReader();
    reader.onload = function () {
      setText(status, '正在校验备份并恢复历史文件…');
      var form = new FormData();
      form.append('token', CSRF_TOKEN);
      form.append('payload', String(reader.result || ''));
      var xhr = new XMLHttpRequest();
      xhr.open('POST', URLS.statsRestore, true);
      xhr.timeout = 30000;
      xhr.onload = function () {
        var data = null;
        try { data = JSON.parse(xhr.responseText); } catch (e) { /* handled below */ }
        if (!data || !data.saved) {
          var detail = (data && data.error) || ('HTTP ' + xhr.status);
          var partial = data && data.partial === true;
          setText(status, '恢复未完成：' + detail + (partial
            ? '。已恢复 ' + (Number(data.files) || 0) + ' 个历史文件，请核对后重试。'
            : '。请核对统计数据后重试。'));
          return;
        }
        setText(status, '已恢复 ' + data.files + ' 个历史文件；当天活跃文件不会被覆盖。');
        setTimeout(fetchUsage, 1200);
      };
      xhr.ontimeout = xhr.onerror = function () { setText(status, '恢复请求失败，现有文件未确认完整。'); };
      xhr.send(form);
    };
    reader.onerror = function () { setText(status, '读取备份文件失败。'); };
    reader.readAsText(file);
  }

  function statsExport(kind, format) {
    if (!URLS.statsExport) { return; }
    window.location.href = URLS.statsExport +
      '?format=' + encodeURIComponent(format || 'csv') +
      '&scope=today&kind=' + encodeURIComponent(kind);
  }

  function statsSwitch(action) {
    if (!URLS.statsSwitch) { return; }
    var status = el('devmon-stats-switch-status');
    setText(status, action === 'takeover' ? '正在切换并停用 nlbwmon…' : '正在恢复 nlbwmon…');
    var form = new FormData();
    form.append('token', CSRF_TOKEN);
    form.append('action', action);
    var xhr = new XMLHttpRequest();
    xhr.open('POST', URLS.statsSwitch, true);
    xhr.timeout = 30000;
    xhr.onload = function () {
      var data = null;
      try { data = JSON.parse(xhr.responseText); } catch (e) { /* handled below */ }
      if (!data || !data.saved) {
        var reason = data && data.error === 'quality-gate-not-ready'
          ? '24 小时影子观察和性能门槛尚未通过'
          : ((data && data.error) || ('HTTP ' + xhr.status));
        setText(status, '未切换：' + reason);
        return;
      }
      setText(status, action === 'takeover'
        ? '已停用 nlbwmon；软件包与配置仍保留，可随时恢复。'
        : 'nlbwmon 已重新启用并启动。');
      setTimeout(fetchUsage, 1500);
    };
    xhr.ontimeout = xhr.onerror = function () { setText(status, '切换请求失败，配置未确认修改。'); };
    xhr.send(form);
  }

  function initStats() {
    var devicesBtn = el('devmon-export-devices');
    var devicesJsonBtn = el('devmon-export-devices-json');
    var appBtn = el('devmon-export-apps');
    var domainBtn = el('devmon-export-domains');
    var exportAppsJson = el('devmon-export-apps-json');
    var exportDomainsJson = el('devmon-export-domains-json');
    var takeoverBtn = el('devmon-stats-takeover');
    var restoreBtn = el('devmon-stats-restore');
    var saveBtn = el('devmon-stats-save');
    var backupBtn = el('devmon-stats-backup');
    var restoreBackupBtn = el('devmon-stats-restore-backup');
    if (devicesBtn) { devicesBtn.addEventListener('click', function () { statsExport('devices', 'csv'); }); }
    if (devicesJsonBtn) { devicesJsonBtn.addEventListener('click', function () { statsExport('devices', 'json'); }); }
    if (appBtn) { appBtn.addEventListener('click', function () { statsExport('applications', 'csv'); }); }
    if (domainBtn) { domainBtn.addEventListener('click', function () { statsExport('domains', 'csv'); }); }
    if (exportAppsJson) { exportAppsJson.addEventListener('click', function () { statsExport('applications', 'json'); }); }
    if (exportDomainsJson) { exportDomainsJson.addEventListener('click', function () { statsExport('domains', 'json'); }); }
    if (takeoverBtn) { takeoverBtn.addEventListener('click', function () { statsSwitch('takeover'); }); }
    if (restoreBtn) { restoreBtn.addEventListener('click', function () { statsSwitch('restore'); }); }
    if (saveBtn) { saveBtn.addEventListener('click', saveStatsSettings); }
    if (backupBtn) {
      backupBtn.addEventListener('click', function () {
        if (URLS.statsBackup) { window.location.href = URLS.statsBackup; }
      });
    }
    if (restoreBackupBtn) { restoreBackupBtn.addEventListener('click', restoreStatsBackup); }
  }

  /* ---------------- UPnP / NAT-PMP live mappings ----------------
     Read-only: the endpoint reports the redirections the daemon already
     installed (iptables MINIUPNPD on fw3, nftables on fw4) joined with its
     lease descriptions. These mappings are what game/voice/P2P NAT traversal
     uses, so the page shows them next to the traffic ledger. */
  function fetchUpnp() {
    if (!URLS.upnp) { return; }
    var xhr = new XMLHttpRequest();
    xhr.open('GET', URLS.upnp + (URLS.upnp.indexOf('?') >= 0 ? '&' : '?') + 'ts=' + Date.now(), true);
    xhr.timeout = 8000;
    xhr.onload = function () {
      if (xhr.status === 200) {
        try {
          S.upnp = JSON.parse(xhr.responseText);
          S.upnpTs = Math.floor(Date.now() / 1000);
        } catch (e) { /* keep the previous table rather than blanking it */ }
        renderUpnp();
      }
    };
    xhr.send();
  }

  function upnpSourceLabel(src) {
    if (src === 'iptables') { return 'iptables (fw3)'; }
    if (src === 'nft') { return 'nftables (fw4)'; }
    return '无';
  }

  function renderUpnp() {
    var tbody = el('devmon-upnp-rows');
    if (!tbody) { return; }
    var loading = el('devmon-upnp-loading');
    if (loading && loading.parentNode) { loading.parentNode.removeChild(loading); }
    var d = S.upnp || { rows: [], count: 0, source: 'none' };
    setText(el('devmon-upnp-running'), d.running ? '运行中' : '未运行');
    setText(el('devmon-upnp-enabled'), d.enabled ? '已启用' : '未启用');
    setText(el('devmon-upnp-natpmp'), d.natpmp ? '已启用' : '未启用');
    var rows = (d.rows || []).slice(0);
    setText(el('devmon-upnp-count'), String(typeof d.count === 'number' ? d.count : rows.length));
    setText(el('devmon-upnp-source'), upnpSourceLabel(d.source));
    var note = '租约文件：' + (d.lease_file || '-');
    if (d.truncated) { note += '（映射过多，只显示前 ' + rows.length + ' 条）'; }
    setText(el('devmon-upnp-note'), note);

    rows.sort(function (a, b) { return (a.ext_port || 0) - (b.ext_port || 0); });
    tbody.textContent = '';
    if (!rows.length) {
      var tr0 = document.createElement('tr');
      var td0 = document.createElement('td');
      td0.colSpan = 6;
      td0.textContent = (d.running === false)
        ? 'UPnP 服务当前没有运行：去 服务 → UPnP 检查开关。'
        : '当前没有活动的 UPnP / NAT-PMP 映射：设备没有申请，或程序已释放。';
      tr0.appendChild(td0);
      tbody.appendChild(tr0);
      return;
    }
    var i, k;
    for (i = 0; i < rows.length; i++) {
      var r = rows[i];
      var cells = [
        String(r.proto || '').toUpperCase(),
        String(r.ext_port || ''),
        usageLabel(String(r.int_addr || '')),
        String(r.int_addr || ''),
        String(r.int_port || ''),
        r.descr || ''
      ];
      var tr = document.createElement('tr');
      for (k = 0; k < cells.length; k++) {
        var td = document.createElement('td');
        if (k === 1) { td.className = 'num'; }
        if (k === 4 || k === 5) { td.className = 'devmon-col-sm-hide'; }
        td.textContent = cells[k];
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  function dnsText(v) {
    if (v === 0) { return '正常'; }
    if (v === 1) { return '失败'; }
    if (v === 2) { return '不可测'; }
    return '等待';
  }
  function watchStateText(s) {
    var map = {
      'normal': '正常', 'suspect': '疑似异常（记录中）', 'outage': '确认断网（记录中）',
      'recovering': '恢复观察（记录中）', 'unknown': '观察中'
    };
    return map[s] || s || '-';
  }
  function pubDetailText(detail) {
    if (!detail) { return ''; }
    var parts = detail.split(',');
    var out = [];
    var i;
    for (i = 0; i < parts.length; i++) {
      var seg = parts[i].split(':');
      if (seg.length < 3) { continue; }
      out.push(seg[0] + (seg[1] === '0' ? ' ' + seg[2] + 'ms' : ' 失败'));
    }
    return out.join('，');
  }
  function renderWatch() {
    var w = S.watch;
    var nowSec = Math.floor(Date.now() / 1000);
    var st = el('devmon-watch-state');
    if (!w) {
      setStateClass(st, 'devmon-state-idle');
      setText(st, '未运行或等待首次数据');
      banner('devmon-watch-banner',
        S.firstDataAt && (nowSec - S.firstDataAt) > FIRST_DATA_GRACE_SEC
          ? '记录器数据未获取：可能未运行（/tmp/devmon/watch/watch.log）。' : '', 'info');
      return;
    }
    var activeEvent = w.event || null;
    var auth = w.auth || {};
    var policyLabel = (auth.http_proxy_bans || auth.ip_proxy_bans)
      ? '网络门户报告代理行为封禁' : '网络策略限制';
    var cls = 'devmon-state-idle';
    var text = watchStateText(w.state);
    if (auth.state === 'login-required') { text = '需要网络认证（记录中）'; }
    else if (auth.state === 'suspect') { text = '疑似需要网络认证（记录中）'; }
    else if (auth.state === 'policy-restriction') { text = policyLabel + '（记录中）'; }
    else if (auth.state === 'policy-suspect') { text = '疑似' + policyLabel + '（记录中）'; }
    if (w.state === 'normal') { cls = 'devmon-state-ok'; }
    else if (w.state === 'suspect' || w.state === 'recovering') { cls = 'devmon-state-warn'; }
    else if (w.state === 'outage') { cls = 'devmon-state-err'; }
    if (activeEvent) { text = text + ' · 事件 ' + activeEvent.id; }
    setStateClass(st, cls);
    setText(st, text + '（' + fmtAge(nowSec - S.watchTs) + '）');

    /* traceable notices on transitions, deduped client-side */
    if (S.prevWatchState && S.prevWatchState !== w.state) {
      addNotice('watch-state:' + w.state, '记录器状态：' + text, 'info');
    }
    S.prevWatchState = w.state;
    if (activeEvent && S.prevEventId !== activeEvent.id) {
      addNotice('event:' + activeEvent.id,
        '开始记录事件 ' + activeEvent.id + '（原因：' + (activeEvent.layers || 'first-fail') + '）', 'warn');
      S.prevEventId = activeEvent.id;
    }
    var degKey = (w.degraded || []).join(',');
    if (S.prevDegraded !== '' && degKey !== S.prevDegraded && degKey) {
      addNotice('degraded:' + degKey, '降级提示：' + (w.degraded || []).join('、'), 'warn');
    }
    S.prevDegraded = degKey;

    var pub = w.pub || {};
    var pubText = (pub.ok || 0) + ' / ' + (pub.total || 0) + ' 可达';
    if ((pub.rtt_ms || 0) > 0) { pubText += ' · 均 ' + pub.rtt_ms + 'ms'; }
    if ((pub.rtt_max_ms || 0) > 0) { pubText += ' · 峰 ' + pub.rtt_max_ms + 'ms'; }
    var perTarget = pubDetailText(pub.detail);
    setText(el('devmon-watch-pub'), pubText + (perTarget ? '（' + perTarget + '）' : ''));
    var dns = w.dns || {};
    setText(el('devmon-watch-dns'),
      '本机 ' + dnsText(dns.local) + ' / 上游 ' + dnsText(dns.upstream) +
      (dns.elapsed_ms ? ' · ' + dns.elapsed_ms + 'ms' : '') +
      (dns.age >= 0 ? ' · ' + fmtAge(dns.age) : ''));
    var http = w.http || {};
    setText(el('devmon-watch-http'),
      (http.ok || 0) + ' / ' + (http.total || 0) + ' 正常（2xx）' +
      (http.elapsed_ms ? ' · ' + http.elapsed_ms + 'ms' : '') +
      (http.age >= 0 ? ' · ' + fmtAge(http.age) : '') +
      (http.codes && http.codes !== 'pending' ? ' · 码 ' + http.codes : '') +
      (auth.http_login_redirects ? ' · 登录页跳转 ' + auth.http_login_redirects : '') +
      (auth.http_policy_restrictions ? ' · 策略限制页 ' + auth.http_policy_restrictions : '') +
      (auth.http_proxy_bans ? '（其中代理行为封禁 ' + auth.http_proxy_bans + '）' : ''));
    var ip = w.ip || {};
    var ipText = ip.state === 'ready'
      ? (ip.ok || 0) + ' / ' + (ip.total || 0) + ' 有 HTTP 响应'
      : (ip.state === 'stale' ? '已过期' : (ip.state === 'pending' ? '等待' : '不可测'));
    setText(el('devmon-watch-ip'), ipText +
      (ip.elapsed_ms ? ' · ' + ip.elapsed_ms + 'ms' : '') +
      (ip.age >= 0 ? ' · ' + fmtAge(ip.age) : '') +
      (ip.codes && ip.codes !== 'pending' ? ' · 码 ' + ip.codes : '') +
      (auth.ip_login_redirects ? ' · 登录页跳转 ' + auth.ip_login_redirects : '') +
      (auth.ip_policy_restrictions ? ' · 策略限制页 ' + auth.ip_policy_restrictions : '') +
      (auth.ip_proxy_bans ? '（其中代理行为封禁 ' + auth.ip_proxy_bans + '）' : ''));
    var wan = w.wan || {};
    if (wan.up === 0 || wan.route === 0) {
      setText(el('devmon-watch-wan'), '未连接');
    } else if (wan.up !== 1 || wan.route !== 1) {
      setText(el('devmon-watch-wan'), '状态未知');
    } else {
      setText(el('devmon-watch-wan'), '已连接 ' + (wan.ip || ''));
    }
    setText(el('devmon-watch-degraded'),
      (w.degraded && w.degraded.length) ? w.degraded.join('、') : '无');
    var sys = w.sys || {};
    setText(el('devmon-watch-sys'),
      '连接 ' + (sys.ct_cur || 0) + '/' + (sys.ct_max || 0) +
      ' · 内存可用 ' + fmtBytes((sys.mem_avail || 0) * 1024) +
      ' · 负载 ' + (sys.load || 0));
    var sysWindow = sys.window || {};
    setText(el('devmon-watch-nfq'),
      '队列满 ' + (sys.nfq_queue_full || 0) +
      '（本窗 +' + (sysWindow.nfq_queue_full || 0) + '）' +
      ' · 投递失败 ' + (sys.nfq_delivery_failed || 0) +
      '（本窗 +' + (sysWindow.nfq_delivery_failed || 0) + '）');
    var policy = S.policy || {};
    var aqm = (policy.shaping && policy.shaping.aqm) || policy.aqm || {};
    var aqmDown = (aqm.down || {}).dropped || 0;
    var aqmUp = (aqm.up || {}).dropped || 0;
    setText(el('devmon-watch-counters'),
      'AQM↓ ' + fmtBytes(aqmDown) + ' · AQM↑ ' + fmtBytes(aqmUp) +
      ' · 探测失败 连续 ' + (sys.endpoint_fail_streak || 0) +
      ' 轮（本次启动累计 ' + (sys.endpoint_fail_rounds || 0) + '）' +
      ' · 当前 ' + (sys.endpoint_fail_layers || 0) + ' 层失败' +
      ' · conntrack本窗 +' + (sysWindow.ct_drop || 0) +
      ' · softnet本窗 +' + (sysWindow.softnet_drop || 0));

    banner('devmon-watch-banner', auth.state === 'login-required'
      ? '网络要求重新认证：已连续观测到登录页跳转，正在记录现场。'
      : (auth.state === 'suspect'
        ? '检测到网络登录页跳转：正在留证，等待新的探测结果确认。'
        : (auth.state === 'policy-restriction'
          ? '检测到' + policyLabel + '页：已连续命中普通 HTTP 限制响应，正在记录现场。'
          : (auth.state === 'policy-suspect'
            ? '疑似命中' + policyLabel + '页：正在留证，等待新的探测结果确认。'
        : (w.state === 'outage'
      ? '确认断网：正在记录现场。恢复后将自动保存诊断包（事件页可下载）。'
      : (w.state === 'suspect' ? '疑似异常：探测出现失败，尚未达到确认条件，正在记录。' : ''))))));
  }

  /* ---------------- device table: stable rows, incremental updates -------
     Row identity = device IP. Default order is server order; explicit sort
     only repositions existing rows. Detail is one-expanded-at-a-time and
     survives refresh because the DOM nodes are reused, not rebuilt. */
  function identityFor(dev) {
    var i;
    if (!S.identity.length) { return null; }
    var mac = (dev.mac || '').toLowerCase();
    if (mac && mac !== '-') {
      for (i = 0; i < S.identity.length; i++) {
        if ((S.identity[i].last_mac || '').toLowerCase() === mac) { return S.identity[i]; }
      }
      // A new client can receive an old IP before the registry refreshes.
      // Do not offer a device action with the previous client's identity.
      return null;
    }
    if (dev.ip) {
      for (i = 0; i < S.identity.length; i++) {
        if (S.identity[i].last_ip === dev.ip) { return S.identity[i]; }
      }
    }
    return null;
  }
  function anchorText(dev) {
    var entry = identityFor(dev);
    if (!entry) { return '未建档（设备获得租约后自动建档）'; }
    var kind = ANCHOR_KIND_LABELS[entry.anchor_kind] || entry.anchor_kind;
    var conf = ANCHOR_CONFIDENCE_LABELS[entry.anchor_kind === 'ip' ? 'low'
      : (entry.anchor_kind === 'mac' ? 'high' : 'medium')];
    var text = kind + '锚定 · ' + entry.anchor_value + ' · 置信度' + conf;
    if ((entry.mac_history_count || 0) > 1) {
      text += ' · 已记录 ' + entry.mac_history_count + ' 个 MAC';
    }
    return text;
  }
  function deviceBlockInfo(dev) {
    var entry = identityFor(dev);
    var runtime = S.policyRuntime || {};
    var observed = Array.isArray(runtime.observed_blocks);
    var applied = observed ? runtime.observed_blocks : (runtime.applied || []);
    var mac = (dev.mac || '').toLowerCase();
    var configured = false;
    var blocked = false;
    var partial = false;
    var groupBlocked = false;
    var residual = false;
    var ruleName = '';
    function addressNumber(address) {
      var parts = String(address || '').split('.');
      if (parts.length !== 4) { return null; }
      var value = 0;
      for (var n = 0; n < 4; n++) {
        if (!/^(0|[1-9][0-9]{0,2})$/.test(parts[n]) || Number(parts[n]) > 255) { return null; }
        value = value * 256 + Number(parts[n]);
      }
      return value;
    }
    var ipNumber = addressNumber(dev.ip);
    S.policyRules.forEach(function (rule) {
      if (entry && rule.device_id === entry.device_id && rule.enable === '1' && rule.block === '1') {
        configured = true;
      }
    });
    var wan = runtime.wan_dev;
    var hookValid = typeof runtime.block_hook_copies === 'number' && runtime.block_hook_copies >= 1
      && Math.floor(runtime.block_hook_copies) === runtime.block_hook_copies;
    var wanValid = typeof wan === 'string' && /^[A-Za-z0-9._-]+$/.test(wan);
    applied.forEach(function (block) {
      var target = observed ? block.target : runtime.block_target;
      var output = observed ? block.wan_dev : runtime.wan_dev;
      if (!hookValid || !wanValid || output !== wan || (target !== 'REJECT' && target !== 'DROP')
          || (!observed && block.kind !== 'block')) { return; }
      var prefix = String(block.detail || '').split('/');
      var network = addressNumber(prefix[0]);
      if (ipNumber === null || network === null || prefix.length !== 2
          || !/^(0|[1-9][0-9]?)$/.test(prefix[1]) || Number(prefix[1]) > 32) { return; }
      var size = Math.pow(2, 32 - Number(prefix[1]));
      if (network % size !== 0 || Math.floor(ipNumber / size) !== network / size) { return; }
      var blockMac = typeof block.mac === 'string' ? block.mac.toLowerCase() : null;
      if (blockMac !== null && blockMac !== '-' && (!mac || blockMac !== mac)) { return; }
      if (block.full_scope !== true) {
        partial = true;
        return;
      }
      var origins = false;
      S.policyRules.forEach(function (rule, index) {
        var selectors = rule.block_selectors || [];
        var matches = selectors.some(function (selector) {
          return selector.cidr === block.detail && typeof selector.mac === 'string'
            && selector.mac.toLowerCase() === blockMac;
        });
        // Published status before MAC readback identifies only the original
        // saved rule. It cannot establish another rule's exact selector.
        if (!observed && blockMac === null) {
          matches = block.rule === index && rule.enable === '1' && rule.block === '1'
            && rule.resolved_ip === dev.ip && block.detail === dev.ip + '/32';
        }
        if (!matches) { return; }
        origins = true;
        if (rule.target) { groupBlocked = true; }
        else if (entry && rule.device_id === entry.device_id) { ruleName = rule.name || ''; }
      });
      if (blockMac === null && !origins) { return; }
      blocked = true;
      if (observed && !origins) { residual = true; }
    });
    return { known: !!(entry && entry.device_id), configured: configured, blocked: blocked,
      groupBlocked: groupBlocked, residual: residual, partial: partial,
      uncertain: runtime.block_readback_error === true,
      ruleName: ruleName, deviceId: entry && entry.device_id };
  }
  function statusInfo(dev) {
    if (dev.online) { return { text: '在线', cls: 'devmon-state-ok' }; }
    if (dev.known) { return { text: '最近离线（有租约）', cls: 'devmon-state-idle' }; }
    return { text: '未确认（无租约）', cls: 'devmon-state-idle' };
  }
  function rateNote(dev) {
    if (dev.rate_reset) { return '计数器已重置，本轮速率不可信'; }
    if (!dev.rate_valid) { return '速率未生效（服务未启用、无规则或刚启动）'; }
    return '';
  }
  function makeCell(cls) {
    var td = document.createElement('td');
    if (cls) { td.className = cls; }
    return td;
  }
  function buildRow(key) {
    var tr = document.createElement('tr');
    tr.setAttribute('data-key', key);
    var nameTd = makeCell('');
    var dot = document.createElement('span');
    dot.className = 'devmon-dot';
    dot.setAttribute('aria-hidden', 'true');
    nameTd.appendChild(dot);
    var nameDiv = document.createElement('span');
    nameTd.appendChild(nameDiv);
    var macDiv = document.createElement('div');
    macDiv.className = 'devmon-sub devmon-col-sm-hide';
    nameTd.appendChild(macDiv);
    tr.appendChild(nameTd);
    tr.appendChild(makeCell('devmon-col-sm-hide'));
    tr.appendChild(makeCell('devmon-state'));
    tr.appendChild(makeCell('num'));
    tr.appendChild(makeCell('num'));
    tr.appendChild(makeCell('num'));
    var btnTd = makeCell('');
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.setAttribute('aria-expanded', 'false');
    btn.textContent = '详情';
    var detailId = 'devmon-detail-' + key.replace(/[^A-Za-z0-9_-]/g, '_');
    btn.setAttribute('aria-controls', detailId);
    btn.addEventListener('click', function () { toggleDetail(key); });
    btnTd.appendChild(btn);
    tr.appendChild(btnTd);
    var detailTr = document.createElement('tr');
    detailTr.className = 'devmon-detail-row';
    detailTr.id = detailId;
    detailTr.hidden = true;
    var detailTd = document.createElement('td');
    detailTd.colSpan = 7;
    var grid = document.createElement('div');
    grid.className = 'devmon-detail-grid';
    detailTd.appendChild(grid);
    detailTr.appendChild(detailTd);
    return {
      tr: tr, detailTr: detailTr,
      dot: dot, name: nameDiv, mac: macDiv,
      cells: {
        ip: tr.children[1], status: tr.children[2],
        rx: tr.children[3], tx: tr.children[4], conns: tr.children[5]
      },
      btn: btn, grid: grid, dev: null
    };
  }
  function detailText(dev) {
    var html = [];
    html.push(['状态', statusInfo(dev).text]);
    html.push(['身份锚定', anchorText(dev)]);
    var blockInfo = deviceBlockInfo(dev);
    if (blockInfo.known || blockInfo.blocked || blockInfo.partial || blockInfo.uncertain) {
      var blockText = '未禁网';
      if (blockInfo.residual) {
        blockText = '撤销失败，等待重试';
      } else if (blockInfo.uncertain) {
        blockText = '禁网内核读取失败，状态未确认';
      } else if (blockInfo.blocked) {
        blockText = blockInfo.groupBlocked ? '已被地址组规则禁网，请在规则列表修改'
          : '已禁网' + (blockInfo.ruleName ? '（规则：' + blockInfo.ruleName + '）' : '');
      } else if (blockInfo.partial) {
        blockText = '存在部分匹配规则，未确认完整禁网';
      } else if (blockInfo.configured) {
        blockText = '禁网未生效（内核未回读到）';
      }
      html.push(['禁网状态', blockText]);
    }
    html.push(['连接数', String(dev.conns || 0) + (dev.conns_net === null || dev.conns_net === undefined ? '' : '（较上次 ' + dev.conns_net + '）')]);
    html.push(['下行累计', fmtBytes(dev.rx_total)]);
    html.push(['上行累计', fmtBytes(dev.tx_total)]);
    html.push(['速率说明', rateNote(dev) || '正常']);
    html.push(['数据来源', dev.known ? 'DHCP 租约' : 'LAN 内活动地址（未确认身份）']);
    return html;
  }
  function updateDetail(key) {
    var row = S.rows[key];
    if (!row || !row.dev) { return; }
    if (S.expandedKey === key && row.detailTr.hidden) { row.detailTr.hidden = false; row.btn.setAttribute('aria-expanded', 'true'); }
    if (S.expandedKey !== key) { row.detailTr.hidden = true; row.btn.setAttribute('aria-expanded', 'false'); return; }
    var grid = row.grid;
    grid.textContent = '';
    var items = detailText(row.dev);
    var i;
    for (i = 0; i < items.length; i++) {
      var div = document.createElement('div');
      var k = document.createElement('span');
      k.className = 'devmon-k';
      k.textContent = items[i][0] + '：';
      div.appendChild(k);
      div.appendChild(esc(items[i][1]));
      grid.appendChild(div);
    }
    var blockInfo = deviceBlockInfo(row.dev);
    if (!blockInfo.known) { return; }
    var actionDiv = document.createElement('div');
    var actionBtn = document.createElement('button');
    actionBtn.type = 'button';
    actionBtn.className = blockInfo.configured ? 'devmon-btn-unblock' : 'devmon-btn-block';
    actionBtn.textContent = blockInfo.configured ? '解禁' : '禁网';
    if (blockInfo.groupBlocked) {
      actionBtn.textContent = blockInfo.configured ? '解除设备规则' : '地址组已禁网';
      actionBtn.title = '地址组规则需要在“限速与禁网”的规则列表修改。';
      actionBtn.setAttribute('aria-label', actionBtn.textContent + '，地址组规则需在限速与禁网规则列表修改');
    }
    actionBtn.disabled = !URLS.policyDevice;
    if (blockInfo.groupBlocked && !blockInfo.configured) { actionBtn.disabled = true; }
    if (blockInfo.residual && !blockInfo.configured) {
      actionBtn.textContent = '撤销失败，等待重试';
      actionBtn.disabled = true;
    }
    var actionStatus = document.createElement('span');
    actionStatus.setAttribute('role', 'status');
    actionStatus.setAttribute('aria-live', 'polite');
    actionBtn.addEventListener('click', function () {
      postDeviceAction(blockInfo.configured ? 'unblock' : 'block', blockInfo.deviceId, actionBtn, actionStatus);
    });
    actionDiv.appendChild(actionBtn);
    actionDiv.appendChild(actionStatus);
    grid.appendChild(actionDiv);
  }
  function postDeviceAction(action, deviceId, btn, statusNode) {
    if (!URLS.policyDevice || !deviceId || S.deviceActionInFlight) { return; }
    S.deviceActionInFlight = true;
    btn.disabled = true;
    var originalText = btn.textContent;
    btn.textContent = '提交中…';
    var xhr = new XMLHttpRequest();
    xhr.open('POST', URLS.policyDevice, true);
    xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
    xhr.timeout = 20000;
    xhr.onload = function () {
      S.deviceActionInFlight = false;
      btn.disabled = false;
      btn.textContent = originalText;
      var payload = null;
      try { payload = JSON.parse(xhr.responseText); } catch (e) { /* fall through */ }
      /* The server answers {"saved":true,...} on success and
         {"saved":false,"error":...} on rejection. The success field is
         "saved", not "ok": checking the wrong name made every successful
         click render as a failure and skip the refresh, which is what made
         the device buttons look dead. */
      if (xhr.status === 200 && payload && payload.saved) {
        var outcome = action === 'block' ? '已提交禁网' : '已提交解禁';
        var detail = payload.block_auto_enabled
          ? '，设备禁网已启用，请稍后查看生效状态。'
          : '，请稍后查看生效状态。';
        addNotice('device-' + action + ':' + deviceId, outcome + detail, 'info');
        setText(statusNode, outcome + detail);
        fetchPolicy();
        fetchIdentity();
      } else {
        var reason = (payload && payload.error) ? (policyErrorText(payload.error) || payload.error) : '请求失败（HTTP ' + xhr.status + '）';
        addNotice('device-err:' + deviceId, '设备策略提交失败：' + reason, 'warn');
        setText(statusNode, '设备策略提交失败，' + reason);
      }
    };
    xhr.ontimeout = function () {
      S.deviceActionInFlight = false;
      btn.disabled = false;
      btn.textContent = originalText;
      addNotice('device-err:' + deviceId, '设备策略提交超时，请稍后在策略页确认。', 'warn');
      setText(statusNode, '设备策略提交超时，请稍后在策略页确认。');
    };
    xhr.onerror = function () {
      S.deviceActionInFlight = false;
      btn.disabled = false;
      btn.textContent = originalText;
      addNotice('device-err:' + deviceId, '设备策略提交失败。', 'warn');
      setText(statusNode, '设备策略提交失败。');
    };
    xhr.send('token=' + encodeURIComponent(CSRF_TOKEN)
      + '&device_id=' + encodeURIComponent(deviceId)
      + '&action=' + encodeURIComponent(action));
  }
  function toggleDetail(key) {
    S.expandedKey = (S.expandedKey === key) ? null : key;
    var k;
    for (k in S.rows) { updateDetail(k); }
  }
  function deviceVisible(dev) {
    var q = S.search;
    if (S.filterMode === 'online' && !dev.online) { return false; }
    if (S.filterMode === 'offline' && dev.online) { return false; }
    if (!q) { return true; }
    var hay = ((dev.hostname || '') + ' ' + (dev.ip || '') + ' ' + (dev.mac || '')).toLowerCase();
    return hay.indexOf(q) >= 0;
  }
  function sortDevices(devs) {
    if (S.sortMode === 'default') { return devs; }
    var field = S.sortMode === 'rx' ? 'rx_bps' : (S.sortMode === 'tx' ? 'tx_bps' : 'conns');
    return devs.slice().sort(function (a, b) { return (b[field] || 0) - (a[field] || 0); });
  }
  function renderDevices(devs, threshold) {
    var tbody = el('devmon-rows');
    if (!tbody) { return; }
    var loadingTr = el('devmon-rows-loading');
    if (loadingTr && loadingTr.parentNode) { loadingTr.parentNode.removeChild(loadingTr); }
    var visible = [];
    var i, key;
    for (i = 0; i < devs.length; i++) {
      if (deviceVisible(devs[i])) { visible.push(devs[i]); }
    }
    visible = sortDevices(visible);
    var seen = {};
    for (i = 0; i < visible.length; i++) {
      var dev = visible[i];
      key = dev.ip || (dev.mac || 'dev');
      seen[key] = true;
      var row = S.rows[key];
      if (!row) {
        row = buildRow(key);
        S.rows[key] = row;
        tbody.appendChild(row.tr);
        tbody.appendChild(row.detailTr);
      }
      row.dev = dev;
      setStateClass(row.dot, 'devmon-dot' + (dev.online ? ' on' : ''));
      setText(row.name, dev.hostname || '(unnamed)');
      setText(row.mac, dev.mac || '');
      var si = statusInfo(dev);
      setStateClass(row.cells.status, 'devmon-state ' + si.cls);
      setText(row.cells.status, si.text);
      setText(row.cells.ip, dev.ip || '');
      setText(row.cells.rx, fmtRate(dev.rx_bps));
      setText(row.cells.tx, fmtRate(dev.tx_bps));
      setText(row.cells.conns, String(dev.conns || 0));
      row.cells.conns.className = 'num' + ((dev.conns || 0) > threshold ? ' devmon-conns-hot' : '');
      row.btn.setAttribute('aria-label', '查看 ' + (dev.hostname || dev.ip || key) + ' 详情');
      updateDetail(key);
      if (S.sortMode !== 'default') { tbody.appendChild(row.tr); tbody.appendChild(row.detailTr); }
    }
    for (key in S.rows) {
      if (!seen[key]) {
        tbody.removeChild(S.rows[key].tr);
        tbody.removeChild(S.rows[key].detailTr);
        delete S.rows[key];
      }
    }
    /* Empty state is a singleton row: created once, then only toggled, so
       repeated renders never accumulate duplicate placeholder rows. */
    var emptyTr = el('devmon-rows-empty');
    if (!emptyTr) {
      emptyTr = document.createElement('tr');
      emptyTr.id = 'devmon-rows-empty';
      var emptyTd = document.createElement('td');
      emptyTd.colSpan = 7;
      emptyTd.textContent = '暂无设备数据（首次采集约需一个周期）。';
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
    }
    emptyTr.hidden = !!devs.length;
    var total = devs.length;
    var onlineN = 0;
    for (i = 0; i < devs.length; i++) { if (devs[i].online) { onlineN = onlineN + 1; } }
    setText(el('devmon-count'), '共 ' + total + ' 台（在线 ' + onlineN + '）· 阈值 ' + threshold + ' 连接');
  }

  /* ---------------- events tab ---------------- */
  function endStateText(s) {
    var map = {
      'recovered': '已恢复',
      'false-alarm': '未达断网确认（旧语义：其间可能仍有部分失败或卡顿）',
      'degraded': '部分异常（未达断网确认，但探测确有失败）',
      'manual': '人工留证'
    };
    return map[s] || s || '-';
  }
  function eventClassText(s, policyType) {
    if (s === 'policy-restriction') {
      var types = {
        'proxy-ban': '网络门户报告代理行为封禁',
        'share-restriction': '网络共享策略限制',
        'mixed': '网络门户多种限制提示'
      };
      return types[policyType] || '网络策略限制';
    }
    var map = {
      'local-wifi': '本机 Wi-Fi',
      'router-resource': '路由器资源',
      'wan-dhcp': 'WAN / 路由 / DHCP',
      'dns-only': '仅 DNS 路径',
      'portal-logout': '门户要求重新认证',
      'beyond-gateway': '网关之外',
      'unknown': '证据不足'
    };
    return map[s] || '证据不足';
  }
  function portalStateText(s, kind) {
    if (s === 'policy-restriction' && kind === 'proxy-ban') {
      return '网络门户报告代理行为封禁';
    }
    var map = {
      'success': '认证会话仍在',
      'success-literal': '认证会话仍在',
      'login': '要求重新登录',
      'login-literal': '要求重新登录',
      'policy-restriction': '检测到策略限制页',
      'timeout': '门户超时',
      'unreachable': '门户不可达',
      'reachable-empty': '门户可达（空响应）',
      'reachable-page': '门户可达（页面）',
      'portal-redirect': '门户跳转',
      'server-error': '门户服务错误',
      'probe-error': '门户探测失败',
      'unexpected': '门户响应未识别',
      'unavailable': '门户不可测'
    };
    return map[s] || (s ? '门户：' + s : '未记录');
  }
  function upstreamStateText(s, ok, total) {
    var suffix = (total > 0) ? '（' + ok + '/' + total + '）' : '';
    var map = {
      'ok': '均有 ICMP 回复',
      'partial': '部分有 ICMP 回复',
      'no-reply': '均无 ICMP 回复',
      'unavailable': '不可测'
    };
    return (map[s] || (s ? '上游：' + s : '未记录')) + suffix;
  }
  function renderEvents(d) {
    var events = (d && d.events) || [];
    var tbody = el('devmon-events-rows');
    if (!tbody) { return; }
    var retainedDetails = {};
    for (var savedIndex = 0; savedIndex < events.length; savedIndex++) {
      var savedId = String(events[savedIndex].id || '');
      if (S.eventDetails[savedId]) { retainedDetails[savedId] = S.eventDetails[savedId]; }
    }
    S.eventDetails = retainedDetails;
    var loadingTr = el('devmon-events-loading');
    if (loadingTr && loadingTr.parentNode) { loadingTr.parentNode.removeChild(loadingTr); }
    tbody.textContent = '';
    /* Events list is small and bounded (server caps saved events), so a full
       rebuild per poll is safe and simpler than row reuse. */
    if (!events.length) {
      var tr0 = document.createElement('tr');
      var td0 = document.createElement('td');
      td0.colSpan = 8;
      td0.textContent = '暂无已保存事件。确认断网、部分异常或人工留证结束后会出现在这里。';
      tr0.appendChild(td0);
      tbody.appendChild(tr0);
      return;
    }
    var i;
    for (i = 0; i < events.length; i++) {
      var ev = events[i];
      var tr = document.createElement('tr');
      var idTd = document.createElement('td');
      idTd.textContent = ev.id || '';
      tr.appendChild(idTd);
      var timeTd = document.createElement('td');
      timeTd.textContent = toLocalTime(ev.started_utc);
      tr.appendChild(timeTd);
      var stateTd = document.createElement('td');
      stateTd.textContent = endStateText(ev.end_state);
      tr.appendChild(stateTd);
      var classTd = document.createElement('td');
      classTd.textContent = eventClassText(ev.event_class, ev.policy_type);
      classTd.title = '仅按事件包中已有的 WAN、门户、DNS/HTTP、LAN/Wi-Fi 与资源证据分类；证据矛盾或不足时显示“证据不足”。';
      tr.appendChild(classTd);
      var portalTd = document.createElement('td');
      portalTd.textContent = portalStateText(ev.portal_state, ev.portal_kind);
      portalTd.title = '断网期间的门户响应，恢复过程见诊断包' +
        (ev.portal_code > 0 ? ' · HTTP ' + ev.portal_code : '');
      tr.appendChild(portalTd);
      var upstreamTd = document.createElement('td');
      upstreamTd.textContent = upstreamStateText(ev.upstream_state, ev.upstream_ok, ev.upstream_total);
      upstreamTd.title = '断网期间的短 ICMP 探测，只表示是否收到回复，不直接证明转发断路';
      tr.appendChild(upstreamTd);
      var sizeTd = document.createElement('td');
      sizeTd.className = 'num';
      sizeTd.textContent = fmtBytes(ev.bytes || 0);
      tr.appendChild(sizeTd);
      var opTd = document.createElement('td');
      var detail = S.eventDetails[String(ev.id || '')];
      var detailButton = document.createElement('button');
      detailButton.type = 'button';
      detailButton.textContent = '设备活动';
      detailButton.setAttribute('aria-expanded', detail && detail.expanded ? 'true' : 'false');
      var detailRowId = 'devmon-event-detail-' + i;
      detailButton.setAttribute('aria-controls', detailRowId);
      detailButton.setAttribute('aria-label', '查看事件 ' + (ev.id || '') + ' 的设备活动');
      var detailsTd = document.createElement('td');
      detailsTd.colSpan = 8;
      var detailsContent = document.createElement('div');
      detailsContent.setAttribute('role', 'region');
      detailsContent.setAttribute('aria-label', '事件 ' + (ev.id || '') + ' 的设备活动');
      detailsTd.appendChild(detailsContent);
      var detailsRow = document.createElement('tr');
      detailsRow.id = detailRowId;
      detailsRow.className = 'devmon-detail-row';
      detailsRow.hidden = !(detail && detail.expanded);
      detailsRow.appendChild(detailsTd);
      (function (eventId, button, row, cell) {
        button.addEventListener('click', function () {
          toggleEventDetails(eventId, button, row, cell);
        });
      }(String(ev.id || ''), detailButton, detailsRow, detailsContent));
      opTd.appendChild(detailButton);
      opTd.appendChild(esc(' '));
      var a = document.createElement('a');
      a.href = URLS.eventDownload + '?id=' + encodeURIComponent(ev.id || '');
      var evLabel = '下载事件 ' + (ev.id || '') + ' 的诊断包';
      a.textContent = '下载诊断包';
      a.setAttribute('aria-label', evLabel);
      a.setAttribute('hreflang', 'zh');
      opTd.appendChild(a);
      tr.appendChild(opTd);
      tbody.appendChild(tr);
      tbody.appendChild(detailsRow);
      if (detail) { detail.container = detailsContent; }
      if (detail && detail.expanded) {
        renderEventDetails(detail, detailsContent);
      }
    }
  }

  function eventPhaseText(phase) {
    var labels = { pre: '事件前', during: '事件期间', recovering: '恢复中' };
    return labels[phase] || '阶段未知';
  }
  function eventNeighborText(value) {
    var labels = {
      none: '无邻居项', reachable: '可达', stale: '陈旧',
      delay: '延迟确认', probe: '探测中', permanent: '永久项', unknown: '未知'
    };
    return labels[value] || '未知';
  }
  function eventChangeText(kind) {
    var labels = { observed: '新观察到', changed: '状态变化', unobserved: '未观察到' };
    return labels[kind] || '变化类型未知';
  }
  function eventOffsetText(value) {
    if (typeof value !== 'number' || !isFinite(value)) { return '时间未知'; }
    var seconds = Math.round(value / 1000);
    if (seconds < 0) { return '事件前 ' + Math.abs(seconds) + ' 秒'; }
    return '事件后 ' + seconds + ' 秒';
  }
  function eventLeaseActionText(event) {
    if (event.kind === 'lease-association') { return '关联变化'; }
    var labels = { add: '租约新增', old: '租约续期', del: '租约删除' };
    return labels[event.action] || '租约事件未知';
  }
  function eventWifiChangeText(kind) {
    var labels = {
      observed: '采样时已关联',
      join: '新关联',
      leave: '后续样本未观察到',
      changed: '接口变化'
    };
    return labels[kind] || '关联状态未知';
  }
  function renderEventLeaseEvents(activity, container) {
    var rows = Array.isArray(activity.lease_events) ? activity.lease_events : [];
    var missing = activity.lease_events_missing === true;
    var truncated = activity.lease_events_truncated === true;
    var captureState = activity.lease_capture_state || '';
    var captureStateMissing = activity.lease_capture_state_missing === true;
    var captureUnavailable = captureState === 'unavailable' ||
      captureState === 'absent' || captureState === 'conflict' ||
      captureState === 'unknown' || captureStateMissing;
    if (!rows.length && !missing && !truncated && !captureState) { return; }

    var heading = document.createElement('h4');
    heading.textContent = 'DHCP 租约变化';
    container.appendChild(heading);
    if (missing || truncated || captureUnavailable) {
      var marker = document.createElement('p');
      marker.className = 'devmon-sub';
      marker.setAttribute('role', 'status');
      marker.setAttribute('aria-live', 'polite');
      marker.textContent = (missing || captureUnavailable
        ? '部分 DHCP 租约事件未能采集。' : '') +
        (captureState === 'unavailable'
          ? ' devmon 的 DHCP hook 未配置，租约事件采集未启用。' : '') +
        (captureState === 'absent'
          ? ' devmon 的 DHCP hook 未配置，租约事件采集未启用。' : '') +
        (captureState === 'conflict'
          ? ' 其他 DHCP hook 正在使用，devmon 无法确认完整租约事件。' : '') +
        (captureState === 'unknown' || captureStateMissing
          ? ' DHCP hook 配置状态无法确认。' : '') +
        (truncated ? ' DHCP 租约事件列表已截断。' : '');
      container.appendChild(marker);
    }
    if (!rows.length) {
      if (!missing && !truncated && !captureUnavailable) {
        var empty = document.createElement('p');
        empty.className = 'devmon-sub';
        empty.textContent = '此事件没有记录到 DHCP 租约变化。';
        container.appendChild(empty);
      }
      return;
    }

    var table = document.createElement('table');
    table.className = 'devmon-table';
    var caption = document.createElement('caption');
    caption.textContent = '事件期间的 DHCP 租约事件';
    table.appendChild(caption);
    var head = document.createElement('thead');
    var headRow = document.createElement('tr');
    ['阶段', '相对时间', '动作', 'IP', 'MAC', '主机名', '此前关联'].forEach(function (label) {
      var th = document.createElement('th');
      th.scope = 'col';
      th.textContent = label;
      headRow.appendChild(th);
    });
    head.appendChild(headRow);
    table.appendChild(head);
    var body = document.createElement('tbody');
    var shownRows = rows.slice(0, 128);
    var index;
    for (index = 0; index < shownRows.length; index++) {
      var event = shownRows[index] || {};
      var row = document.createElement('tr');
      var phaseCell = document.createElement('td');
      phaseCell.textContent = eventPhaseText(event.phase);
      row.appendChild(phaseCell);
      var actionCell = document.createElement('td');
      actionCell.textContent = eventLeaseActionText(event);
      if (event.action === 'add' || event.kind === 'lease-association') {
        actionCell.className = 'devmon-state-ok';
        actionCell.title = event.kind === 'lease-association'
          ? 'DHCP 租约关联发生变化' : '检测到新的 DHCP 租约';
      }
      var offsetCell = document.createElement('td');
      offsetCell.textContent = eventOffsetText(event.offset_ms);
      row.appendChild(offsetCell);
      row.appendChild(actionCell);
      [
        event.ip || '—',
        event.mac || '—',
        event.hostname || '（无主机名）',
        (event.previous_ip && event.previous_ip !== '-' ? 'IP ' + event.previous_ip : '') +
          (event.previous_mac && event.previous_mac !== '-'
            ? ((event.previous_ip && event.previous_ip !== '-') ? ' · ' : '') +
              'MAC ' + event.previous_mac : '') || '未记录'
      ].forEach(function (value) {
        var cell = document.createElement('td');
        cell.textContent = String(value);
        row.appendChild(cell);
      });
      body.appendChild(row);
    }
    table.appendChild(body);
    container.appendChild(table);
    if (rows.length > shownRows.length && !truncated) {
      var viewLimit = document.createElement('p');
      viewLimit.className = 'devmon-sub';
      viewLimit.setAttribute('role', 'status');
      viewLimit.textContent = 'DHCP 租约事件达到页面显示上限，剩余事件未显示。';
      container.appendChild(viewLimit);
    }
  }
  function renderEventWifiEvents(activity, container) {
    var rows = Array.isArray(activity.wifi_station_events) ? activity.wifi_station_events : [];
    var samples = Array.isArray(activity.wifi_samples) ? activity.wifi_samples : [];
    var missing = activity.wifi_station_events_missing === true;
    var truncated = activity.wifi_station_events_truncated === true;
    var available = activity.wifi_station_events_available === true;
    if (!rows.length && !samples.length && !missing && !truncated && !available) { return; }
    var heading = document.createElement('h4');
    heading.textContent = 'Wi‑Fi 关联记录';
    container.appendChild(heading);
    var note = document.createElement('p');
    note.className = 'devmon-sub';
    var completeEmpty = samples.some(function (sample) {
      return sample.complete === true && sample.station_count === 0;
    });
    note.textContent = (missing || truncated ? 'Wi‑Fi 关联数据未能完整采集。' : '') +
      (missing ? '相关期间不能推断离开。' : '') +
      (completeEmpty ? '已记录成功空样本。' :
        (!rows.length && available ? '已有成功采样，但没有可显示的站点记录。' : '')) +
      (truncated ? ' Wi‑Fi 关联记录已截断。' : '') +
      ' “后续样本未观察到”仅表示该站点未出现在后续完整样本中，无法据此确认物理离开。';
    container.appendChild(note);
    if (!rows.length && !samples.length) { return; }
    var table = document.createElement('table');
    table.className = 'devmon-table';
    var caption = document.createElement('caption');
    caption.textContent = '事件前后 Wi‑Fi 关联记录';
    table.appendChild(caption);
    var head = document.createElement('thead');
    var headRow = document.createElement('tr');
    ['阶段', '相对时间', '采样记录', '关联记录', '接口', 'MAC', '不活跃时间'].forEach(function (label) {
      var th = document.createElement('th');
      th.scope = 'col';
      th.textContent = label;
      headRow.appendChild(th);
    });
    head.appendChild(headRow);
    table.appendChild(head);
    var body = document.createElement('tbody');
    samples.slice(0, 256).forEach(function (sample) {
      var row = document.createElement('tr');
      var values = [eventPhaseText(sample.phase), eventOffsetText(sample.offset_ms),
        sample.complete && sample.station_count === 0 ? '已记录成功空样本'
          : (sample.complete ? '完整采样 · ' + sample.station_count + ' 个站点'
            : '采样不完整')];
      while (values.length < 7) { values.push('—'); }
      values.forEach(function (value) {
        var cell = document.createElement('td');
        cell.textContent = String(value);
        row.appendChild(cell);
      });
      if (sample.gap_before) {
        row.title = '此前存在缺失或截断，不能与前一样本推断关联变化';
      }
      body.appendChild(row);
    });
    rows.slice(0, 256).forEach(function (event) {
      var row = document.createElement('tr');
      var changeText = eventWifiChangeText(event.kind);
      if (event.kind === 'changed' && event.previous_interface) {
        changeText += '（接口从 ' + event.previous_interface + ' 变为 ' +
          (event.interface || '未知') + '）';
      }
      [eventPhaseText(event.phase), eventOffsetText(event.offset_ms),
        '', changeText, event.interface || '—', event.mac || '—',
        typeof event.inactive_ms === 'number' ? String(event.inactive_ms) + ' ms' : '未知'
      ].forEach(function (value) {
        var cell = document.createElement('td');
        cell.textContent = String(value);
        row.appendChild(cell);
      });
      body.appendChild(row);
    });
    table.appendChild(body);
    container.appendChild(table);
  }
  function renderEventDetails(detail, container) {
    if (!container) { return; }
    container.textContent = '';
    var status = document.createElement('p');
    status.className = 'devmon-sub';
    status.setAttribute('role', 'status');
    status.setAttribute('aria-live', 'polite');
    container.appendChild(status);
    if (detail.error) {
      status.textContent = '设备活动暂时无法读取：' + detail.error + '。可收起后重新展开重试。';
      return;
    }
    if (detail.loading) {
      status.textContent = '正在读取事件设备活动…';
      return;
    }
    var data = detail.data || {};
    var activity = data.activity_devices;
    if (!activity) {
      status.textContent = '此事件包未包含设备活动记录，可能由较旧版本生成。';
      return;
    }
    renderEventLeaseEvents(activity, container);
    renderEventWifiEvents(activity, container);
    var phaseHistoryWarning = activity.phase_history_missing === true
      ? ' 事件阶段历史不完整，阶段标签可能不准确。' : '';
    if (activity.state !== 'recorded') {
      status.textContent = activity.missing
        ? '设备活动记录不可用：事件期间未取得可读的设备样本。'
        : '设备活动记录不可用：此事件包没有可显示的设备样本。';
      if (activity.stale) { status.textContent += ' 采集数据曾过期。'; }
      if (activity.truncated || (data.meta && data.meta.truncated)) {
        status.textContent += ' 事件记录已截断。';
      }
      status.textContent += phaseHistoryWarning;
      return;
    }
    var samples = Array.isArray(activity.samples) ? activity.samples : [];
    var shownSamples = samples.slice(0, 24);
    var viewTruncated = samples.length > shownSamples.length;
    status.textContent = (activity.stale ? '采集数据曾过期。' : '') +
      (activity.missing ? '部分时间段没有样本。' : '') +
      (activity.truncated || (data.meta && data.meta.truncated) || viewTruncated
        ? ' 事件记录已截断，以下只显示保留样本。' : '设备活动样本已记录。') +
      phaseHistoryWarning +
      ' “未观察到”只表示该设备未出现在某次采集样本中，不能证明设备物理断开。';
    if (!shownSamples.length) {
      var empty = document.createElement('p');
      empty.textContent = '没有可显示的设备样本。';
      container.appendChild(empty);
      return;
    }
    var sampleIndex, deviceIndex, changeIndex;
    for (sampleIndex = 0; sampleIndex < shownSamples.length; sampleIndex++) {
      var sample = shownSamples[sampleIndex] || {};
      var heading = document.createElement('h4');
      heading.textContent = eventPhaseText(sample.phase) + ' · ' + eventOffsetText(sample.offset_ms) +
        (sample.stale ? ' · 采集过期' : '') +
        (sample.complete === false ? ' · 样本不完整' : '');
      container.appendChild(heading);
      var devices = Array.isArray(sample.devices) ? sample.devices : [];
      var shownDevices = devices.slice(0, 64);
      if (devices.length > shownDevices.length) { viewTruncated = true; }
      if (shownDevices.length) {
        var table = document.createElement('table');
        table.className = 'devmon-table';
        var caption = document.createElement('caption');
        caption.textContent = eventPhaseText(sample.phase) + '设备样本';
        table.appendChild(caption);
        var head = document.createElement('thead');
        var headRow = document.createElement('tr');
        ['主机名', 'IP', 'MAC', 'DHCP 租约', '邻居状态', 'conntrack'].forEach(function (label) {
          var th = document.createElement('th');
          th.scope = 'col';
          th.textContent = label;
          headRow.appendChild(th);
        });
        head.appendChild(headRow);
        table.appendChild(head);
        var body = document.createElement('tbody');
        for (deviceIndex = 0; deviceIndex < shownDevices.length; deviceIndex++) {
          var device = shownDevices[deviceIndex] || {};
          var row = document.createElement('tr');
          var values = [
            device.hostname || '（无主机名）',
            device.ip || '—',
            device.mac || '—',
            device.lease === true ? '存在' : (device.lease === false ? '未见' : '未知'),
            eventNeighborText(device.neighbor),
            (device.conn_seen === true ? '有' : (device.conn_seen === false ? '未见' : '未知')) +
              ' · ' + (typeof device.connections === 'number' ? device.connections : '未知')
          ];
          for (var valueIndex = 0; valueIndex < values.length; valueIndex++) {
            var cell = document.createElement('td');
            cell.textContent = String(values[valueIndex]);
            row.appendChild(cell);
          }
          body.appendChild(row);
        }
        table.appendChild(body);
        container.appendChild(table);
      } else {
        var noDevices = document.createElement('p');
        noDevices.className = 'devmon-sub';
        noDevices.textContent = '此样本没有记录到设备。';
        container.appendChild(noDevices);
      }
      var changes = Array.isArray(sample.changes) ? sample.changes : [];
      var shownChanges = changes.slice(0, 128);
      if (changes.length > shownChanges.length) { viewTruncated = true; }
      if (shownChanges.length) {
        var changeList = document.createElement('ul');
        changeList.setAttribute('aria-label', eventPhaseText(sample.phase) + '设备变化');
        for (changeIndex = 0; changeIndex < shownChanges.length; changeIndex++) {
          var change = shownChanges[changeIndex] || {};
          var changedDevice = change.device || change;
          var item = document.createElement('li');
          item.textContent = eventChangeText(change.kind) + ' · ' +
            (changedDevice.hostname || '（无主机名）') + ' · ' +
            (changedDevice.ip || change.ip || '—') + ' · ' +
            (changedDevice.mac || change.mac || '—');
          changeList.appendChild(item);
        }
        container.appendChild(changeList);
      }
    }
    if (viewTruncated) {
      var limit = document.createElement('p');
      limit.className = 'devmon-sub';
      limit.setAttribute('role', 'status');
      limit.textContent = '显示内容达到事件 JSON 的样本或设备行上限，剩余内容未显示。';
      container.appendChild(limit);
    }
  }
  function toggleEventDetails(id, button, row, container) {
    var detail = S.eventDetails[id];
    if (!detail) {
      detail = { expanded: false, loading: false, data: null, error: '', container: container };
      S.eventDetails[id] = detail;
    }
    detail.expanded = !detail.expanded;
    row.hidden = !detail.expanded;
    button.setAttribute('aria-expanded', detail.expanded ? 'true' : 'false');
    if (!detail.expanded) { return; }
    renderEventDetails(detail, container);
    if (detail.data || detail.loading) { return; }
    if (!URLS.eventDownload) {
      detail.error = '事件下载地址未提供';
      renderEventDetails(detail, container);
      return;
    }
    detail.error = '';
    detail.loading = true;
    renderEventDetails(detail, container);
    var xhr = new XMLHttpRequest();
    xhr.open('GET', URLS.eventDownload + '?id=' + encodeURIComponent(id), true);
    xhr.timeout = 8000;
    xhr.onload = function () {
      detail.loading = false;
      if (xhr.status !== 200) {
        detail.error = 'HTTP ' + xhr.status;
      } else {
        try {
          var data = JSON.parse(xhr.responseText);
          if (!data || typeof data !== 'object' || Array.isArray(data)) {
            detail.error = '返回数据格式错误';
          } else if (data.error) {
            detail.error = String(data.error);
          } else {
            detail.data = data;
            detail.error = '';
          }
        } catch (e) {
          detail.error = '返回数据格式错误';
        }
      }
      if (detail.expanded) { renderEventDetails(detail, detail.container); }
    };
    xhr.onerror = function () {
      detail.loading = false;
      detail.error = '网络请求失败';
      if (detail.expanded) { renderEventDetails(detail, detail.container); }
    };
    xhr.ontimeout = function () {
      detail.loading = false;
      detail.error = '请求超时';
      if (detail.expanded) { renderEventDetails(detail, detail.container); }
    };
    xhr.send();
  }

  /* ---------------- toolbar / pause / visibility ---------------- */
  function bindToolbar() {
    var search = el('devmon-search');
    if (search) {
      search.addEventListener('input', function () {
        S.search = (search.value || '').toLowerCase();
        if (S.collect) { renderDevices(S.collect.devices || [], (S.collect.meta || {}).threshold_conn || 300); }
      });
    }
    var filter = el('devmon-filter');
    if (filter) {
      filter.addEventListener('change', function () {
        S.filterMode = filter.value;
        if (S.collect) { renderDevices(S.collect.devices || [], (S.collect.meta || {}).threshold_conn || 300); }
      });
    }
    var sort = el('devmon-sort');
    if (sort) {
      sort.addEventListener('change', function () {
        S.sortMode = sort.value;
        if (S.collect) { renderDevices(S.collect.devices || [], (S.collect.meta || {}).threshold_conn || 300); }
      });
    }
    var tabs = document.querySelectorAll ? document.querySelectorAll('.devmon-tabs button') : [];
    var i;
    for (i = 0; i < tabs.length; i++) {
      (function (tabBtn) {
        tabBtn.addEventListener('click', function () { switchTab(tabBtn.getAttribute('data-tab')); });
        tabBtn.addEventListener('keydown', function (event) {
          var next = -1;
          var current = 0;
          while (current < tabs.length && tabs[current] !== tabBtn) { current = current + 1; }
          if (event.key === 'ArrowRight') { next = (current + 1) % tabs.length; }
          if (event.key === 'ArrowLeft') { next = (current + tabs.length - 1) % tabs.length; }
          if (event.key === 'Home') { next = 0; }
          if (event.key === 'End') { next = tabs.length - 1; }
          if (next < 0) { return; }
          event.preventDefault();
          switchTab(tabs[next].getAttribute('data-tab'));
          tabs[next].focus();
        });
      }(tabs[i]));
    }
    var pauseBtn = el('devmon-pause');
    if (pauseBtn) {
      pauseBtn.addEventListener('click', function () {
        S.paused = !S.paused;
        pauseBtn.setAttribute('aria-pressed', S.paused ? 'true' : 'false');
        setText(pauseBtn, S.paused ? '恢复页面刷新' : '暂停页面刷新');
        var pb = el('devmon-pause-banner');
        if (pb) {
          if (S.paused) {
            pb.className = 'devmon-banner devmon-show devmon-info';
            pb.textContent = '已暂停本页自动刷新：后台记录与已保存的设置不受影响。数据将逐渐过期，可点击"刷新一次"立即取最新。';
          } else {
            pb.className = 'devmon-banner';
            pb.textContent = '';
            fetchStatus(true);
          }
        }
      });
    }
    var refreshBtn = el('devmon-refresh-once');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', function () { fetchStatus(true); fetchEvents(); fetchUsage(); fetchUpnp(); });
    }
    document.addEventListener('visibilitychange', function () {
      S.hidden = (typeof document.hidden === 'undefined') ? false : document.hidden;
      if (!S.hidden && !S.paused) { fetchStatus(true); }
    });
  }
  function switchTab(name) {
    S.tab = name;
    var tabs = document.querySelectorAll ? document.querySelectorAll('.devmon-tabs button') : [];
    var panels = document.querySelectorAll ? document.querySelectorAll('.devmon-tabpanel') : [];
    var i;
    for (i = 0; i < tabs.length; i++) {
      var on = tabs[i].getAttribute('data-tab') === name;
      if (tabs[i].getAttribute('aria-selected') !== String(on)) { tabs[i].setAttribute('aria-selected', String(on)); }
      tabs[i].setAttribute('tabindex', on ? '0' : '-1');
    }
    for (i = 0; i < panels.length; i++) {
      var show = panels[i].getAttribute('data-panel') === name;
      if (panels[i].hidden !== !show) { panels[i].hidden = !show; }
    }
    if (name === 'events') { fetchEvents(); }
    /* Policy state is only fetched when its tab is opened: enforcement is
       reconciled by the daemon, so the page has no reason to poll it. */
    if (name === 'policy') { fetchPolicy(); }
    /* The usage ledger changes slowly (it is flushed to flash at most every
       15 minutes); fetch it when the tab opens instead of on every poll. */
    if (name === 'usage') { fetchUsage(); }
    /* UPnP mappings change only when a client asks for one; fetch on open. */
    if (name === 'upnp') { fetchUpnp(); }
  }

  /* ---------------- manual mark form ---------------- */
  function initMarkForm() {
    var form = el('devmon-mark-form');
    var status = el('devmon-mark-status');
    if (!form || !URLS.mark) { return; }
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      var btn = el('devmon-mark-btn');
      btn.disabled = true;
      setText(status, '正在排队留证…');
      var xhr = new XMLHttpRequest();
      xhr.open('POST', URLS.mark, true);
      xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
      xhr.timeout = 8000;
      xhr.onload = function () {
        btn.disabled = false;
        var ok = false;
        var msg = '';
        try {
          var resp = JSON.parse(xhr.responseText);
          ok = !!resp.queued;
          if (resp.error) { msg = resp.error; }
        } catch (err) { msg = 'HTTP ' + xhr.status; }
        if (ok) {
          setText(status, '已排队：记录器将保存当前现场，稍后可在"事件"页下载。');
          addNotice('mark:' + Date.now(), '已人工留证（排队成功）。', 'warn');
        } else {
          setText(status, '留证失败：' + (msg || '未知错误') + '。');
          addNotice('mark-fail', '人工留证失败：' + (msg || '未知错误'), 'err');
        }
      };
      xhr.ontimeout = xhr.onerror = function () {
        btn.disabled = false;
        setText(status, '留证请求失败，请稍后重试。');
      };
      /* The template's csrf_token() helper is absent in both LuCI generations
         tested here. Use the same page token as the other write actions; an
         empty multipart body also crashes the newer LuCI MIME parser. */
      xhr.send('token=' + encodeURIComponent(CSRF_TOKEN));
    });
  }

  /* ---------------- policy tab: rate limits and blocking ----------------
     Validation lives on the server in policy.lua, which is the same module the
     enforcement engine uses. This UI never carries its own parallel notion of
     what is acceptable, and the preview below is produced by that same planner,
     so the prefixes shown are exactly the ones that would reach the kernel. */
  var policyRows = [];      /* [{tr, previewCell, inputs:{...}}] */
  var policyPreviewTimers = {};
  var policyRowSequence = 0;

  function policyStateText(state) {
    var map = {
      'active': '生效中',
      'enabled-zero-rate': '已启用，但上下行速率均为 0（未整形）',
      'idle': '已启用，当前没有规则处于生效时段',
      'disabled': '未启用',
      'stopped': '已停止',
      'error': '应用出错',
      'not-running': '未运行'
    };
    return map[state] || state || '-';
  }
  function autorateActionText(action) {
    var map = {
      'init': '学习基线',
      'hold': '保持',
      'raise': '正在升速',
      'lower': '正在降速',
      'disabled': '关闭',
      'waiting': '等待信号'
    };
    return map[action] || action || '-';
  }
  function autorateReasonText(reason) {
    var map = {
      'ok': '信号有效',
      'disabled': '功能关闭',
      'waiting': '等待第一轮采集',
      'shaping-disabled': '总带宽整形尚未开启',
      'no-static-rate': '静态下行值为 0，缺少启动与回退值',
      'stale-collector': '采集数据已过期，保持上次确认值',
      'collector-invalid': 'WAN 速率尚未形成有效差分，保持上次确认值',
      'stale-watch': '断网记录器数据已过期，保持上次确认值',
      'watch-not-normal': '当前不是正常网络状态，保持上次确认值',
      'watch-sampling-gap': '采样出现时间缺口，暂不快速调速',
      'watch-clock-jump': '系统时钟发生跳变，暂不快速调速',
      'watch-memory-pressure': '路由器可用内存偏低，暂不快速调速',
      'no-rtt': '暂时没有有效公网 RTT，保持上次确认值',
      'quick-consumed': '快速采样结果已用于本轮调速',
      'decision-failed': '自适应决策脚本执行失败，保持上次确认值',
      'decision-invalid': '自适应决策输出不合法，保持上次确认值',
      'quick-decision-failed': '快速决策脚本执行失败，保持上次确认值',
      'quick-decision-invalid': '快速决策输出不合法，保持上次确认值',
      'quick-decision-inconsistent': '快速决策与当前速率不一致，保持上次确认值',
      'quick-step-too-large': '快速调速幅度超过安全上限，保持上次确认值',
      'quick-rate-write-failed': '快速调速写入未确认，已恢复上次确认值',
      'quick-rate-ownership': '整形队列的所有权回读不一致，拒绝快速调速',
      'quick-rate-state': '调速状态无法落盘，已恢复上次确认值'
    };
    return map[reason] || reason || '未知状态';
  }
  /* Reason codes come from policy.lua. Translating them here keeps the engine
     free of display strings while still showing the user the real cause. */
  function policyErrorText(code) {
    var map = {
      'empty-target': '目标地址不能为空',
      'invalid-characters': '目标地址含非法字符',
      'invalid-address': '目标地址不是合法的 IPv4 地址',
      'invalid-prefix': '掩码位数必须是数字',
      'prefix-out-of-range': '掩码位数必须在 0 到 32 之间',
      'invalid-range-start': '区间的起始地址不合法',
      'invalid-range-end': '区间的结束地址不合法',
      'range-start-after-end': '区间的起始地址大于结束地址',
      'range-needs-too-many-blocks': '这个区间要拆成太多网段，请缩小范围',
      'multiple-dashes': '区间只能有一个短横线',
      'invalid-down_kbit': '下行上限必须是整数（kbit/s）',
      'invalid-up_kbit': '上行上限必须是整数（kbit/s）',
      'down_kbit-too-large': '下行上限超出允许范围',
      'up_kbit-too-large': '上行上限超出允许范围',
      'invalid-time-start': '开始时间格式应为 HH:MM',
      'invalid-time-end': '结束时间格式应为 HH:MM',
      'invalid-weekday': '星期只能填 1 到 7，多个用逗号分隔',
      'weekday-out-of-range': '星期只能填 1 到 7',
      'rule-has-no-effect': '这条规则既不限速也不禁网，不会有任何效果',
      'too-many-rules': '规则数量超出上限',
      'forbidden': '页面会话已过期，请刷新页面后重试',
      'policy-module-unavailable': '路由器上缺少策略模块，请重新安装插件',
      'target-too-long': '目标地址太长',
      'rule-has-device-and-target': '设备与目标地址不能同时填写',
      'rule-has-no-target': '缺少目标：填写设备标识或目标地址',
      'device-unresolved': '设备当前不在网，规则已保存，上线后自动生效',
      'device-not-present': '设备的身份档案已不存在，规则仍保存，设备出现后自动生效',
      'hostname-collision': '主机名有重名设备，无法唯一确定，请改用 MAC 或 IP',
      'malformed': '设备标识格式不合法（应为 mac:/hostname:/ip: 前缀）',
      'missing-device': '缺少设备标识',
      'bad-action': '未知操作',
      'device-offline': '设备当前离线，按上次已知地址先应用',
      'too-many-device-rules': '设备规则数量超出上限',
      'uci-write-failed': '写入配置失败',
      'block-mac-unavailable': '按 MAC 匹配的禁网规则未安装',
      'block-delete': '旧禁网规则撤销失败，等待重试',
      'rate-not-enforced': '分体引擎没有逐设备限速：请把下行和上行都填 0，或切到统一引擎',
      'upload-cap-unsupported': '这台路由器的硬件限速只覆盖下行：上行请填 0（上行保护由总带宽整形承担）',
      'rate-no-hardware': '没找到可用的硬件限速队列，本条规则的下行上限无法执行',
      'rate-queue-exhausted': '硬件限速队列已用完（同时生效的限速规则太多），请减少带下行上限的规则',
      'bad-engine': '引擎名不合法',
      'bad-autorate-min': '自适应最低下行必须是 1000–1000000 的整数',
      'bad-autorate-max': '自适应最高下行必须是 1001–1000000 的整数',
      'bad-autorate-range': '自适应最高下行必须大于最低下行',
      'bad-autorate-threshold': 'RTT 容忍必须是 5–1000 的整数毫秒',
      'bad-autorate-refractory': '降速后恢复等待必须是 10–3600 的整数秒',
      'bad-shaping-enabled': '总带宽整形开关值不合法，请刷新页面后重试',
      'bad-autorate-enabled': '自适应开关值不合法，请刷新页面后重试'
    };
    if (map[code]) { return map[code]; }
    var m = /^overlaps-rule-(\d+)$/.exec(code || '');
    if (m) { return '下行限速范围与第 ' + (parseInt(m[1], 10) + 1) + ' 条规则重叠'; }
    return code || '未知错误';
  }

  function fetchPolicy() {
    if (!URLS.policy) { return; }
    var xhr = new XMLHttpRequest();
    xhr.open('GET', URLS.policy + (URLS.policy.indexOf('?') >= 0 ? '&' : '?') + 'ts=' + Date.now(), true);
    xhr.timeout = 8000;
    xhr.onload = function () {
      if (xhr.status !== 200) {
        banner('devmon-policy-banner', '读取限速配置失败（HTTP ' + xhr.status + '）。', 'info');
        return;
      }
      try {
        var data = JSON.parse(xhr.responseText);
        banner('devmon-policy-banner', '');
        applyPolicy(data);
      } catch (e) {
        banner('devmon-policy-banner', '限速配置返回数据解析失败。', 'info');
      }
    };
    xhr.ontimeout = xhr.onerror = function () {
      banner('devmon-policy-banner', '读取限速配置失败，请稍后重试。', 'info');
    };
    xhr.send();
  }

  function applyPolicy(data) {
    var enabledBox = el('devmon-policy-enabled');
    if (enabledBox) { enabledBox.checked = (data.block_enabled === '1'); }
    var shapingBox = el('devmon-shaping-enabled');
    if (shapingBox) { shapingBox.checked = (data.shaping_enabled === '1'); }
    var engineSel = el('devmon-engine-select');
    if (engineSel && (data.engine === 'net' || data.engine === 'legacy')) {
      engineSel.value = data.engine;
    }
    S.policyEngine = data.engine || 'legacy';
    S.policyRuntime = data.runtime || null;
    S.policyShaping = data.shaping || null;
    S.policyAutorate = data.autorate_config || null;
    S.policyRules = data.rules || [];
    if (S.expandedKey) { updateDetail(S.expandedKey); }
    renderPolicyRuntime(data.runtime || {}, data.shaping || {}, data.autorate_config || {});
    /* Rebuilding the editor while the user is typing would discard input, so
       the rows are rebuilt only while the editor is clean: no rows yet, or
       nothing edited since the last render. A clean editor that never
       refreshed would go stale the moment a device-table button filed a rule,
       and the next full-list save would then delete that rule without a
       trace — the rebuild is what keeps the two entry points in step. */
    if (!policyRows.length || !S.policyDirty) { renderPolicyRules(data.rules || []); }
  }

  function renderPolicyRuntime(runtime, shaping, autorateConfig) {
    var stateNode = el('devmon-policy-state');
    var state = runtime.state || 'not-running';
    var cls = 'devmon-state-idle';
    if (state === 'active') { cls = 'devmon-state-ok'; }
    else if (state === 'error') { cls = 'devmon-state-err'; }
    setStateClass(stateNode, cls);
    setText(stateNode, policyStateText(state));

    setText(el('devmon-policy-active'),
      (runtime.rules_active || 0) + ' / ' + (runtime.rules_total || 0));
    setText(el('devmon-policy-target'), runtime.block_target || '-');
    setText(el('devmon-policy-registry'), String(runtime.registry_entries || 0) + ' 台设备');

    var verified = runtime.verified || {};
    setText(el('devmon-policy-verified'),
      '禁网条目 ' + (verified.blocks || 0));

    var shaper = shaping || {};
    var shaperNode = el('devmon-shaping-state');
    var shaperCls = 'devmon-state-idle';
    var shaperState = shaper.state || 'not-running';
    if (shaperState === 'active') { shaperCls = 'devmon-state-ok'; }
    else if (shaperState === 'error') { shaperCls = 'devmon-state-err'; }
    setStateClass(shaperNode, shaperCls);
    setText(shaperNode, policyStateText(shaperState));
    setText(el('devmon-shaping-lan'), shaper.lan_dev || '-');
    setText(el('devmon-shaping-wan'), shaper.wan_dev || '（未解析到）');
    setText(el('devmon-shaping-effective'), fmtKbit(shaper.effective_down_kbit));

    var auto = shaper.autorate || {};
    var autoBox = el('devmon-autorate-enabled');
    if (autoBox) { autoBox.checked = (autorateConfig.enabled === '1'); }
    var autoMin = el('devmon-autorate-min');
    var autoMax = el('devmon-autorate-max');
    var autoThreshold = el('devmon-autorate-threshold');
    var autoRefractory = el('devmon-autorate-refractory');
    if (autoMin) { autoMin.value = String(autorateConfig.min_kbit || auto.min_kbit || 20000); }
    if (autoMax) { autoMax.value = String(autorateConfig.max_kbit || auto.max_kbit || 150000); }
    if (autoThreshold) { autoThreshold.value = String(autorateConfig.rtt_threshold_ms || auto.rtt_threshold_ms || 15); }
    if (autoRefractory) { autoRefractory.value = String(autorateConfig.refractory_s || auto.refractory_s || 60); }
    var autoAction = auto.action || (autorateConfig.enabled === '1' ? 'waiting' : 'disabled');
    var autoReason = auto.reason || (autorateConfig.enabled === '1' ? 'waiting' : 'disabled');
    /* The engine switch is separate from this one. Under engine=legacy the
       unified engine never runs, so the controller can never move the rate:
       saying "waiting for signal" forever would look like a stuck feature.
       Naming the requirement is the honest state. */
    var autoEngineMissing = (autorateConfig.enabled === '1' && S.policyEngine !== 'net');
    setText(el('devmon-autorate-action'),
      autoEngineMissing ? '需要统一引擎' : autorateActionText(autoAction));
    if (autoEngineMissing) {
      setText(el('devmon-autorate-note'),
        '自适应只在统一引擎（engine=net）下运行；当前是分体引擎，开关已保存但不会调整速率。把“执行引擎”切到 net 后才会生效。');
    } else if (autorateConfig.enabled === '1') {
      var quick = auto.quick || {};
      var sampleMode = quick.active
        ? '快速采样 ' + Number(quick.interval_ms || 500) + ' ms'
        : 'WAN 空闲，保持低频';
      setText(el('devmon-autorate-note'),
        '当前 ' + fmtKbit(shaper.effective_down_kbit) +
        '，负载 ' + Number(auto.load_pct || 0) + '%，公网 RTT ' +
        Number(auto.rtt_ms || 0) + ' ms；' + sampleMode + '；' +
        autorateReasonText(autoReason) + '。');
    } else {
      setText(el('devmon-autorate-note'),
        '当前关闭；关闭或尚未启用时使用静态下行值。只有 collector、断网记录器和公网 RTT 都新鲜且正常时，实验控制器才会调整。');
    }

    var errors = runtime.errors || [];
    if (errors.length) {
      var readable = [];
      var i;
      for (i = 0; i < errors.length; i++) {
        var code = String(errors[i]);
        if (code.indexOf('foreign-qdisc-') === 0) {
          readable.push('接口 ' + code.substring(14) + ' 上已有别的限速程序占用队列，已拒绝覆盖');
        } else {
          var ruleError = /^rule(\d+)-(.+)$/.exec(code);
          if (ruleError) {
            readable.push('第 ' + (parseInt(ruleError[1], 10) + 1) + ' 条规则：'
              + (policyErrorText(ruleError[2]) || ruleError[2]));
          } else {
            readable.push(policyErrorText(code) || code);
          }
        }
      }
      banner('devmon-policy-banner', '应用提示：' + readable.join('；') + '。', 'info');
    }
  }

  function makePolicyInput(type, value, size) {
    var input = document.createElement('input');
    input.type = type;
    if (type === 'checkbox') {
      input.checked = (value === '1');
    } else {
      input.value = value === null || value === undefined ? '' : String(value);
    }
    if (size) { input.size = size; }
    return input;
  }

  function schedulePreview(row, rowId) {
    if (policyPreviewTimers[rowId]) { clearTimeout(policyPreviewTimers[rowId]); }
    policyPreviewTimers[rowId] = setTimeout(function () {
      previewPolicyTarget(row);
    }, 400);
  }

  function setPolicyFieldError(row, field, text) {
    row.inputs[field].setAttribute('aria-invalid', text ? 'true' : 'false');
    setText(row.errors[field], text);
  }

  function policyErrorFields(code, inputs) {
    var fields = {
      'invalid-down_kbit': ['down_kbit'], 'down_kbit-too-large': ['down_kbit'],
      'invalid-up_kbit': ['up_kbit'], 'up_kbit-too-large': ['up_kbit'],
      'upload-cap-unsupported': ['up_kbit'],
      'invalid-time-start': ['time_start'], 'invalid-time-end': ['time_end'],
      'invalid-weekday': ['days'], 'weekday-out-of-range': ['days'],
      'rule-has-no-effect': ['down_kbit', 'up_kbit', 'block']
    };
    if (fields[code]) { return fields[code]; }
    if (code === 'rate-not-enforced') {
      return ['down_kbit', 'up_kbit'].filter(function (field) { return Number(inputs[field]) !== 0; });
    }
    if (/^(empty-target|invalid-characters|invalid-address|invalid-prefix|prefix-out-of-range|invalid-range-start|invalid-range-end|range-start-after-end|range-needs-too-many-blocks|multiple-dashes|target-too-long|rule-has-device-and-target|rule-has-no-target|overlaps-rule-\d+)$/.test(code || '')) {
      return ['target'];
    }
    return [];
  }

  /* Asks the server to expand the expression. Read-only: it computes nothing on
     the kernel, so it is safe to call while the user types. */
  function previewPolicyTarget(row) {
    var target = row.inputs.target.value;
    var version = ++row.previewVersion;
    if (!target) { setText(row.previewCell, ''); setPolicyFieldError(row, 'target', ''); return; }
    if (!URLS.policyPreview) { return; }
    var xhr = new XMLHttpRequest();
    xhr.open('GET', URLS.policyPreview + (URLS.policyPreview.indexOf('?') >= 0 ? '&' : '?') +
      'target=' + encodeURIComponent(target), true);
    xhr.timeout = 8000;
    xhr.onload = function () {
      if (version !== row.previewVersion || row.inputs.target.value !== target) { return; }
      if (xhr.status !== 200) { setText(row.previewCell, ''); return; }
      var data;
      try { data = JSON.parse(xhr.responseText); } catch (e) { return; }
      if (!data.ok) {
        var targetError = policyErrorFields(data.error, {}).indexOf('target') >= 0;
        setText(row.previewCell, targetError ? '' : policyErrorText(data.error));
        setPolicyFieldError(row, 'target', targetError ? policyErrorText(data.error) : '');
        return;
      }
      setPolicyFieldError(row, 'target', '');
      row.previewCell.className = 'devmon-sub';
      var text = data.addresses + ' 个地址 → ' + data.blocks.length + ' 条网段规则：' +
        data.blocks.join('、');
      if (data.host_bits_were_set) {
        text += '（已按掩码规整为 ' + data.normalized + '）';
      }
      setText(row.previewCell, text);
    };
    xhr.ontimeout = xhr.onerror = function () { /* leave the previous preview */ };
    xhr.send();
  }

  function buildPolicyRow(rule) {
    var rowId = 'devmon-policy-row-' + (++policyRowSequence);
    var tr = document.createElement('tr');
    var row = { tr: tr, inputs: {}, errors: {}, previewCell: null, id: rowId, previewVersion: 0 };

    function cell(node, cls) {
      var td = document.createElement('td');
      if (cls) { td.className = cls; }
      if (node) { td.appendChild(node); }
      tr.appendChild(td);
      return td;
    }

    row.inputs.enable = makePolicyInput('checkbox', rule.enable || '0');
    row.inputs.enable.setAttribute('aria-label', '启用这条规则');
    cell(row.inputs.enable);

    row.inputs.name = makePolicyInput('text', rule.name || '', 8);
    row.inputs.name.setAttribute('aria-label', '规则名称');
    cell(row.inputs.name);

    row.inputs.device_id = rule.device_id || '';
    row.inputs.target = makePolicyInput('text', row.inputs.device_id ? '' : (rule.target || ''), 18);
    if (row.inputs.device_id) {
      /* Device rules come from the device table's one-click buttons; the
         anchor is shown read-only and the CIDR box stays disabled here. */
      row.inputs.target.readOnly = true;
      row.inputs.target.placeholder = '按设备标识 ' + row.inputs.device_id + ' 生效';
      row.inputs.target.setAttribute('aria-label', '设备规则，目标由 ' + row.inputs.device_id + ' 决定');
    } else {
      row.inputs.target.setAttribute('aria-label', '目标地址、网段或区间');
      row.inputs.target.placeholder = '192.0.2.10-200';
    }
    cell(row.inputs.target);

    row.inputs.down_kbit = makePolicyInput('text', rule.down_kbit || '0', 7);
    row.inputs.down_kbit.setAttribute('aria-label', '下行上限，单位 kbit 每秒，0 表示不限');
    row.inputs.down_kbit.className = 'num';
    cell(row.inputs.down_kbit, 'num');

    row.inputs.up_kbit = makePolicyInput('text', rule.up_kbit || '0', 7);
    row.inputs.up_kbit.setAttribute('aria-label', '上行上限，单位 kbit 每秒，0 表示不限');
    row.inputs.up_kbit.className = 'num';
    cell(row.inputs.up_kbit, 'num');

    row.inputs.block = makePolicyInput('checkbox', rule.block || '0');
    row.inputs.block.setAttribute('aria-label', '禁止这个目标访问外网');
    cell(row.inputs.block);

    var timeWrap = document.createElement('span');
    row.inputs.time_start = makePolicyInput('text', rule.time_start || '00:00', 5);
    row.inputs.time_start.setAttribute('aria-label', '开始时间，格式 HH:MM');
    row.inputs.time_end = makePolicyInput('text', rule.time_end || '00:00', 5);
    row.inputs.time_end.setAttribute('aria-label', '结束时间，格式 HH:MM');
    timeWrap.appendChild(row.inputs.time_start);
    timeWrap.appendChild(esc(' – '));
    timeWrap.appendChild(row.inputs.time_end);
    cell(timeWrap);

    row.inputs.days = makePolicyInput('text', rule.days || '0', 6);
    row.inputs.days.setAttribute('aria-label', '星期，0 表示每天，或用逗号分隔 1 到 7');
    cell(row.inputs.days);

    var removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.textContent = '删除';
    removeBtn.addEventListener('click', function () {
      /* Deleting a row is a pending edit: a dirty editor must not be rebuilt
         from the server list, or the row would come straight back. */
      S.policyDirty = true;
      var i;
      for (i = 0; i < policyRows.length; i++) {
        if (policyRows[i] === row) { policyRows.splice(i, 1); break; }
      }
      if (tr.parentNode) { tr.parentNode.removeChild(tr); }
      if (row.previewTr && row.previewTr.parentNode) {
        row.previewTr.parentNode.removeChild(row.previewTr);
      }
      updatePolicyEmptyState();
    });
    cell(removeBtn);

    /* The expansion preview gets its own full-width row so long block lists do
       not squeeze the editable cells. */
    var previewTr = document.createElement('tr');
    var previewTd = document.createElement('td');
    previewTd.colSpan = 9;
    previewTd.className = 'devmon-sub';
    previewTr.appendChild(previewTd);
    row.previewCell = document.createElement('span');
    row.previewCell.id = rowId + '-preview';
    row.previewCell.setAttribute('role', 'status');
    previewTd.appendChild(row.previewCell);
    row.previewTr = previewTr;

    Object.keys(row.inputs).forEach(function (field) {
      if (field === 'device_id') { return; }
      var input = row.inputs[field];
      var error = document.createElement('div');
      error.id = rowId + '-' + field + '-error';
      error.className = 'devmon-state-err';
      error.setAttribute('aria-live', 'polite');
      previewTd.appendChild(error);
      row.errors[field] = error;
      input.id = rowId + '-' + field;
      var description = error.id;
      if (field === 'target') { description += ' ' + row.previewCell.id + ' devmon-policy-address-note'; }
      if (field === 'down_kbit' || field === 'up_kbit') { description += ' devmon-policy-rate-note'; }
      if (field === 'time_start' || field === 'time_end') { description += ' devmon-policy-time-note'; }
      input.setAttribute('aria-describedby', description);
      input.addEventListener('input', function () { setPolicyFieldError(row, field, ''); });
    });

    if (!row.inputs.device_id) {
      row.inputs.target.addEventListener('input', function () {
        row.previewVersion++;
        setText(row.previewCell, '');
        schedulePreview(row, rowId);
      });
      if (rule.target) { previewPolicyTarget(row); }
    }

    return row;
  }

  function renderPolicyRules(rules) {
    var tbody = el('devmon-policy-rows');
    if (!tbody) { return; }
    tbody.textContent = '';
    policyRows = [];
    var i;
    for (i = 0; i < rules.length; i++) {
      var row = buildPolicyRow(rules[i]);
      policyRows.push(row);
      tbody.appendChild(row.tr);
      tbody.appendChild(row.previewTr);
    }
    updatePolicyEmptyState();
  }

  function updatePolicyEmptyState() {
    var emptyNode = el('devmon-policy-empty');
    if (emptyNode) { emptyNode.hidden = (policyRows.length > 0); }
  }

  function savePolicy() {
    if (!URLS.policySave) { return; }
    var statusNode = el('devmon-policy-save-status');
    var saveBtn = el('devmon-policy-save');
    var enabledBox = el('devmon-policy-enabled');

    var form = new FormData();
    form.append('token', CSRF_TOKEN);
    form.append('enabled', (enabledBox && enabledBox.checked) ? '1' : '0');
    var submittedRows = policyRows.slice();
    var submittedValues = [];
    var i;
    for (i = 0; i < policyRows.length; i++) {
      var inputs = policyRows[i].inputs;
      var values = {};
      Object.keys(inputs).forEach(function (field) {
        if (field !== 'device_id') { values[field] = inputs[field].type === 'checkbox' ? inputs[field].checked : inputs[field].value; }
      });
      submittedValues.push(values);
      var prefix = 'rule.' + i + '.';
      form.append(prefix + 'enable', inputs.enable.checked ? '1' : '0');
      form.append(prefix + 'name', inputs.name.value);
      form.append(prefix + 'target', inputs.device_id ? '' : inputs.target.value);
      form.append(prefix + 'device_id', inputs.device_id || '');
      form.append(prefix + 'down_kbit', inputs.down_kbit.value || '0');
      form.append(prefix + 'up_kbit', inputs.up_kbit.value || '0');
      form.append(prefix + 'block', inputs.block.checked ? '1' : '0');
      form.append(prefix + 'time_start', inputs.time_start.value || '00:00');
      form.append(prefix + 'time_end', inputs.time_end.value || '00:00');
      form.append(prefix + 'days', inputs.days.value || '0');
    }

    if (saveBtn) { saveBtn.disabled = true; }
    setText(statusNode, '正在保存并应用…');
    var xhr = new XMLHttpRequest();
    xhr.open('POST', URLS.policySave, true);
    xhr.timeout = 20000;
    xhr.onload = function () {
      if (saveBtn) { saveBtn.disabled = false; }
      var data = null;
      try { data = JSON.parse(xhr.responseText); } catch (e) { /* handled below */ }
      if (!data) {
        setText(statusNode, '保存失败：返回数据无法解析（HTTP ' + xhr.status + '）。');
        return;
      }
      if (!data.saved) {
        var where = (typeof data.rule === 'number') ? ('第 ' + (data.rule + 1) + ' 条规则：') : '';
        setText(statusNode, '未保存 — ' + where + policyErrorText(data.error));
        addNotice('policy-save-fail:' + (data.error || ''),
          '限速配置未保存：' + where + policyErrorText(data.error), 'err');
        var row = submittedRows[data.rule];
        if (typeof data.rule === 'number' && row && policyRows.indexOf(row) >= 0) {
          var fields = policyErrorFields(data.error, submittedValues[data.rule]);
          fields.forEach(function (field) {
            var input = row.inputs[field];
            var current = input.type === 'checkbox' ? input.checked : input.value;
            if (current === submittedValues[data.rule][field]) {
              setPolicyFieldError(row, field, policyErrorText(data.error));
            }
          });
        }
        return;
      }
      submittedRows.forEach(function (row, index) {
        Object.keys(row.errors).forEach(function (field) {
          var input = row.inputs[field];
          var current = input.type === 'checkbox' ? input.checked : input.value;
          if (current === submittedValues[index][field]) { setPolicyFieldError(row, field, ''); }
        });
      });
      /* The engine reports what it actually installed; that read-back is the
         evidence, not the fact that saving succeeded. */
      setText(statusNode, '已保存，等待应用。下面“内核已装”一栏显示实际生效的对象数。');
      addNotice('policy-saved', '限速与禁网配置已保存，等待执行器应用。', 'info');
      setTimeout(fetchPolicy, 1500);
    };
    xhr.ontimeout = xhr.onerror = function () {
      if (saveBtn) { saveBtn.disabled = false; }
      setText(statusNode, '保存结果未确认，请刷新策略状态后核对。');
    };
    xhr.send(form);
  }

  function initPolicy() {
    var addBtn = el('devmon-policy-add');
    if (addBtn) {
      addBtn.addEventListener('click', function () {
        S.policyDirty = true;
        var tbody = el('devmon-policy-rows');
        if (!tbody) { return; }
        var row = buildPolicyRow({
          enable: '1', name: '', target: '',
          down_kbit: '0', up_kbit: '0', block: '0',
          time_start: '00:00', time_end: '00:00', days: '0'
        });
        policyRows.push(row);
        tbody.appendChild(row.tr);
        tbody.appendChild(row.previewTr);
        updatePolicyEmptyState();
        row.inputs.target.focus();
      });
    }
    /* Any keystroke or toggle inside the rules table marks the editor dirty;
       a dirty editor is never rebuilt underneath the user (see applyPolicy). */
    var policyTbody = el('devmon-policy-rows');
    if (policyTbody) {
      policyTbody.addEventListener('input', function () { S.policyDirty = true; });
      policyTbody.addEventListener('change', function () { S.policyDirty = true; });
    }
    var saveBtn = el('devmon-policy-save');
    if (saveBtn) { saveBtn.addEventListener('click', savePolicy); }

    var engineSel = el('devmon-engine-select');
    if (engineSel) {
      engineSel.addEventListener('change', function () {
        saveEngine(engineSel.value);
      });
    }

    var shapingBox = el('devmon-shaping-enabled');
    if (shapingBox) {
      shapingBox.addEventListener('change', function () { saveShapingSettings('总带宽整形'); });
    }
    var autorateBox = el('devmon-autorate-enabled');
    if (autorateBox) {
      autorateBox.addEventListener('change', function () { saveShapingSettings('自适应整形'); });
    }
    var autorateSave = el('devmon-autorate-save');
    if (autorateSave) {
      autorateSave.addEventListener('click', function () { saveShapingSettings('自适应参数'); });
    }
  }

  /* Switching enforcement generation restarts the service, which releases the
     previous generation's kernel objects before the new one starts. The select
     is reverted on failure so it never lies about the running engine. */
  function saveEngine(engine) {
    if (!URLS.engineSave) { return; }
    var statusNode = el('devmon-engine-status');
    var form = new FormData();
    form.append('token', CSRF_TOKEN);
    form.append('engine', engine);
    setText(statusNode, '正在切换引擎并重启服务…');
    var xhr = new XMLHttpRequest();
    xhr.open('POST', URLS.engineSave, true);
    xhr.timeout = 30000;
    xhr.onload = function () {
      var data = null;
      try { data = JSON.parse(xhr.responseText); } catch (e) { /* handled below */ }
      if (!data || !data.saved) {
        setText(statusNode, '切换失败：' + policyErrorText(data ? data.error : '') + '（已保持原引擎）');
        var sel = el('devmon-engine-select');
        if (sel) { sel.value = S.policyEngine; }
        return;
      }
      S.policyEngine = data.engine || engine;
      setText(statusNode, (S.policyEngine === 'net')
        ? '已切换到统一引擎：禁网会同时断掉正在进行的连接，带下行上限的规则开始生效。'
        : '已切回分体引擎：行为回到 0.8.x（禁网只拦新连接，逐设备限速被拒绝保存）。');
      addNotice('engine-saved:' + S.policyEngine, '执行引擎已切换为 ' + S.policyEngine + '。', 'info');
      setTimeout(fetchPolicy, 2500);
    };
    xhr.ontimeout = xhr.onerror = function () {
      setText(statusNode, '切换请求失败，请稍后重试。已保持原引擎。');
      var sel = el('devmon-engine-select');
      if (sel) { sel.value = S.policyEngine; }
    };
    xhr.send(form);
  }

  /* The shaper and adaptive controller have their own endpoint and never
     rewrite the rule list underneath a user who is mid-edit. One request always
     carries the complete shaping contract, so a later field cannot overwrite a
     simultaneous checkbox change with an older value. */
  function restoreShapingForm() {
    var shapingBox = el('devmon-shaping-enabled');
    var autoBox = el('devmon-autorate-enabled');
    var shaping = S.policyShaping || {};
    var cfg = S.policyAutorate || {};
    if (shapingBox) { shapingBox.checked = Number(shaping.enabled || 0) === 1; }
    if (autoBox) { autoBox.checked = cfg.enabled === '1'; }
    var fields = [
      ['devmon-autorate-min', cfg.min_kbit || 20000],
      ['devmon-autorate-max', cfg.max_kbit || 150000],
      ['devmon-autorate-threshold', cfg.rtt_threshold_ms || 15],
      ['devmon-autorate-refractory', cfg.refractory_s || 60]
    ];
    var i;
    for (i = 0; i < fields.length; i++) {
      var node = el(fields[i][0]);
      if (node) { node.value = String(fields[i][1]); }
    }
  }

  function saveShapingSettings(label) {
    if (!URLS.shapingSave) { return; }
    var statusNode = el('devmon-shaping-status');
    var shapingBox = el('devmon-shaping-enabled');
    var autoBox = el('devmon-autorate-enabled');
    var min = parseInt((el('devmon-autorate-min') || {}).value, 10);
    var max = parseInt((el('devmon-autorate-max') || {}).value, 10);
    var threshold = parseInt((el('devmon-autorate-threshold') || {}).value, 10);
    var refractory = parseInt((el('devmon-autorate-refractory') || {}).value, 10);
    if (!isFinite(min) || !isFinite(max) || !isFinite(threshold) || !isFinite(refractory)
        || min < 1000 || max <= min || threshold < 5 || refractory < 10) {
      setText(statusNode, '参数不合法：最低/最高下行、RTT 容忍和升速冷却必须是规定范围内的整数。');
      restoreShapingForm();
      return;
    }
    var form = new FormData();
    form.append('token', CSRF_TOKEN);
    form.append('enabled', shapingBox && shapingBox.checked ? '1' : '0');
    form.append('autorate_enabled', autoBox && autoBox.checked ? '1' : '0');
    form.append('autorate_min_kbit', String(min));
    form.append('autorate_max_kbit', String(max));
    form.append('autorate_rtt_threshold_ms', String(threshold));
    form.append('autorate_refractory_s', String(refractory));
    setText(statusNode, '正在保存' + label + '并重启整形引擎…');
    var xhr = new XMLHttpRequest();
    xhr.open('POST', URLS.shapingSave, true);
    xhr.timeout = 20000;
    xhr.onload = function () {
      var data = null;
      try { data = JSON.parse(xhr.responseText); } catch (e) { /* handled below */ }
      if (!data || !data.saved) {
        setText(statusNode, '保存失败：' + policyErrorText(data ? data.error : '') + '（开关显示的是改动前的状态）');
        restoreShapingForm();
        return;
      }
      S.policyAutorate = data.autorate_config || S.policyAutorate;
      setText(statusNode, autoBox && autoBox.checked
        ? '已保存。自适应仍需要总带宽整形开启，并等待新鲜的 collector、记录器和 RTT 信号。'
        : (shapingBox && shapingBox.checked
          ? '已保存。静态整形正在应用，自适应控制器已关闭。'
          : '已保存。总带宽整形正在释放队列。'));
      setTimeout(fetchPolicy, 1500);
    };
    xhr.ontimeout = xhr.onerror = function () {
      setText(statusNode, '保存请求失败，请稍后重试。开关显示的是改动前的状态。');
      restoreShapingForm();
    };
    xhr.send(form);
  }

  /* ---------------- main tick ---------------- */
  function tick() {
    var nowSec = Math.floor(Date.now() / 1000);
    S.tickCount = S.tickCount + 1;
    var dueStatus = S.tickCount % Math.max(1, POLL_STATUS_SEC + S.backoffSec) === 0;
    S.eventsTick = S.eventsTick + 1;
    if (S.eventsTick >= POLL_EVENTS_SEC) { S.eventsTick = 0; if (!S.paused && !S.hidden) { fetchEvents(); } }
    S.capacityTick = S.capacityTick + 1;
    if (S.capacityTick >= 60) { S.capacityTick = 0; if (!S.paused && !S.hidden) { fetchCapacity(); } }
    S.usageTick = S.usageTick + 1;
    if (S.usageTick >= 60) {
      S.usageTick = 0;
      /* The ledger changes slowly and its day files live on the flash chip:
         refresh it on the visible tab only. */
      if (!S.paused && !S.hidden && S.tab === 'usage') { fetchUsage(); }
    }
    S.upnpTick = S.upnpTick + 1;
    if (S.upnpTick >= 60) {
      S.upnpTick = 0;
      if (!S.paused && !S.hidden && S.tab === 'upnp') { fetchUpnp(); }
    }
    if (dueStatus) { fetchStatus(false); }
    /* identity registry changes rarely; a 30s cadence is plenty */
    if (S.tickCount % 30 === 0 && !S.paused && !S.hidden) { fetchIdentity(); }
    /* age displays stay cheap: update once per second, no HTTP */
    if (S.collect) { renderSummary(); }
    if (S.watch) {
      var st = el('devmon-watch-state');
      if (st && S.watch) {
        setText(st, st.textContent.replace(/（[^）]*）$/, '（' + fmtAge(nowSec - S.watchTs) + '）'));
      }
      if (nowSec - S.watchTs > WATCH_STALE_SEC) {
        banner('devmon-watch-banner', '记录器数据过期（' + fmtAge(nowSec - S.watchTs) + ' 未更新），可能未运行。', 'info');
      }
    }
    if (S.paused) {
      var pb = el('devmon-pause-banner');
      if (pb && pb.className.indexOf('devmon-show') >= 0) {
        var ageText = S.collect ? '设备数据年龄：' + fmtAge(nowSec - S.collectTs) + '。' : '';
        pb.textContent = '已暂停本页自动刷新：后台记录与已保存的设置不受影响。' + ageText + '可点击"刷新一次"立即取最新。';
      }
    }
  }

  function init() {
    bindToolbar();
    initMarkForm();
    initPolicy();
    initStats();
    renderNotices();
    switchTab('devices');
    fetchStatus(true);
    fetchEvents();
    fetchIdentity();
    fetchCapacity();
    fetchUsage();
    fetchUpnp();
    setInterval(tick, 1000);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
