'use strict';

// Run the shipped page script, submit its real event handler, and model the
// LuCI POST boundary. No browser packages or network requests are needed.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname,
  '../ipk/data/www/luci-static/resources/devmon/devmon.js'), 'utf8');

function submit(pageToken, expectedToken) {
  const handlers = {};
  const requests = [];
  const form = { addEventListener: (name, handler) => { handlers[name] = handler; } };
  const button = { disabled: false };
  const status = { textContent: '' };
  const root = {
    getAttribute: name => ({ 'data-url-mark': '/devmon_mark',
      'data-token': pageToken })[name] || ''
  };
  const elements = { 'devmon-root': root, 'devmon-mark-form': form,
    'devmon-mark-btn': button, 'devmon-mark-status': status };
  let ready;
  class Request {
    constructor() { this.headers = {}; requests.push(this); }
    open(method, url) { this.method = method; this.url = url; }
    setRequestHeader(name, value) { this.headers[name.toLowerCase()] = value; }
    send(body) { this.body = body; }
  }
  const context = {
    document: {
      readyState: 'loading', hidden: false,
      getElementById: id => elements[id] || null,
      querySelectorAll: () => [],
      addEventListener: (name, handler) => { if (name === 'DOMContentLoaded') ready = handler; }
    },
    XMLHttpRequest: Request,
    // An empty FormData(form) caused the observed fw4 HTTP 500. This path
    // must not depend on a helper-generated hidden input or multipart parsing.
    FormData: function () { throw new Error('manual mark sent multipart'); },
    setInterval: () => 0
  };
  vm.runInNewContext(source, context, { filename: 'devmon.js' });
  assert.equal(typeof ready, 'function');
  ready();
  assert.equal(typeof handlers.submit, 'function');
  let prevented = false;
  handlers.submit({ preventDefault: () => { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(button.disabled, true);
  const request = requests.find(r => r.url === '/devmon_mark');
  assert.ok(request, 'no manual mark POST');
  assert.equal(request.method, 'POST');
  assert.equal(request.headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(typeof request.body, 'string');
  const posted = new URLSearchParams(request.body);
  assert.deepEqual(Array.from(posted.keys()), ['token']);
  assert.equal(posted.get('token'), pageToken);
  const queued = expectedToken !== '' && posted.get('token') === expectedToken;
  request.status = queued ? 200 : 403;
  request.responseText = JSON.stringify(queued ? { queued: true }
    : { queued: false, error: 'forbidden' });
  request.onload();
  assert.equal(button.disabled, false);
  assert.equal(status.textContent.includes(queued ? '已排队' : '留证失败：forbidden'), true);
}

submit('test_csrf_value', 'test_csrf_value');
submit('token+ &=%测试', 'token+ &=%测试');
submit('bad_csrf_token', 'test_csrf_value');
submit('', 'test_csrf_value');
console.log('manual-mark-ui-tests: 4 submission scenarios passed');

// Event-table contract: the renderer must create one cell per column, so the
// new upstream column cannot silently shift the download link into the wrong
// position or leave the loading row's colspan stale.
const pageSource = fs.readFileSync(path.join(__dirname,
  '../ipk/data/usr/lib/lua/luci/view/devmon_page.htm'), 'utf8');
if (!/colspan="8"/.test(pageSource)) {
  throw new Error('events loading row colspan is not 8');
}
if (!/证据分类/.test(pageSource) || !/上游节点（断网时）/.test(pageSource)) {
  throw new Error('events table is missing the class or upstream column header');
}
if (!/upstreamStateText/.test(source) || !/ev\.upstream_state/.test(source)
    || !/eventClassText/.test(source) || !/ev\.event_class/.test(source)) {
  throw new Error('event renderer does not render the class and upstream summaries');
}
console.log('event-table-contract: class/upstream columns and colspan verified');

// Exercise event expansion through the actual list response and click handler.
// Hostnames are untrusted text, including in change rows and legacy packages.
function eventActivityDetails() {
  class Element {
    constructor(tag, id, attrs) {
      this.tag = tag;
      this.id = id || '';
      this.attrs = attrs || {};
      this.children = [];
      this.handlers = {};
      this._text = '';
      this.parentNode = null;
      this.hidden = false;
    }
    set textContent(value) {
      this._text = String(value);
      this.children.forEach(child => { child.parentNode = null; });
      this.children = [];
    }
    get textContent() {
      return this._text + this.children.map(child => child.textContent).join('');
    }
    set innerHTML(value) { throw new Error('event activity used innerHTML'); }
    setAttribute(name, value) { this.attrs[name] = String(value); }
    getAttribute(name) { return this.attrs[name] || ''; }
    addEventListener(name, handler) { this.handlers[name] = handler; }
    appendChild(child) {
      if (child.parentNode) child.parentNode.removeChild(child);
      this.children.push(child);
      child.parentNode = this;
      return child;
    }
    removeChild(child) {
      this.children.splice(this.children.indexOf(child), 1);
      child.parentNode = null;
      return child;
    }
  }
  const root = new Element('div', 'devmon-root', {
    'data-url-events': '/events', 'data-url-event': '/event'
  });
  const body = new Element('tbody', 'devmon-events-rows');
  const elements = { 'devmon-root': root, 'devmon-events-rows': body };
  const eventsTab = new Element('button', 'events-tab', { 'data-tab': 'events' });
  const requests = [];
  let ready;
  class Request {
    constructor() { requests.push(this); }
    open(method, url) { this.method = method; this.url = url; }
    send() {}
  }
  vm.runInNewContext(source, {
    document: {
      readyState: 'loading', hidden: false,
      getElementById: id => elements[id] || null,
      querySelectorAll: selector => selector === '.devmon-tabs button' ? [eventsTab] : [],
      createElement: tag => new Element(tag),
      addEventListener: (name, handler) => { if (name === 'DOMContentLoaded') ready = handler; }
    },
    XMLHttpRequest: Request, setInterval: () => 0
  }, { filename: 'devmon.js' });
  ready();
  function respond(request, data) {
    request.status = 200;
    request.responseText = JSON.stringify(data);
    request.onload();
  }
  const listRequest = requests.find(request => request.url.startsWith('/events?'));
  assert.ok(listRequest, 'event list request missing');
  const events = ['E-old', 'E-recorded', 'E-unavailable', 'E-retry',
    'E-no-hook', 'E-unknown-hook'].map(id => ({ id }));
  respond(listRequest, { events });
  function button(index) { return body.children[index * 2].children[7].children[0]; }
  function content(index) { return body.children[index * 2 + 1].children[0].children[0]; }
  function click(index) { button(index).handlers.click(); }
  function eventRequests() { return requests.filter(request => request.url.startsWith('/event?')); }
  assert.equal(eventRequests().length, 0, 'list rendering fetched event bodies before expansion');
  assert.equal(body.children[1].hidden, true);
  assert.equal(button(0).getAttribute('aria-expanded'), 'false');
  assert.equal(button(0).getAttribute('aria-controls'), body.children[1].id);
  assert.equal(body.children[0].children[7].children[2].href, '/event?id=E-old');
  click(0);
  assert.equal(eventRequests()[0].url, '/event?id=E-old', 'click used another event id');
  assert.equal(button(0).getAttribute('aria-expanded'), 'true');
  assert.equal(body.children[1].hidden, false);
  respond(eventRequests()[0], { format: 'devmon-evidence', meta: { id: 'E-old' } });
  assert.match(content(0).textContent, /未包含设备活动记录.*较旧版本/);
  click(0);
  click(0);
  assert.equal(eventRequests().length, 1, 'reopening cached event refetched it');

  const hostname = 'client<img src=x onerror="globalThis.attacked=true">';
  const device = { hostname, ip: '192.0.2.42', mac: '02:00:00:00:00:42',
    lease: true, neighbor: 'reachable', conn_seen: true, connections: 7 };
  const samples = ['pre', 'during', 'recovering'].map((phase, index) => ({
    phase, offset_ms: (index - 1) * 5000, complete: true,
    devices: [device], changes: [{ kind: ['observed', 'changed', 'unobserved'][index], ...device }]
  }));
  click(1);
  const recordedRequest = eventRequests().at(-1);
  assert.equal(recordedRequest.url, '/event?id=E-recorded');
  // A list refresh while expansion is pending must update the attached detail.
  const oldCell = content(1);
  respond(listRequest, { events });
  assert.notEqual(content(1), oldCell);
  assert.equal(body.children[3].hidden, false);
  respond(recordedRequest, { meta: {}, activity_devices: {
    state: 'recorded',
    phase_history_missing: true,
    samples,
    lease_events: [
      { phase: 'during', offset_ms: 1125, action: 'add', kind: 'dhcp-add',
        ip: '192.0.2.25', mac: '02:00:00:00:00:25', hostname: 'new-client',
        previous_ip: '-', previous_mac: '-' },
      { phase: 'recovering', offset_ms: 2250, action: 'old', kind: 'lease-association',
        ip: '192.0.2.26', mac: '02:00:00:00:00:25', hostname: 'new-client',
        previous_ip: '192.0.2.25', previous_mac: '02:00:00:00:00:25' }
    ],
    wifi_station_events: [
      { phase: 'pre', offset_ms: -5000, interface: 'wlan0',
        mac: '02:00:00:00:00:42', inactive_ms: 25, kind: 'observed' },
      { phase: 'during', offset_ms: 1000, interface: 'wlan0',
        mac: '02:00:00:00:00:43', inactive_ms: 5, kind: 'join' },
      { phase: 'recovering', offset_ms: 2000, interface: 'wlan1',
        mac: '02:00:00:00:00:42', inactive_ms: 30, kind: 'changed',
        previous_interface: 'wlan0' },
      { phase: 'recovering', offset_ms: 2000, interface: 'wlan0',
        mac: '02:00:00:00:00:44', inactive_ms: 10, kind: 'leave' }
    ]
  } });
  const text = content(1).textContent;
  for (const expected of [hostname, '事件前', '事件期间', '恢复中', '192.0.2.42',
    '02:00:00:00:00:42', 'DHCP 租约', '可达', '有 · 7', '新观察到', '状态变化',
    '未观察到', '只表示该设备未出现在某次采集样本中', '不能证明设备物理断开',
    'DHCP 租约变化', '租约新增', '关联变化', '事件后 2 秒',
    '此前关联', 'IP 192.0.2.25', 'MAC 02:00:00:00:00:25',
    'Wi‑Fi 关联记录', 'wlan0', '不活跃时间', '采样时已关联',
    '新关联', '接口变化', '后续样本未观察到', '接口从 wlan0 变为 wlan1',
    '无法据此确认物理离开', '事件阶段历史不完整', '阶段标签可能不准确']) {
    assert.ok(text.includes(expected), 'event activity omitted ' + expected);
  }
  const leaseTable = content(1).children.find(node =>
    node.tag === 'table' && node.children[0].textContent === '事件期间的 DHCP 租约事件');
  assert.ok(leaseTable, 'DHCP lease event table missing');
  const leaseRows = leaseTable.children.find(node => node.tag === 'tbody').children;
  assert.equal(leaseRows[0].children[2].className, 'devmon-state-ok',
    'new DHCP lease was not highlighted');
  assert.equal(leaseRows[1].children[2].className, 'devmon-state-ok',
    'lease association change was not highlighted');
  const wifiTable = content(1).children.find(node =>
    node.tag === 'table' && node.children[0].textContent === '事件前后 Wi‑Fi 关联记录');
  assert.ok(wifiTable, 'Wi-Fi association table missing');
  assert.equal(wifiTable.children.find(node => node.tag === 'tbody').children.length, 4);
  function descendants(node) {
    return [node, ...node.children.flatMap(descendants)];
  }
  assert.equal(descendants(content(1)).some(node => ['img', 'script'].includes(node.tag)), false,
    'attacker hostname became an HTML element');
  assert.equal(content(1).children[0].getAttribute('aria-live'), 'polite');
  click(2);
  respond(eventRequests().at(-1), { meta: { truncated: true }, activity_devices: {
    state: 'unavailable', missing: true, stale: true, samples: [],
    lease_events: [], lease_events_missing: true, lease_events_truncated: true,
    lease_capture_state: 'conflict', lease_capture_state_missing: false,
    wifi_station_events: [], wifi_station_events_missing: true,
    wifi_station_events_truncated: false
  } });
  for (const expected of ['记录不可用', '未取得可读', '过期', '截断',
    'DHCP 租约事件未能采集', 'DHCP 租约事件列表已截断',
    '其他 DHCP hook 正在使用',
    'Wi‑Fi 关联记录', 'Wi‑Fi 关联数据未能完整采集']) {
    assert.ok(content(2).textContent.includes(expected), 'loss state omitted ' + expected);
  }
  click(4);
  respond(eventRequests().at(-1), { meta: {}, activity_devices: {
    samples: [], lease_events: [], lease_events_missing: true,
    lease_events_truncated: false, lease_capture_state: 'absent',
    lease_capture_state_missing: false
  } });
  assert.match(content(4).textContent, /devmon 的 DHCP hook 未配置/);
  assert.doesNotMatch(content(4).textContent, /此事件没有记录到 DHCP 租约变化/);
  click(5);
  respond(eventRequests().at(-1), { meta: {}, activity_devices: {
    samples: [], lease_events: [], lease_events_missing: true,
    lease_events_truncated: false, lease_capture_state: 'unknown',
    lease_capture_state_missing: true
  } });
  assert.match(content(5).textContent, /DHCP hook 配置状态无法确认/);
  click(3);
  const failedRequest = eventRequests().at(-1);
  respond(failedRequest, { error: 'event-not-found' });
  assert.match(content(3).textContent, /无法读取.*event-not-found.*重新展开重试/);
  click(3);
  click(3);
  const retryRequest = eventRequests().at(-1);
  assert.notEqual(retryRequest, failedRequest, 'event error prevented retry');
  const manyDevices = Array.from({ length: 65 }, () => device);
  respond(retryRequest, { meta: {}, activity_devices: {
    state: 'recorded', truncated: true,
    samples: Array.from({ length: 25 }, () => ({
      ...samples[0], devices: manyDevices,
      changes: Array.from({ length: 129 }, () => ({ kind: 'unobserved', ...device }))
    }))
  } });
  assert.equal(content(3).children.filter(node => node.tag === 'h4').length, 24);
  const table = content(3).children.find(node => node.tag === 'table');
  assert.equal(table.children.find(node => node.tag === 'tbody').children.length, 64);
  assert.equal(content(3).children.find(node => node.tag === 'ul').children.length, 128);
  assert.match(content(3).textContent, /已截断.*保留样本/);
  assert.match(content(3).textContent, /剩余内容未显示/);
  assert.match(pageSource, /未观察到.*不能证明设备物理断开/);

  eventsTab.handlers.click();
  const staleListRequest = requests.at(-1);
  eventsTab.handlers.click();
  const latestListRequest = requests.at(-1);
  assert.notEqual(latestListRequest, staleListRequest, 'overlapping event list request missing');
  respond(latestListRequest, { events });
  respond(staleListRequest, { events: [{ id: 'E-stale' }] });
  assert.equal(body.children.length, events.length * 2,
    'stale event list response replaced the latest list');
  assert.equal(body.children[0].children[0].textContent, 'E-old');
  assert.equal(button(3).getAttribute('aria-expanded'), 'true',
    'latest event list discarded an expanded detail');
  const requestCountBeforeReopen = eventRequests().length;
  click(3);
  assert.equal(button(3).getAttribute('aria-expanded'), 'false');
  click(3);
  assert.equal(eventRequests().length, requestCountBeforeReopen,
    'stale event list response pruned cached detail');
}
eventActivityDetails();
console.log('event-activity-ui: lazy expansion, safe hostname text, legacy/unavailable, retry and bounded rows verified');

// Adaptive shaping runtime contract. Run the real page script far enough to
// open the policy tab and render a status response. node --check cannot catch
// an undefined identifier inside this callback, so this exercises the path.
function renderAutoratePolicy() {
  const handlers = {};
  const requests = [];
  function control(id, extra) {
    return Object.assign({
      id,
      textContent: '',
      className: '',
      checked: false,
      value: '',
      addEventListener: (name, handler) => {
        handlers[id + ':' + name] = handler;
      }
    }, extra || {});
  }
  const elements = {
    'devmon-policy-state': control('devmon-policy-state'),
    'devmon-policy-active': control('devmon-policy-active'),
    'devmon-policy-target': control('devmon-policy-target'),
    'devmon-policy-registry': control('devmon-policy-registry'),
    'devmon-policy-verified': control('devmon-policy-verified'),
    'devmon-policy-banner': control('devmon-policy-banner'),
    'devmon-policy-enabled': control('devmon-policy-enabled'),
    'devmon-shaping-enabled': control('devmon-shaping-enabled'),
    'devmon-shaping-state': control('devmon-shaping-state'),
    'devmon-shaping-lan': control('devmon-shaping-lan'),
    'devmon-shaping-wan': control('devmon-shaping-wan'),
    'devmon-shaping-effective': control('devmon-shaping-effective'),
    'devmon-autorate-enabled': control('devmon-autorate-enabled'),
    'devmon-autorate-min': control('devmon-autorate-min'),
    'devmon-autorate-max': control('devmon-autorate-max'),
    'devmon-autorate-threshold': control('devmon-autorate-threshold'),
    'devmon-autorate-refractory': control('devmon-autorate-refractory'),
    'devmon-autorate-action': control('devmon-autorate-action'),
    'devmon-autorate-save': control('devmon-autorate-save'),
    'devmon-autorate-note': control('devmon-autorate-note'),
    'devmon-shaping-status': control('devmon-shaping-status')
  };
  const policyTab = {
    getAttribute: name => ({ 'data-tab': 'policy',
      'aria-selected': 'false' })[name] || '',
    setAttribute: (name, value) => { policyTab[name] = value; },
    addEventListener: (name, handler) => { handlers['tab:' + name] = handler; }
  };
  const root = {
    getAttribute: name => ({ 'data-url-policy': '/devmon_policy',
      'data-token': 'test_csrf_value' })[name] || ''
  };
  elements['devmon-root'] = root;
  let ready;
  class Request {
    constructor() { this.headers = {}; requests.push(this); }
    open(method, url) { this.method = method; this.url = url; }
    setRequestHeader(name, value) { this.headers[name.toLowerCase()] = value; }
    send(body) { this.body = body; }
  }
  const context = {
    document: {
      readyState: 'loading',
      hidden: false,
      getElementById: id => elements[id] || null,
      querySelectorAll: selector => selector === '.devmon-tabs button' ? [policyTab] : [],
      addEventListener: (name, handler) => {
        if (name === 'DOMContentLoaded') ready = handler;
      }
    },
    XMLHttpRequest: Request,
    FormData: function () { this.values = []; this.append = (key, value) => this.values.push([key, value]); },
    setInterval: () => 0
  };
  vm.runInNewContext(source, context, { filename: 'devmon.js' });
  assert.equal(typeof ready, 'function');
  ready();
  assert.equal(typeof handlers['tab:click'], 'function');
  handlers['tab:click']();
  const request = requests.find(r => r.url && r.url.startsWith('/devmon_policy?'));
  assert.ok(request, 'policy status GET missing');
  request.status = 200;
  request.responseText = JSON.stringify({
    engine: 'net',
    block_enabled: '0',
    shaping_enabled: '1',
    rules: [],
    runtime: {
      state: 'active', rules_active: 0, rules_total: 0,
      block_target: 'unknown', registry_entries: 1,
      verified: { blocks: 0 }, errors: []
    },
    shaping: {
      state: 'active', lan_dev: 'ifb-wan', wan_dev: 'eth1',
      effective_down_kbit: 63000,
      autorate: {
        action: 'raise', reason: 'ok', load_pct: 85, rtt_ms: 42,
        min_kbit: 30000, max_kbit: 120000,
        rtt_threshold_ms: 20, refractory_s: 90
      }
    },
    autorate_config: {
      enabled: '1', min_kbit: 30000, max_kbit: 120000,
      rtt_threshold_ms: 20, refractory_s: 90
    }
  });
  request.onload();
  assert.equal(elements['devmon-autorate-enabled'].checked, true);
  assert.equal(elements['devmon-autorate-min'].value, '30000');
  assert.equal(elements['devmon-autorate-max'].value, '120000');
  assert.equal(elements['devmon-autorate-threshold'].value, '20');
  assert.equal(elements['devmon-autorate-refractory'].value, '90');
  assert.equal(elements['devmon-shaping-effective'].textContent, '63.00 Mbit/s');
  assert.equal(elements['devmon-autorate-action'].textContent, '正在升速');
  assert.equal(elements['devmon-autorate-note'].textContent.includes('负载 85%'), true);
  assert.equal(elements['devmon-autorate-note'].textContent.includes('42 ms'), true);
  assert.equal(elements['devmon-policy-banner'].textContent, '');

  /* Second contract: with the switch saved but the unified engine not
     selected, the page must say why nothing will happen. A permanent
     "waiting for signal" would look like a stuck feature rather than a
     missing prerequisite. */
  handlers['tab:click']();
  const policyRequests = requests.filter(
    r => r.url && r.url.startsWith('/devmon_policy?'));
  const legacyRequest = policyRequests[policyRequests.length - 1];
  assert.notEqual(legacyRequest, request, 'second policy status GET missing');
  legacyRequest.status = 200;
  legacyRequest.responseText = JSON.stringify({
    engine: 'legacy',
    block_enabled: '0',
    shaping_enabled: '1',
    rules: [],
    runtime: {
      state: 'active', rules_active: 0, rules_total: 0,
      block_target: 'unknown', registry_entries: 1,
      verified: { blocks: 0 }, errors: []
    },
    shaping: {
      state: 'active', lan_dev: 'ifb-wan', wan_dev: 'eth1',
      effective_down_kbit: 65000,
      autorate: {
        action: 'hold', reason: 'stale-collector', load_pct: 0, rtt_ms: 0,
        min_kbit: 20000, max_kbit: 150000,
        rtt_threshold_ms: 15, refractory_s: 60
      }
    },
    autorate_config: {
      enabled: '1', min_kbit: 20000, max_kbit: 150000,
      rtt_threshold_ms: 15, refractory_s: 60
    }
  });
  legacyRequest.onload();
  assert.equal(elements['devmon-autorate-action'].textContent, '需要统一引擎');
  assert.equal(
    elements['devmon-autorate-note'].textContent.includes('engine=net'), true);
  assert.equal(
    elements['devmon-autorate-note'].textContent.includes('等待信号'), false);
}

renderAutoratePolicy();
console.log('autorate-policy-ui: runtime status, form values and engine gate verified');

// Usage-table failure contract. The endpoint under test can legitimately
// return 500 or time out; neither may leave the page on "loading" forever.
// A later success must then replace that error with the real large counters.
function usageFailureAndSuccess() {
  const handlers = {};
  const requests = [];

  class Element {
    constructor(id, attrs) {
      this.id = id || '';
      this.attrs = attrs || {};
      this._textContent = '';
      this.className = '';
      this.value = '';
      this.checked = false;
      this.children = [];
      this.parentNode = null;
      Object.defineProperty(this, 'textContent', {
        get: () => this._textContent,
        set: value => {
          this._textContent = String(value);
          if (this._textContent === '') {
            this.children.forEach(child => { child.parentNode = null; });
            this.children = [];
          }
        }
      });
    }
    getAttribute(name) { return this.attrs[name] || ''; }
    setAttribute(name, value) { this.attrs[name] = value; }
    addEventListener(name, handler) { handlers[this.id + ':' + name] = handler; }
    appendChild(child) {
      child.parentNode = this;
      this.children.push(child);
      return child;
    }
    removeChild(child) {
      const index = this.children.indexOf(child);
      if (index >= 0) this.children.splice(index, 1);
      child.parentNode = null;
    }
  }

  const tbody = new Element('devmon-usage-rows');
  const loading = new Element('devmon-usage-loading');
  tbody.appendChild(loading);
  const elements = {
    'devmon-root': new Element('devmon-root', {
      'data-url-usage': '/devmon_usage'
    }),
    'devmon-usage-rows': tbody,
    'devmon-usage-loading': loading,
    'devmon-usage-day': new Element('devmon-usage-day'),
    'devmon-usage-monthdays': new Element('devmon-usage-monthdays'),
    'devmon-usage-updated': new Element('devmon-usage-updated'),
    'devmon-usage-rxnote': new Element('devmon-usage-rxnote')
  };
  const usageTab = new Element('usage-tab', {
    'data-tab': 'usage',
    'aria-selected': 'false'
  });

  let ready;
  class Request {
    constructor() { requests.push(this); }
    open(method, url) { this.method = method; this.url = url; }
    send() { this.sent = true; }
  }
  const context = {
    document: {
      readyState: 'loading',
      hidden: false,
      getElementById: id => elements[id] || null,
      querySelectorAll: selector =>
        selector === '.devmon-tabs button' ? [usageTab] : [],
      createElement: tag => new Element('', { tag }),
      addEventListener: (name, handler) => {
        if (name === 'DOMContentLoaded') ready = handler;
      }
    },
    XMLHttpRequest: Request,
    FormData: function () { this.append = () => {}; },
    setInterval: () => 0
  };
  vm.runInNewContext(source, context, { filename: 'devmon.js' });
  assert.equal(typeof ready, 'function');
  ready();

  const first = requests.find(r => r.url && r.url.startsWith('/devmon_usage?'));
  assert.ok(first, 'initial usage GET missing');
  first.status = 500;
  first.responseText = '';
  first.onload();
  assert.equal(loading.parentNode, null, 'HTTP failure left loading row attached');
  assert.equal(elements['devmon-usage-updated'].textContent, '加载失败');
  assert.equal(tbody.children.some(row =>
    row.children.some(cell => cell.textContent.includes('HTTP 500'))), true);

  assert.equal(typeof handlers['usage-tab:click'], 'function');
  handlers['usage-tab:click']();
  const usageRequests = requests.filter(
    r => r.url && r.url.startsWith('/devmon_usage?'));
  const second = usageRequests[usageRequests.length - 1];
  assert.notEqual(second, first, 'retry usage GET missing');
  second.status = 200;
  second.responseText = JSON.stringify({
    server_ts: 1793177345,
    day: '2026-10-28',
    month_days: 2,
    rx_supported: true,
    today: { '192.0.2.124': [21189123253, 171805217] },
    month: { '192.0.2.124': [25484090549, 3241058288] }
  });
  second.onload();
  assert.equal(elements['devmon-usage-day'].textContent, '2026-10-28');
  assert.equal(elements['devmon-usage-monthdays'].textContent, '2 天');
  assert.equal(tbody.children.length, 1);
  assert.equal(tbody.children[0].children[1].textContent, '192.0.2.124');
  assert.equal(
    tbody.children[0].children.some(cell =>
      cell.textContent.includes('19.7 GiB')), true);
  assert.equal(
    tbody.children[0].children.some(cell =>
      cell.textContent.includes('23.7 GiB')), true);
}

usageFailureAndSuccess();
console.log('usage-table-ui: HTTP failure exits loading; large retry data renders');

function statsUiContract() {
  const page = fs.readFileSync(path.join(__dirname,
    '../ipk/data/usr/lib/lua/luci/view/devmon_page.htm'), 'utf8');
  for (const needle of [
    'data-url-stats-export',
    'data-url-stats-switch',
    'data-url-stats-save',
    'data-url-stats-backup',
    'data-url-stats-restore',
    'id="devmon-export-devices"',
    'id="devmon-export-devices-json"',
    'id="devmon-stats-backup"',
    'id="devmon-stats-restore-backup"',
    'id="devmon-stats-cost"',
    'id="devmon-stats-budget"',
    'id="devmon-stats-history"'
  ]) {
    assert.ok(page.includes(needle), 'stats page omitted ' + needle);
  }
  for (const needle of [
    "statsExport('devices', 'csv')",
    "statsExport('devices', 'json')",
    "statsSwitch('takeover')",
    "restoreStatsBackup",
    "renderStats(data)",
    "stats.exact_ebpf === true && stats.ready === true",
    "精确后端未提供，不能切换"
  ]) {
    assert.ok(source.includes(needle), 'stats JS omitted ' + needle);
  }
}

statsUiContract();
console.log('stats-ui-contract: export, backup, cutover and cost fields wired');

function restoreResponse(response) {
  const handlers = {}, requests = [], status = { textContent: '' };
  const elements = {
    'devmon-root': { getAttribute: key => ({
      'data-url-stats-restore': '/stats_restore', 'data-token': 'test_csrf_value'
    })[key] || '' },
    'devmon-stats-restore-backup': {
      addEventListener: (name, fn) => { handlers[name] = fn; }
    },
    'devmon-stats-restore-file': { files: [{ size: 20 }] },
    'devmon-stats-switch-status': status
  };
  let ready;
  class Request {
    constructor() { requests.push(this); }
    open(method, url) { this.url = url; }
    send() {}
  }
  class Reader {
    readAsText() { this.result = '{}'; this.onload(); }
  }
  vm.runInNewContext(source, {
    document: { readyState: 'loading', hidden: false,
      getElementById: id => elements[id] || null,
      querySelectorAll: () => [],
      addEventListener: (name, fn) => { if (name === 'DOMContentLoaded') ready = fn; }
    },
    XMLHttpRequest: Request, FileReader: Reader,
    FormData: function () { this.append = () => {}; },
    setInterval: () => 0, setTimeout: () => 0
  });
  ready();
  handlers.click({ preventDefault() {} });
  const request = requests.find(r => r.url === '/stats_restore');
  assert.ok(request, 'restore request missing');
  request.status = 200; request.responseText = JSON.stringify(response);
  request.onload();
  return status.textContent;
}
assert.match(restoreResponse({ saved: false, error: 'backup-rename', files: 1, partial: true }),
  /已恢复 1 个历史文件/);
assert.doesNotMatch(restoreResponse({ saved: false, error: 'backup-io' }), /未覆盖/);
assert.match(restoreResponse({ saved: true, files: 2 }), /已恢复 2 个历史文件/);
console.log('stats-restore-ui: partial and uncertain failure results remain honest');

// Render the actual combined-status callback: an HTTP responder can still
// require upstream network login, and old watcher payloads have no auth field.
function renderLoginRequirement(auth, state, wan) {
  const requests = [];
  const elements = {};
  for (const id of ['devmon-watch-http', 'devmon-watch-ip', 'devmon-watch-wan',
    'devmon-watch-banner', 'devmon-watch-state', 'devmon-collect-banner']) {
    elements[id] = { textContent: '', className: '' };
  }
  elements['devmon-root'] = { getAttribute: key => key === 'data-url-status' ? '/status' : '' };
  let ready;
  class Request {
    constructor() { requests.push(this); }
    open(method, url) { this.url = url; }
    send() {}
  }
  vm.runInNewContext(source, {
    document: { readyState: 'loading', hidden: false,
      getElementById: id => elements[id] || null,
      querySelectorAll: () => [],
      addEventListener: (name, fn) => { if (name === 'DOMContentLoaded') ready = fn; }
    }, XMLHttpRequest: Request, setInterval: () => 0
  });
  ready();
  const request = requests.find(r => r.url.startsWith('/status?'));
  assert.ok(request);
  request.status = 200;
  request.responseText = JSON.stringify({ watch: {
    ts: 1794795000, state, degraded: [], event: null,
    http: { ok: 0, total: 2, codes: '302.0,302.0', age: 1 },
    ip: { ok: 2, total: 2, codes: '302.0,302.0', age: 1, state: 'ready' },
    wan: wan || { up: 1, ip: '192.0.2.10', route: 1 },
    auth
  } });
  request.onload();
  assert.equal(elements['devmon-collect-banner'].textContent, '', 'watch rendering threw an error');
  return elements;
}
let loginElements = renderLoginRequirement({ state: 'login-required',
  http_login_redirects: 2, ip_login_redirects: 2 }, 'outage');
assert.match(loginElements['devmon-watch-banner'].textContent, /网络要求重新认证/);
assert.match(loginElements['devmon-watch-state'].textContent, /^需要网络认证/);
assert.match(loginElements['devmon-watch-http'].textContent, /登录页跳转 2/);
assert.match(loginElements['devmon-watch-ip'].textContent, /有 HTTP 响应.*登录页跳转 2/);
assert.equal(loginElements['devmon-watch-wan'].textContent, '已连接 192.0.2.10');
loginElements = renderLoginRequirement({ state: 'suspect', http_login_redirects: 1 }, 'suspect');
assert.match(loginElements['devmon-watch-banner'].textContent, /等待新的探测结果确认/);
assert.match(loginElements['devmon-watch-state'].textContent, /^疑似需要网络认证/);
loginElements = renderLoginRequirement({}, 'normal', { up: -1, ip: '-', route: 1 });
assert.equal(loginElements['devmon-watch-wan'].textContent, '状态未知');
loginElements = renderLoginRequirement({}, 'normal', { up: 1, ip: '192.0.2.10', route: -1 });
assert.equal(loginElements['devmon-watch-wan'].textContent, '状态未知');
loginElements = renderLoginRequirement({}, 'normal', { up: 0, ip: '-', route: 1 });
assert.equal(loginElements['devmon-watch-wan'].textContent, '未连接');
loginElements = renderLoginRequirement({}, 'normal', { up: 0, ip: '-', route: -1 });
assert.equal(loginElements['devmon-watch-wan'].textContent, '未连接');
loginElements = renderLoginRequirement({}, 'normal', { up: 1, ip: '-', route: 0 });
assert.equal(loginElements['devmon-watch-wan'].textContent, '未连接');
loginElements = renderLoginRequirement({ state: 'policy-restriction',
  http_policy_restrictions: 2, ip_policy_restrictions: 1 }, 'outage');
assert.match(loginElements['devmon-watch-banner'].textContent, /网络策略限制页/);
assert.match(loginElements['devmon-watch-state'].textContent, /^网络策略限制/);
assert.match(loginElements['devmon-watch-http'].textContent, /策略限制页 2/);
assert.match(loginElements['devmon-watch-ip'].textContent, /策略限制页 1/);
loginElements = renderLoginRequirement({ state: 'policy-suspect', http_policy_restrictions: 1 }, 'suspect');
assert.match(loginElements['devmon-watch-banner'].textContent, /疑似命中网络策略限制页/);
assert.match(loginElements['devmon-watch-state'].textContent, /^疑似网络策略限制/);
loginElements = renderLoginRequirement({ state: 'policy-restriction',
  http_policy_restrictions: 2, ip_policy_restrictions: 1,
  http_proxy_bans: 2, ip_proxy_bans: 1 }, 'outage');
assert.match(loginElements['devmon-watch-state'].textContent, /门户报告代理行为封禁/);
assert.match(loginElements['devmon-watch-banner'].textContent, /门户报告代理行为封禁/);
assert.match(loginElements['devmon-watch-http'].textContent, /其中代理行为封禁 2/);
assert.match(loginElements['devmon-watch-ip'].textContent, /其中代理行为封禁 1/);
loginElements = renderLoginRequirement(undefined, 'normal');
assert.equal(loginElements['devmon-watch-banner'].textContent, '');
assert.doesNotMatch(loginElements['devmon-watch-ip'].textContent, /登录页跳转/);
assert.doesNotMatch(loginElements['devmon-watch-ip'].textContent, /策略限制页/);
console.log('watch-auth-ui: login requirement, suspect and legacy payloads render');

// The event list keeps a specific portal notice separate from the broad class.
const policyLabels = {};
for (const name of ['eventClassText', 'portalStateText']) {
  const fn = source.match(new RegExp('  function ' + name + '\\([^]*?\\n  }'));
  assert.ok(fn, 'missing event label function ' + name);
  vm.runInNewContext(fn[0] + '\nresult.' + name + ' = ' + name + ';', { result: policyLabels });
}
assert.match(policyLabels.eventClassText('policy-restriction', 'proxy-ban'), /门户报告代理行为封禁/);
assert.match(policyLabels.eventClassText('policy-restriction', 'share-restriction'), /共享策略限制/);
assert.match(policyLabels.eventClassText('policy-restriction', 'unknown'), /网络策略限制/);
assert.match(policyLabels.eventClassText('policy-restriction', 'mixed'), /多种限制提示/);
assert.match(policyLabels.portalStateText('policy-restriction', 'proxy-ban'), /代理行为封禁/);
console.log('policy-notice-ui: specific ban and shared-policy evidence remain distinct');

// A cap may precede the block row. A different MAC sharing the old IP must
// not earn the blocked badge when only the other selector was installed.
const deviceBlockInfoSource = source.match(/  function deviceBlockInfo\([^]*?\n  }/);
const deviceIdentitySource = source.match(/  function identityFor\([^]*?\n  }/);
assert.ok(deviceBlockInfoSource && deviceIdentitySource);
const client = { ip: '192.0.2.77', mac: '02:00:00:10:00:77' };
const anchor = 'hostname:syntheticclient';
const blockRule = { enable: '1', block: '1', device_id: anchor, resolved_ip: client.ip,
  block_selectors: [{ cidr: client.ip + '/32', mac: client.mac }] };
const blockState = { policyRules: [{ ...blockRule, block: '0' }, blockRule],
  policyRuntime: { applied: [], block_target: 'REJECT', wan_dev: 'eth1', block_hook_copies: 1 },
  identity: [{ device_id: anchor, last_ip: client.ip, last_mac: client.mac }] };
const deviceBlockInfo = vm.runInNewContext(
  deviceIdentitySource[0] + '\n' + deviceBlockInfoSource[0] + '\ndeviceBlockInfo;',
  { S: blockState });
blockState.policyRuntime.applied = [{ kind: 'block', detail: client.ip + '/32',
  mac: '02:00:00:10:00:65', rule: 1 }];
assert.equal(deviceBlockInfo(client).configured, true);
assert.equal(deviceBlockInfo(client).blocked, false);
// Deduplication can attribute the selector to an earlier rule sharing it.
blockState.policyRuntime.applied[0].mac = client.mac;
blockState.policyRuntime.applied[0].rule = 0;
assert.equal(deviceBlockInfo(client).blocked, false, 'legacy missing scope cannot claim a complete block');
assert.equal(deviceBlockInfo(client).partial, true);
blockState.policyRuntime.applied[0].full_scope = false;
assert.equal(deviceBlockInfo(client).blocked, false, 'legacy false scope cannot claim a complete block');
blockState.policyRuntime.applied[0].full_scope = true;
assert.equal(deviceBlockInfo(client).blocked, true);
delete blockState.policyRuntime.applied[0].mac;
assert.equal(deviceBlockInfo(client).blocked, false);
blockState.policyRuntime.applied[0].rule = 1;
assert.equal(deviceBlockInfo(client).blocked, true);
assert.equal(deviceBlockInfo({ ...client, mac: '02:00:00:10:00:65' }).known, false);
console.log('device-block-ui: cap-first rows, reassigned IP and existing status payloads verified');

blockState.policyRules.unshift({enable:'1', block:'1', target:'192.0.2.64/26',
  block_selectors: [{cidr:'192.0.2.64/26',mac:'-'}]});
blockState.policyRuntime.applied = [{kind:'block', detail:'192.0.2.64/26', mac:'-', rule:0, full_scope:true}];
assert.equal(deviceBlockInfo(client).blocked, true);
assert.equal(deviceBlockInfo(client).groupBlocked, true);
assert.equal(deviceBlockInfo({ip:'192.0.2.130',mac:'02:00:00:10:00:65'}).blocked, false);
assert.equal(deviceBlockInfo({ip:'192.0.2.78',mac:'02:00:00:10:00:65'}).groupBlocked, true);
console.log('device-block-ui: independent address groups remain visible without claiming device release');

// Actual kernel rows can survive a failed deletion after their original saved
// rule vanished. WAN, target and hook readback determine their current effect.
blockState.policyRuntime.observed_blocks = [{ detail: client.ip + '/32',
  mac: '-', wan_dev: 'eth1', target: 'DROP', full_scope: true, extra_matches: '' }];
blockState.policyRules = [{...blockRule, block_selectors:[{cidr:client.ip+'/32',mac:'-'}]},
  { enable:'1', block:'1', target:client.ip, block_selectors: [{cidr:client.ip+'/32',mac:'-'}] }];
assert.equal(deviceBlockInfo(client).groupBlocked, true, 'dedup must keep every rule provenance');
blockState.policyRules[1].block_selectors = [];
assert.equal(deviceBlockInfo(client).groupBlocked, false, 'inactive group must not borrow another selector');
blockState.policyRules = [];
assert.equal(deviceBlockInfo(client).blocked, true);
assert.equal(deviceBlockInfo(client).residual, true, 'removed config cannot hide kernel residue');
const detailSource = source.match(/  function detailText\([^]*?\n  }/);
const residualText = vm.runInNewContext(detailSource[0] + '\ndetailText(client);', {
  client, deviceBlockInfo, statusInfo:()=>({text:'在线'}), anchorText:()=>'',
  fmtBytes:()=>'', rateNote:()=>''
});
assert.ok(residualText.some(row=>row[0]==='禁网状态' && row[1]==='撤销失败，等待重试'));
blockState.policyRuntime.observed_blocks[0].full_scope = false;
blockState.policyRuntime.observed_blocks[0].extra_matches = '-d 203.0.113.8/32';
assert.equal(deviceBlockInfo(client).blocked, false, 'partial destination rule is not full blocking');
assert.equal(deviceBlockInfo(client).partial, true);
const partialText = vm.runInNewContext(detailSource[0] + '\ndetailText(client);', {
  client, deviceBlockInfo, statusInfo:()=>({text:'在线'}), anchorText:()=>'',
  fmtBytes:()=>'', rateNote:()=>''
});
assert.ok(partialText.some(row=>row[0]==='禁网状态' && row[1]==='存在部分匹配规则，未确认完整禁网'));
delete blockState.policyRuntime.observed_blocks[0].full_scope;
assert.equal(deviceBlockInfo(client).blocked, false, 'missing full-scope proof cannot show fully blocked');
blockState.policyRuntime.observed_blocks[0].full_scope = true;
blockState.policyRuntime.observed_blocks[0].extra_matches = '';
for (const change of [
  { block_hook_copies: 0 }, { wan_dev: '' }, { wan_dev: 'eth2' }
]) {
  const original = { ...blockState.policyRuntime };
  Object.assign(blockState.policyRuntime, change);
  assert.equal(deviceBlockInfo(client).blocked, false, 'invalid hook/WAN cannot be effective');
  blockState.policyRuntime = original;
}
blockState.policyRuntime.observed_blocks[0].target = 'ACCEPT';
assert.equal(deviceBlockInfo(client).blocked, false);
blockState.policyRuntime.observed_blocks[0].target = 'REJECT';
blockState.policyRuntime.observed_blocks[0].mac = '02:00:00:10:00:65';
assert.equal(deviceBlockInfo(client).blocked, false);
blockState.policyRuntime.observed_blocks[0].mac = client.mac;
blockState.policyRuntime.block_readback_error = true;
assert.equal(deviceBlockInfo(client).uncertain, true);
delete blockState.policyRuntime.block_hook_copies;
assert.equal(deviceBlockInfo(client).blocked, false, 'absent hook is no enforcement evidence');
console.log('device-block-ui: full kernel selectors, dedup provenance, residual and read errors verified');

const renderStatsSource = source.match(/  function renderStats\([^]*?\n  }/);
assert.ok(renderStatsSource);
const costNode = {textContent:''};
const renderStats = vm.runInNewContext(renderStatsSource[0]+'\nrenderStats;', {
  el:id=>id==='devmon-stats-cost'?costNode:null,
  setText:(node,text)=>{if(node)node.textContent=text;}, fmtBytes:()=>'', Date
});
renderStats({stats:{poll_ms:234,poll_cost_ts:1796634000}});
assert.match(costNode.textContent,/上一完整轮 234 ms/);
assert.ok(costNode.textContent.includes(new Date(1796634000*1000).toLocaleString()));
renderStats({stats:{poll_ms:0,poll_cost_ts:0}});
assert.equal(costNode.textContent,'尚无完整轮耗时测量');
renderStats({stats:{poll_ms:234}});
assert.equal(costNode.textContent,'尚无完整轮耗时测量');
console.log('stats-cost-ui: previous complete-round timestamp and unmeasured state verified');

const appCoverageNode = { textContent:'', setAttribute() {} };
const domainCoverageBody = {children:[],set textContent(value){this.children=[];},appendChild(row){this.children.push(row);}};
const coverageRenderer = vm.runInNewContext(renderStatsSource[0]+'\nrenderStats;', {
  el:id=>id==='devmon-app-note'?appCoverageNode:id==='devmon-domain-rows'?domainCoverageBody:null,
  setText:(node,text)=>{if(node)node.textContent=text;}, fmtBytes:()=>'',
  document:{createElement:()=>({children:[],setAttribute(){},appendChild(node){this.children.push(node);}})}
});
coverageRenderer({stats:{},detail_rows:{applications:{shown:500,total:3000,truncated:true},
  domains:{shown:500,total:600,truncated:true}},domains:[]});
assert.match(appCoverageNode.textContent,/500 \/ 3000.*导出应用/);
assert.ok(domainCoverageBody.children.some(row=>row.children.some(cell=>/500 \/ 600.*导出域名/.test(cell.textContent))));
console.log('stats-detail-ui: capped display exposes row coverage and complete exports');

// Exercise the shipped editor builders and callbacks with responses delivered
// after typing, row deletion and a new preview request.
function policyFieldValidation() {
  class Element {
    constructor() { this.children = []; this.attrs = {}; this.handlers = {}; this.value = ''; }
    appendChild(child) { this.children.push(child); child.parentNode = this; return child; }
    removeChild(child) { this.children.splice(this.children.indexOf(child), 1); child.parentNode = null; }
    setAttribute(name, value) { this.attrs[name] = value; }
    getAttribute(name) { return this.attrs[name]; }
    addEventListener(name, fn) { (this.handlers[name] ||= []).push(fn); }
    input(value) { this.value = value; (this.handlers.input || []).forEach(fn => fn()); }
    focus() { this.focused = true; }
  }
  const requests = [];
  const timers = [];
  const status = new Element();
  const saveButton = new Element();
  const context = {
    policyRows: [], policyPreviewTimers: {}, policyRowSequence: 0,
    S: {}, URLS: { policyPreview: '/preview', policySave: '/save' }, CSRF_TOKEN: 'test_csrf_value',
    document: { createElement: () => new Element() },
    XMLHttpRequest: class {
      constructor() { requests.push(this); }
      open(method, url) { this.method = method; this.url = url; }
      send(form) { this.form = form; }
    },
    FormData: class { constructor() { this.values = {}; } append(k, v) { this.values[k] = v; } },
    el: id => id === 'devmon-policy-save-status' ? status
      : id === 'devmon-policy-save' ? saveButton : null,
    esc: text => ({ textContent: text }), setText: (node, text) => { node.textContent = text; },
    setTimeout: fn => { timers.push(fn); return timers.length; }, clearTimeout: () => {},
    updatePolicyEmptyState() {}, addNotice() {}, fetchPolicy() {}
  };
  const names = ['makePolicyInput', 'schedulePreview', 'setPolicyFieldError',
    'policyErrorFields', 'policyErrorText', 'previewPolicyTarget', 'buildPolicyRow', 'savePolicy'];
  const functions = names.map(name => {
    const match = source.match(new RegExp('  function ' + name + '\\([^]*?\\n  }'));
    assert.ok(match, 'missing editor function ' + name);
    return match[0];
  });
  vm.createContext(context);
  vm.runInContext(functions.join('\n'), context);
  const row = context.buildPolicyRow({ target: '', block: '1' });
  const second = context.buildPolicyRow({ target: '', block: '1' });
  context.policyRows.push(row, second);
  assert.notEqual(row.previewCell.id, second.previewCell.id);
  for (const [field, error] of Object.entries(row.errors)) {
    assert.ok(row.inputs[field].getAttribute('aria-describedby').split(' ').includes(error.id));
    assert.equal(error.getAttribute('aria-live'), 'polite');
  }
  assert.match(row.inputs.target.getAttribute('aria-describedby'), /devmon-policy-address-note/);
  assert.match(row.inputs.time_start.getAttribute('aria-describedby'), /devmon-policy-time-note/);
  assert.equal(row.inputs.time_start.parentNode.parentNode.className, undefined);
  assert.equal(row.inputs.days.parentNode.className, undefined);
  const respond = (request, data) => {
    request.status = 200; request.responseText = JSON.stringify(data); request.onload();
  };
  row.inputs.target.input('bad');
  context.previewPolicyTarget(row);
  respond(requests.at(-1), { ok: false, error: 'invalid-address' });
  assert.equal(row.inputs.target.getAttribute('aria-invalid'), 'true');
  assert.match(row.errors.target.textContent, /IPv4/);
  row.inputs.target.input('192.0.2.1');
  assert.equal(row.inputs.target.getAttribute('aria-invalid'), 'false');
  context.previewPolicyTarget(row);
  const oldRequest = requests.at(-1);
  row.inputs.target.input('192.0.2.2');
  respond(oldRequest, { ok: false, error: 'invalid-address' });
  assert.equal(row.inputs.target.getAttribute('aria-invalid'), 'false', 'stale target response after edit');
  row.inputs.target.input('192.0.2.1');
  context.previewPolicyTarget(row);
  respond(requests.at(-1), { ok: true, addresses: 1, blocks: ['192.0.2.1/32'] });
  respond(oldRequest, { ok: false, error: 'invalid-address' });
  assert.equal(row.inputs.target.getAttribute('aria-invalid'), 'false', 'same-value stale request cannot win');
  assert.match(row.previewCell.textContent, /192\.0\.2\.1/);
  context.previewPolicyTarget(row);
  respond(requests.at(-1), { ok: false, error: 'policy-module-unavailable' });
  assert.equal(row.inputs.target.getAttribute('aria-invalid'), 'false', 'module failure is not invalid input');
  for (const [code, field] of [
    ['invalid-time-start', 'time_start'], ['invalid-time-end', 'time_end'],
    ['invalid-weekday', 'days'], ['invalid-down_kbit', 'down_kbit'],
    ['upload-cap-unsupported', 'up_kbit'], ['invalid-address', 'target']
  ]) {
    context.savePolicy();
    respond(requests.at(-1), { saved: false, rule: 1, error: code });
    assert.equal(second.inputs[field].getAttribute('aria-invalid'), 'true', code);
    for (const other of Object.keys(second.errors).filter(key => key !== field)) {
      assert.notEqual(second.inputs[other].getAttribute('aria-invalid'), 'true', code + ' unrelated ' + other);
    }
    assert.match(status.textContent, /第 2 条/);
    context.savePolicy();
    respond(requests.at(-1), { saved: true });
    assert.equal(second.inputs[field].getAttribute('aria-invalid'), 'false', 'valid save clears ' + field);
  }
  second.inputs.down_kbit.value = '20';
  context.savePolicy();
  respond(requests.at(-1), { saved: false, rule: 1, error: 'rate-not-enforced' });
  assert.equal(second.inputs.down_kbit.getAttribute('aria-invalid'), 'true');
  assert.equal(second.inputs.up_kbit.getAttribute('aria-invalid'), 'false');
  second.inputs.down_kbit.input('0');
  context.savePolicy();
  const pendingSave = requests.at(-1);
  second.inputs.days.input('2');
  context.policyRows.shift();
  respond(pendingSave, { saved: false, rule: 1, error: 'invalid-weekday' });
  assert.equal(second.inputs.days.getAttribute('aria-invalid'), 'false', 'changed field is not marked by old save');
  context.savePolicy();
  respond(requests.at(-1), { saved: false, rule: 0, error: 'uci-write-failed' });
  assert.ok(Object.keys(second.errors).every(field => second.inputs[field].getAttribute('aria-invalid') !== 'true'));
  for (const failure of ['ontimeout', 'onerror']) {
    context.savePolicy();
    assert.equal(saveButton.disabled, true, failure + ' disables save while pending');
    requests.at(-1)[failure]();
    assert.equal(saveButton.disabled, false, failure + ' restores save button');
    assert.match(status.textContent, /保存结果未确认.*刷新策略状态.*核对/, failure);
    assert.doesNotMatch(status.textContent, /未改动/, failure);
  }
}
policyFieldValidation();
console.log('policy-field-ui: linked errors, schedules, valid clearing and stale responses verified');

assert.equal((pageSource.match(/class="devmon-table-scroll"/g) || []).length, 7);
assert.doesNotMatch(pageSource, /class="devmon-col-sm-hide">(?:时段|星期)/);
assert.doesNotMatch(pageSource, /零 CPU 开销|当前线上是下行 60|档案会跟着新地址走|停服务同样会清干净/);
console.log('mobile-table-ui: labeled scroll regions, editable schedules and current help verified');
