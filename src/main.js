const { app, BrowserWindow, ipcMain, Tray, Menu, nativeImage, globalShortcut } = require('electron');
const path = require('path');
const fs = require('fs');
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const { spawn, execFile } = require('child_process');

// ماژول‌های حرفه‌ای
const { PacServer, TrafficMonitor, LatencyBenchmark, SubscriptionScheduler, SecurityVault } = require('./pro-features');
const { TunManager, DnsLeakGuard, SplitProcessRouter, GeoDataUpdater } = require('./pro-network');
const {
  LanShareInfo,
  UsageProjector,
  YamlHealthChecker,
  ModePresets,
  HostsOverrideManager,
  WifiProfileDetector,
  LogAnalyzer,
  AutoDisconnectTimer,
  ClipboardDetector
} = require('./pro-utils');
const {
  FavoritesAndNotes,
  SpeedTestRunner,
  ProxyPortScanner,
  SubUserInfoParser,
  ConfigTemplateGenerator,
  SessionHistoryStore,
  AutoReconnectBackoff,
  WindowsFirewallHelper,
  UrlSchemeHandler,
  SystemInfoReporter
} = require('./pro-extras');

const MIXED_PORT = 7890;
const CONTROLLER_PORT = 9090;
const PAC_PORT = 7892;
const DEFAULT_CLOUD_URL = 'https://ali-vpn-sync-server.onrender.com';
const DEFAULT_USER_ID = 'ali';
const APP_NAME = 'vpn';
const GLOBAL_HOTKEY = 'CommandOrControl+Alt+V';

let mainWindow = null;
let tray = null;
let mihomoProc = null;
let statsTimer = null;
let watchdogTimer = null;
let watchdogFails = 0;

let runtime = {
  connected: false,
  connecting: false,
  statusText: 'آفلاین',
  lastError: '',
  activeProfileName: '',
  controllerSecret: '',
  downSpeed: 0,
  upSpeed: 0,
  downTotal: 0,
  upTotal: 0,
  connectedSince: 0,
  mode: 'rule',
  hotkey: GLOBAL_HOTKEY,
  logs: []
};

const userDir = () => app.getPath('userData');
const profilesDir = () => {
  const d = path.join(userDir(), 'profiles');
  if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true });
  return d;
};
const mihomoWorkDir = () => {
  const d = path.join(userDir(), 'mihomo');
  if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true });
  return d;
};
const storeFile = () => path.join(userDir(), 'ali-vpn-store.json');

function defaultStore() {
  return {
    activeProfileId: '',
    profiles: [],
    settings: {
      language: 'fa',
      themeMode: 'amoled',
      accent: '#22d3ee',
      allowLan: false,
      ipv6: false,
      dnsMode: 'doh',
      primaryDns: 'https://1.1.1.1/dns-query',
      fallbackDns: '8.8.8.8',
      fakeIp: true,
      systemProxy: true,
      tunEnabled: false,
      tunStack: 'mixed',
      autoStart: false,
      smartFailover: true,
      quotaEnabled: false,
      quotaDailyMb: 2048,
      quotaAutoDisconnect: false
    },
    cloudSync: {
      serverUrl: DEFAULT_CLOUD_URL,
      userId: DEFAULT_USER_ID,
      apiKey: '',
      lastSyncAt: 0
    },
    rules: [],
    processRules: [],
    hostsEntries: [],
    serverMeta: { favorites: [], notes: {}, tags: {} },
    sessions: [],
    dailyTraffic: {},
    timestamps: {
      coreUpdatedAt: 0,
      uiUpdatedAt: 0,
      activeProfileUpdatedAt: 0
    }
  };
}

function loadStore() {
  try {
    if (!fs.existsSync(storeFile())) return defaultStore();
    const raw = JSON.parse(fs.readFileSync(storeFile(), 'utf8'));
    const def = defaultStore();
    return {
      ...def,
      ...raw,
      settings: { ...def.settings, ...(raw.settings || {}) },
      cloudSync: { ...def.cloudSync, ...(raw.cloudSync || {}) },
      serverMeta: { ...def.serverMeta, ...(raw.serverMeta || {}) },
      timestamps: { ...def.timestamps, ...(raw.timestamps || {}) }
    };
  } catch {
    return defaultStore();
  }
}

function saveStore(store) {
  fs.writeFileSync(storeFile(), JSON.stringify(store, null, 2), 'utf8');
}

function addLog(line) {
  const ts = new Date().toISOString().slice(11, 19);
  runtime.logs.push(`[${ts}] ${String(line).trim()}`);
  if (runtime.logs.length > 250) runtime.logs.shift();
}

function emitState() {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('vpn:state', {
      connected: runtime.connected,
      connecting: runtime.connecting,
      statusText: runtime.statusText,
      lastError: runtime.lastError,
      activeProfileName: runtime.activeProfileName,
      downSpeed: runtime.downSpeed,
      upSpeed: runtime.upSpeed,
      downTotal: runtime.downTotal,
      upTotal: runtime.upTotal,
      connectedSince: runtime.connectedSince,
      mode: runtime.mode,
      hotkey: runtime.hotkey
    });
  }
  updateTrayMenu();
}

// ---------- نمونه‌سازی از ماژول‌های Pro ----------
const pacServer = new PacServer({ proxyPort: MIXED_PORT, pacPort: PAC_PORT });
const trafficMonitor = new TrafficMonitor(mihomoApi);
const benchmark = new LatencyBenchmark(mihomoApi);
const tunManager = new TunManager(mihomoWorkDir());
const geoUpdater = new GeoDataUpdater(mihomoWorkDir());
const sleepTimer = new AutoDisconnectTimer(() => {
  addLog('[SleepTimer] Auto-disconnect triggered');
  stopVpn('اتصال توسط تایمر قطع شد.');
});
const reconnectBackoff = new AutoReconnectBackoff();
let favMeta = new FavoritesAndNotes();
let sessionStore = new SessionHistoryStore();
const subScheduler = new SubscriptionScheduler({
  onLog: addLog,
  onUpdateProfile: async (p) => {
    const res = await fetch(p.url, { headers: { 'User-Agent': 'clash.meta mihomo' } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const newBody = normalizeToYaml(await res.text());
    if (!/proxies\s*:/i.test(newBody)) return null;
    const f = path.join(profilesDir(), `${p.id}.yaml`);
    const oldBody = fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '';
    const diff = SubscriptionScheduler.computeNodeDiff(oldBody, newBody);
    fs.writeFileSync(f, newBody, 'utf8');
    const store = loadStore();
    const target = store.profiles.find((x) => x.id === p.id);
    if (target) {
      target.nodeCount = countYamlProxies(newBody);
      target.updatedAt = Date.now();
      saveStore(store);
    }
    return diff;
  }
});

// ---------- تنظیم System Proxy ویندوز ----------
function setWindowsSystemProxy(enable) {
  if (process.platform !== 'win32') return;
  const key = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
  if (enable) {
    execFile('reg', ['add', key, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '1', '/f'], () => {});
    execFile('reg', ['add', key, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', `127.0.0.1:${MIXED_PORT}`, '/f'], () => {});
    execFile('reg', ['add', key, '/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', 'localhost;127.*;10.*;172.16.*;192.168.*;<local>', '/f'], () => {});
  } else {
    execFile('reg', ['add', key, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '0', '/f'], () => {});
  }
}

// ---------- Mihomo API ----------
function mihomoApi(method, apiPath, bodyObj = null, timeoutMs = 4500) {
  return new Promise((resolve) => {
    const payload = bodyObj ? JSON.stringify(bodyObj) : null;
    const headers = {};
    if (runtime.controllerSecret) headers.Authorization = `Bearer ${runtime.controllerSecret}`;
    if (payload) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = http.request({
      hostname: '127.0.0.1',
      port: CONTROLLER_PORT,
      path: apiPath,
      method,
      headers,
      timeout: timeoutMs
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode || 0, body: data }));
    });
    req.on('error', (err) => resolve({ status: 0, body: err.message }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: 'timeout' }); });
    if (payload) req.write(payload);
    req.end();
  });
}

// ---------- تبدیل URI به Clash YAML ----------
function decodeB64(input) {
  try {
    let s = input.trim().replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return Buffer.from(s, 'base64').toString('utf8');
  } catch {
    return null;
  }
}

function parseProxyUrisToYaml(rawInput) {
  let lines = rawInput.trim().split(/\r?\n/).map((l) => l.trim()).filter((l) => l.includes('://'));
  if (!lines.length) {
    const dec = decodeB64(rawInput);
    if (dec) lines = dec.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.includes('://'));
  }
  if (!lines.length) return null;

  const esc = (v) => String(v || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').trim();
  const blocks = [];
  const names = [];
  let idx = 1;

  for (const line of lines) {
    try {
      if (line.toLowerCase().startsWith('vless://')) {
        const u = new URL(line);
        const name = decodeURIComponent((u.hash || '').slice(1)) || `VLESS-${idx++}`;
        const unique = names.includes(name) ? `${name} #${idx}` : name;
        const p = u.searchParams;
        const tls = ['tls', 'reality'].includes(p.get('security'));
        const netType = (p.get('type') || 'tcp').toLowerCase();
        const sni = p.get('sni') || u.hostname;
        let b = `  - name: "${esc(unique)}"\n    type: vless\n    server: ${u.hostname}\n    port: ${u.port || 443}\n    uuid: "${u.username}"\n    udp: true\n    network: ${netType}\n    tls: ${tls}\n`;
        if (tls) b += `    servername: "${esc(sni)}"\n    skip-cert-verify: ${p.get('allowInsecure') === '1'}\n`;
        if (p.get('fp')) b += `    client-fingerprint: ${p.get('fp')}\n`;
        if (p.get('flow')) b += `    flow: ${p.get('flow')}\n`;
        if (p.get('security') === 'reality' && p.get('pbk')) {
          b += `    reality-opts:\n      public-key: "${esc(p.get('pbk'))}"\n`;
          if (p.get('sid')) b += `      short-id: "${esc(p.get('sid'))}"\n`;
        }
        if (netType === 'ws') {
          b += `    ws-opts:\n      path: "${esc(p.get('path') || '/')}"\n`;
          if (p.get('host')) b += `      headers:\n        Host: "${esc(p.get('host'))}"\n`;
        } else if (netType === 'grpc' && p.get('serviceName')) {
          b += `    grpc-opts:\n      grpc-service-name: "${esc(p.get('serviceName'))}"\n`;
        }
        names.push(unique);
        blocks.push(b.trimEnd());
      } else if (line.toLowerCase().startsWith('vmess://')) {
        const j = JSON.parse(decodeB64(line.slice(8)) || '{}');
        if (!j.add || !j.id) continue;
        const name = String(j.ps || `VMess-${idx++}`).trim();
        const unique = names.includes(name) ? `${name} #${idx}` : name;
        const netType = String(j.net || 'tcp').toLowerCase();
        const tls = String(j.tls || '').toLowerCase() === 'tls';
        let b = `  - name: "${esc(unique)}"\n    type: vmess\n    server: ${j.add}\n    port: ${j.port || 443}\n    uuid: "${j.id}"\n    alterId: ${Number(j.aid || 0)}\n    cipher: auto\n    udp: true\n    network: ${netType}\n    tls: ${tls}\n`;
        if (tls) b += `    servername: "${esc(j.sni || j.host || j.add)}"\n`;
        if (netType === 'ws') {
          b += `    ws-opts:\n      path: "${esc(j.path || '/')}"\n`;
          if (j.host) b += `      headers:\n        Host: "${esc(j.host)}"\n`;
        }
        names.push(unique);
        blocks.push(b.trimEnd());
      } else if (line.toLowerCase().startsWith('trojan://')) {
        const u = new URL(line);
        const name = decodeURIComponent((u.hash || '').slice(1)) || `Trojan-${idx++}`;
        const unique = names.includes(name) ? `${name} #${idx}` : name;
        const p = u.searchParams;
        const b = `  - name: "${esc(unique)}"\n    type: trojan\n    server: ${u.hostname}\n    port: ${u.port || 443}\n    password: "${esc(decodeURIComponent(u.username))}"\n    udp: true\n    sni: "${esc(p.get('sni') || u.hostname)}"\n    skip-cert-verify: ${p.get('allowInsecure') === '1'}`;
        names.push(unique);
        blocks.push(b);
      } else if (line.toLowerCase().startsWith('ss://')) {
        const rest = line.slice(5);
        const [main, hashPart] = rest.split('#');
        const cleanMain = main.split('?')[0];
        let method, password, host, port;
        if (cleanMain.includes('@')) {
          const [up, sp] = cleanMain.split('@');
          const decU = decodeB64(up) || up;
          [method, password] = decU.split(':');
          const lc = sp.lastIndexOf(':');
          host = sp.slice(0, lc); port = sp.slice(lc + 1);
        } else {
          const dec = decodeB64(cleanMain);
          if (!dec || !dec.includes('@')) continue;
          const [up, sp] = dec.split('@');
          [method, password] = up.split(':');
          const lc = sp.lastIndexOf(':');
          host = sp.slice(0, lc); port = sp.slice(lc + 1);
        }
        const name = decodeURIComponent(hashPart || '') || `SS-${idx++}`;
        const unique = names.includes(name) ? `${name} #${idx}` : name;
        blocks.push(`  - name: "${esc(unique)}"\n    type: ss\n    server: ${host}\n    port: ${port}\n    cipher: "${esc(method)}"\n    password: "${esc(password)}"\n    udp: true`);
        names.push(unique);
      }
    } catch {}
  }

  if (!blocks.length) return null;
  return [
    'mode: rule',
    'proxies:',
    ...blocks,
    '',
    'proxy-groups:',
    '  - name: PROXY',
    '    type: select',
    '    proxies:',
    ...names.map((n) => `      - "${esc(n)}"`),
    '      - DIRECT',
    '',
    'rules:',
    '  - MATCH,PROXY',
    ''
  ].join('\n');
}

function normalizeToYaml(raw) {
  const t = String(raw || '').trim();
  if (/proxies\s*:/i.test(t)) return t;
  const uriYaml = parseProxyUrisToYaml(t);
  if (uriYaml) return uriYaml;
  const dec = decodeB64(t);
  if (dec) {
    if (/proxies\s*:/i.test(dec)) return dec;
    const decUri = parseProxyUrisToYaml(dec);
    if (decUri) return decUri;
  }
  return t;
}

function countYamlProxies(yaml) {
  let inProxies = false;
  let count = 0;
  for (const line of String(yaml || '').split(/\r?\n/)) {
    const isTop = line.length > 0 && !/^\s/.test(line) && !line.trim().startsWith('#');
    if (isTop) inProxies = line.trim().toLowerCase().startsWith('proxies:');
    else if (inProxies && /^\s*-\s*\{?\s*name\s*:/.test(line)) count++;
  }
  return count;
}

function buildFinalConfig(rawYaml, store, secret) {
  const s = store.settings;
  const skip = new Set([
    'port', 'socks-port', 'redir-port', 'tproxy-port', 'mixed-port',
    'allow-lan', 'bind-address', 'external-controller', 'secret',
    'tun', 'dns', 'ipv6', 'log-level', 'profile', 'hosts'
  ]);
  const bindAddr = s.allowLan ? '0.0.0.0' : '127.0.0.1';
  const resolver = s.dnsMode === 'system'
    ? (s.fallbackDns || '8.8.8.8')
    : (s.primaryDns || (s.dnsMode === 'dot' ? 'tls://1.1.1.1:853' : 'https://1.1.1.1/dns-query'));

  const dnsBlock = DnsLeakGuard.buildHardenedDnsYaml({
    ipv6: s.ipv6,
    fakeIp: s.fakeIp,
    remoteDns: resolver,
    fallbackDns: s.dnsMode === 'dot' ? 'tls://dns.google:853' : 'https://dns.google/dns-query',
    bootstrapDns: [s.fallbackDns || '8.8.8.8', '1.1.1.1'],
    bypassIranDomains: true
  });

  const header = [
    `mixed-port: ${MIXED_PORT}`,
    `allow-lan: ${Boolean(s.allowLan)}`,
    `bind-address: ${bindAddr}`,
    `ipv6: ${Boolean(s.ipv6)}`,
    `mode: ${runtime.mode || 'rule'}`,
    'log-level: info',
    `external-controller: 127.0.0.1:${CONTROLLER_PORT}`,
    `secret: "${secret}"`,
    'profile:',
    '  store-selected: true',
    '  store-fake-ip: false',
    dnsBlock,
    ''
  ].join('\n');

  const outLines = [];
  let skipping = false;
  for (const line of rawYaml.replace(/\r\n/g, '\n').split('\n')) {
    const isTop = line.length > 0 && !/^\s/.test(line) && !line.trim().startsWith('#');
    if (isTop && line.includes(':')) {
      const k = line.slice(0, line.indexOf(':')).trim().toLowerCase();
      skipping = skip.has(k);
    }
    if (!skipping) outLines.push(line);
  }

  let merged = `${header}\n${outLines.join('\n').trim()}\n`;

  merged = tunManager.injectTunConfig(merged, {
    enable: Boolean(s.tunEnabled),
    stack: s.tunStack || 'mixed'
  });

  merged = HostsOverrideManager.injectIntoYaml(merged, store.hostsEntries || []);
  merged = SplitProcessRouter.injectProcessRules(merged, store.processRules || []);

  const activeRules = (store.rules || []).filter((r) => r.enabled !== false && r.pattern);
  if (activeRules.length > 0) {
    const linesToInject = activeRules.map((r) => {
      const extra = r.matchType === 'IP-CIDR' ? ',no-resolve' : '';
      return `  - ${r.matchType},${r.pattern},${r.action}${extra}`;
    }).join('\n');
    if (/^rules\s*:/m.test(merged)) merged = merged.replace(/^rules\s*:/m, `rules:\n${linesToInject}`);
    else merged += `\nrules:\n${linesToInject}\n  - MATCH,PROXY\n`;
  }

  return merged;
}

function findMihomoBinary() {
  const candidates = [
    path.join(process.resourcesPath || '', 'bin', 'mihomo.exe'),
    path.join(__dirname, '..', 'resources', 'mihomo.exe'),
    path.join(userDir(), 'mihomo.exe')
  ];
  return candidates.find((p) => p && fs.existsSync(p)) || null;
}

function addDailyTraffic(deltaDown, deltaUp) {
  if (deltaDown <= 0 && deltaUp <= 0) return;
  const store = loadStore();
  const key = new Date().toISOString().slice(0, 10);
  const cur = store.dailyTraffic[key] || { down: 0, up: 0 };
  cur.down += deltaDown;
  cur.up += deltaUp;
  store.dailyTraffic[key] = cur;
  const keys = Object.keys(store.dailyTraffic).sort();
  if (keys.length > 30) {
    for (const k of keys.slice(0, keys.length - 30)) delete store.dailyTraffic[k];
  }
  saveStore(store);
}

async function startVpn() {
  const store = loadStore();
  const profile = store.profiles.find((p) => p.id === store.activeProfileId);
  if (!profile) return { ok: false, error: 'ابتدا یک اشتراک یا کانفیگ اضافه کنید.' };
  const yamlPath = path.join(profilesDir(), `${profile.id}.yaml`);
  if (!fs.existsSync(yamlPath)) return { ok: false, error: 'فایل پروفایل پیدا نشد.' };

  const binPath = findMihomoBinary();
  if (!binPath) return { ok: false, error: 'فایل mihomo.exe در پوشه resources پیدا نشد.' };

  stopVpn();
  reconnectBackoff.reset();
  trafficMonitor.reset();
  runtime.connecting = true;
  runtime.lastError = '';
  runtime.statusText = 'در حال اتصال...';
  runtime.activeProfileName = profile.name;
  emitState();

  try {
    const secret = crypto.randomBytes(8).toString('hex');
    runtime.controllerSecret = secret;
    const rawYaml = fs.readFileSync(yamlPath, 'utf8');
    const finalYaml = buildFinalConfig(rawYaml, store, secret);
    const cfgPath = path.join(mihomoWorkDir(), 'config.yaml');
    fs.writeFileSync(cfgPath, finalYaml, 'utf8');

    addLog(`Starting Mihomo: ${binPath}`);
    mihomoProc = spawn(binPath, ['-d', mihomoWorkDir(), '-f', cfgPath], { windowsHide: true });
    mihomoProc.stdout.on('data', (d) => addLog(`[Mihomo] ${d.toString()}`));
    mihomoProc.stderr.on('data', (d) => addLog(`[Mihomo ERR] ${d.toString()}`));
    mihomoProc.on('exit', (code) => {
      addLog(`Mihomo exited with code ${code}`);
      if (runtime.connected) stopVpn('هسته Mihomo متوقف شد.');
    });

    let ready = false;
    for (let i = 0; i < 35; i++) {
      const r = await mihomoApi('GET', '/version', null, 800);
      if (r.status >= 200 && r.status < 300) { ready = true; break; }
      await new Promise((res) => setTimeout(res, 250));
    }
    if (!ready) throw new Error('هسته Mihomo آماده نشد.');

    if (store.settings.systemProxy) setWindowsSystemProxy(true);

    runtime.connecting = false;
    runtime.connected = true;
    runtime.statusText = 'متصل';
    runtime.connectedSince = Date.now();
    runtime.downSpeed = 0; runtime.upSpeed = 0;
    runtime.downTotal = 0; runtime.upTotal = 0;
    sessionStore.startSession({ profileName: profile.name });
    emitState();

    startStatsAndWatchdog();
    return { ok: true };
  } catch (err) {
    stopVpn(err.message);
    return { ok: false, error: err.message };
  }
}

function stopVpn(errMsg = '') {
  if (statsTimer) { clearInterval(statsTimer); statsTimer = null; }
  if (watchdogTimer) { clearInterval(watchdogTimer); watchdogTimer = null; }
  sleepTimer.cancel();
  setWindowsSystemProxy(false);
  if (mihomoProc) {
    try { mihomoProc.kill(); } catch {}
    mihomoProc = null;
  }
  const ended = sessionStore.endSession();
  if (ended) {
    const store = loadStore();
    store.sessions = sessionStore.getSummary().sessions;
    saveStore(store);
  }
  runtime.connected = false;
  runtime.connecting = false;
  runtime.downSpeed = 0; runtime.upSpeed = 0;
  runtime.connectedSince = 0;
  runtime.lastError = errMsg;
  runtime.statusText = errMsg ? 'خطا' : 'آفلاین';
  emitState();
}

function startStatsAndWatchdog() {
  let prevDown = 0;
  let prevUp = 0;
  let prevTs = Date.now();
  watchdogFails = 0;

  statsTimer = setInterval(async () => {
    if (!runtime.connected) return;
    const r = await mihomoApi('GET', '/connections', null, 2000);
    if (r.status >= 200 && r.status < 300 && r.body.startsWith('{')) {
      try {
        const j = JSON.parse(r.body);
        const curDown = Number(j.downloadTotal || prevDown);
        const curUp = Number(j.uploadTotal || prevUp);
        const now = Date.now();
        const dt = Math.max(0.2, (now - prevTs) / 1000);
        const dDown = Math.max(0, curDown - prevDown);
        const dUp = Math.max(0, curUp - prevUp);
        if (prevDown > 0 || prevUp > 0) {
          runtime.downSpeed = Math.round(dDown / dt);
          runtime.upSpeed = Math.round(dUp / dt);
          addDailyTraffic(dDown, dUp);
        }
        runtime.downTotal = curDown; runtime.upTotal = curUp;
        prevDown = curDown; prevUp = curUp; prevTs = now;
        emitState();

        const store = loadStore();
        if (store.settings.quotaEnabled && store.settings.quotaAutoDisconnect) {
          const todayKey = new Date().toISOString().slice(0, 10);
          const today = store.dailyTraffic[todayKey] || { down: 0, up: 0 };
          const limit = store.settings.quotaDailyMb * 1024 * 1024;
          if (today.down + today.up >= limit) stopVpn('سقف مصرف روزانه تکمیل شد.');
        }
      } catch {}
    }
  }, 1500);

  watchdogTimer = setInterval(async () => {
    if (!runtime.connected) return;
    const r = await mihomoApi('GET', '/version', null, 2500);
    if (r.status >= 200 && r.status < 300) {
      watchdogFails = 0;
    } else if (++watchdogFails >= 3) {
      watchdogFails = 0;
      const store = loadStore();
      if (store.settings.smartFailover && (await tryFailover())) return;
      stopVpn('ارتباط با هسته قطع شد.');
    }
  }, 15000);
}

async function tryFailover() {
  const r = await mihomoApi('GET', '/proxies', null, 3000);
  if (r.status < 200 || r.status >= 300) return false;
  try {
    const proxies = JSON.parse(r.body).proxies || {};
    const grp = proxies.PROXY;
    if (!grp || !Array.isArray(grp.all)) return false;
    let best = null; let bestDelay = Infinity;
    for (const name of grp.all) {
      if (name === grp.now || ['DIRECT', 'REJECT'].includes(name)) continue;
      const hist = proxies[name]?.history || [];
      const d = hist.length ? Number(hist[hist.length - 1].delay || 0) : 0;
      if (d > 0 && d < bestDelay) { best = name; bestDelay = d; }
    }
    if (!best) return false;
    const put = await mihomoApi('PUT', '/proxies/PROXY', { name: best }, 3000);
    if (put.status >= 200 && put.status < 300) {
      addLog(`[Failover] Switched to ${best} (${bestDelay}ms)`);
      return true;
    }
  } catch {}
  return false;
}

async function autoSelectBestServer() {
  if (!runtime.connected) return { ok: false, error: 'ابتدا VPN را متصل کنید.' };
  const r = await mihomoApi('GET', '/proxies', null, 4000);
  if (r.status < 200 || r.status >= 300) return { ok: false, error: 'دریافت لیست سرورها ناموفق بود.' };
  const grp = JSON.parse(r.body).proxies?.PROXY;
  if (!grp?.all?.length) return { ok: false, error: 'گروه PROXY پیدا نشد.' };
  const nodes = grp.all.filter((n) => !['DIRECT', 'REJECT'].includes(n));
  if (!nodes.length) return { ok: false, error: 'سروری برای تست وجود ندارد.' };
  const bench = await benchmark.runBenchmark(nodes, { rounds: 2, concurrency: 6 });
  if (!bench.best) return { ok: false, error: 'هیچ سرور سالمی پاسخ نداد.', bench };
  const put = await mihomoApi('PUT', '/proxies/PROXY', { name: bench.best.name }, 3500);
  if (put.status < 200 || put.status >= 300) return { ok: false, error: 'تغییر سرور ناموفق بود.' };
  addLog(`[AutoBest] Selected ${bench.best.name} (${bench.best.avgMs}ms, score ${bench.best.score})`);
  return { ok: true, selected: bench.best, healthy: bench.healthy, total: bench.total };
}

// ---------- Cloud Sync ----------
function normalizeUrl(raw) {
  const t = String(raw || '').trim().replace(/\/+$/, '');
  if (!t) return DEFAULT_CLOUD_URL;
  return /^https?:\/\//i.test(t) ? t : `https://${t}`;
}

function buildSyncHeaders(cfg) {
  const userId = (cfg.userId || DEFAULT_USER_ID).trim() || DEFAULT_USER_ID;
  const h = {
    'Content-Type': 'application/json; charset=UTF-8',
    Accept: 'application/json',
    'X-App-Name': `ali-${APP_NAME}`,
    'X-User-Id': userId
  };
  if (cfg.apiKey && cfg.apiKey.trim()) h.Authorization = `Bearer ${cfg.apiKey.trim()}`;
  return h;
}

async function cloudPush(cfgInput) {
  const store = loadStore();
  const cfg = { ...store.cloudSync, ...(cfgInput || {}) };
  const userId = (cfg.userId || DEFAULT_USER_ID).trim() || DEFAULT_USER_ID;
  const now = Date.now();
  const data = [];

  for (const p of store.profiles) {
    const payload = { ...p };
    if (p.sourceType === 'DIRECT_CONFIG') {
      const f = path.join(profilesDir(), `${p.id}.yaml`);
      if (fs.existsSync(f)) payload.yamlContent = fs.readFileSync(f, 'utf8');
    }
    data.push({ type: 'subscription', id: p.id, updatedAt: p.updatedAt || now, payload });
  }
  if (store.activeProfileId) {
    data.push({ type: 'active_profile', id: '__active_profile__', updatedAt: store.timestamps.activeProfileUpdatedAt || now, payload: { activeProfileId: store.activeProfileId } });
  }
  data.push({ type: 'core_settings', id: '__core_settings__', updatedAt: store.timestamps.coreUpdatedAt || now, payload: store.settings });
  data.push({ type: 'rules', id: '__rules__', updatedAt: now, payload: { rules: store.rules } });

  const url = `${normalizeUrl(cfg.serverUrl)}/api/v1/${APP_NAME}?userId=${encodeURIComponent(userId)}`;
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: buildSyncHeaders(cfg),
      body: JSON.stringify({ app: APP_NAME, userId, updatedAt: now, data })
    });
    if (!res.ok) return { ok: false, message: `HTTP ${res.status}: ${(await res.text()).slice(0, 120)}` };
    store.cloudSync = { ...cfg, serverUrl: normalizeUrl(cfg.serverUrl), userId, lastSyncAt: now };
    saveStore(store);
    return { ok: true, message: `آپلود انجام شد (${data.length} آیتم).`, cloudSync: store.cloudSync };
  } catch (err) {
    return { ok: false, message: `خطای شبکه: ${err.message}` };
  }
}

async function cloudPull(cfgInput) {
  const store = loadStore();
  const cfg = { ...store.cloudSync, ...(cfgInput || {}) };
  const userId = (cfg.userId || DEFAULT_USER_ID).trim() || DEFAULT_USER_ID;
  const url = `${normalizeUrl(cfg.serverUrl)}/api/v1/${APP_NAME}?userId=${encodeURIComponent(userId)}`;
  try {
    const res = await fetch(url, { method: 'GET', headers: buildSyncHeaders(cfg) });
    if (!res.ok) return { ok: false, message: `HTTP ${res.status}: ${(await res.text()).slice(0, 120)}` };
    const json = await res.json();
    const arr = Array.isArray(json[APP_NAME]) ? json[APP_NAME] : (Array.isArray(json.data) ? json.data : []);
    const byId = new Map(store.profiles.map((p) => [p.id, p]));
    let updated = 0;

    for (const item of arr) {
      const payload = item?.payload;
      if (!payload) continue;
      if (item.type === 'subscription') {
        const id = item.id || payload.id;
        if (!id) continue;
        const local = byId.get(id);
        const remoteTs = Number(item.updatedAt || payload.updatedAt || 0);
        if (!local || remoteTs >= Number(local.updatedAt || 0)) {
          const clean = { ...payload, id, updatedAt: remoteTs || Date.now() };
          if (clean.yamlContent) {
            fs.writeFileSync(path.join(profilesDir(), `${id}.yaml`), clean.yamlContent, 'utf8');
            delete clean.yamlContent;
          }
          byId.set(id, clean);
          updated++;
        }
      } else if (item.type === 'active_profile' && payload.activeProfileId) {
        if (item.updatedAt >= (store.timestamps.activeProfileUpdatedAt || 0)) {
          store.activeProfileId = payload.activeProfileId;
          store.timestamps.activeProfileUpdatedAt = item.updatedAt;
          updated++;
        }
      } else if (item.type === 'core_settings') {
        if (item.updatedAt >= (store.timestamps.coreUpdatedAt || 0)) {
          store.settings = { ...store.settings, ...payload };
          store.timestamps.coreUpdatedAt = item.updatedAt;
          updated++;
        }
      } else if (item.type === 'rules' && Array.isArray(payload.rules)) {
        store.rules = payload.rules;
        updated++;
      }
    }

    store.profiles = Array.from(byId.values());
    store.cloudSync = { ...cfg, serverUrl: normalizeUrl(cfg.serverUrl), userId, lastSyncAt: Date.now() };
    saveStore(store);
    return { ok: true, message: `دریافت و ادغام انجام شد (${updated} آیتم).`, store };
  } catch (err) {
    return { ok: false, message: `خطای شبکه: ${err.message}` };
  }
}

// ---------- Window & Tray ----------
function updateTrayMenu() {
  if (!tray) return;
  const menu = Menu.buildFromTemplate([
    { label: `Ali VPN (${runtime.connected ? 'متصل' : 'آفلاین'})`, enabled: false },
    { type: 'separator' },
    { label: runtime.connected ? 'قطع اتصال' : 'اتصال', click: () => { runtime.connected ? stopVpn() : startVpn(); } },
    { label: 'بهترین سرور خودکار', enabled: runtime.connected, click: () => { autoSelectBestServer(); } },
    { label: 'نمایش پنجره', click: () => { mainWindow?.show(); mainWindow?.focus(); } },
    { type: 'separator' },
    { label: 'خروج', click: () => { stopVpn(); pacServer.stop(); subScheduler.stop(); app.isQuitting = true; app.quit(); } }
  ]);
  tray.setContextMenu(menu);
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1120,
    height: 760,
    minWidth: 860,
    minHeight: 600,
    backgroundColor: '#000000',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });
  mainWindow.loadFile(path.join(__dirname, 'index.html'));
  mainWindow.on('close', (e) => {
    if (!app.isQuitting) { e.preventDefault(); mainWindow.hide(); }
  });
  tray = new Tray(nativeImage.createEmpty());
  tray.setToolTip('Ali VPN');
  tray.on('double-click', () => mainWindow?.show());
  updateTrayMenu();
}

// ---------- Core IPC ----------
ipcMain.handle('vpn:bootstrap', () => ({ store: loadStore(), runtime: { ...runtime, logs: undefined } }));
ipcMain.handle('vpn:saveSettings', (_e, next) => {
  const store = loadStore();
  store.settings = { ...store.settings, ...next };
  store.timestamps.coreUpdatedAt = Date.now();
  saveStore(store);
  app.setLoginItemSettings({ openAtLogin: Boolean(store.settings.autoStart) });
  return store;
});
ipcMain.handle('vpn:connect', () => startVpn());
ipcMain.handle('vpn:disconnect', () => { stopVpn(); return { ok: true }; });
ipcMain.handle('vpn:autoBest', () => autoSelectBestServer());
ipcMain.handle('vpn:setMode', async (_e, mode) => {
  runtime.mode = ['rule', 'global', 'direct'].includes(mode) ? mode : 'rule';
  if (!runtime.connected) return { ok: true, mode: runtime.mode };
  const r = await mihomoApi('PATCH', '/configs', { mode: runtime.mode }, 3500);
  emitState();
  return { ok: r.status >= 200 && r.status < 300, mode: runtime.mode };
});
ipcMain.handle('vpn:getProxies', async () => {
  if (!runtime.connected) return { ok: false, proxies: {} };
  const r = await mihomoApi('GET', '/proxies', null, 4000);
  if (r.status >= 200 && r.status < 300) {
    try { return { ok: true, proxies: JSON.parse(r.body).proxies || {} }; } catch {}
  }
  return { ok: false, proxies: {} };
});
ipcMain.handle('vpn:selectProxy', async (_e, { group, name }) => {
  const r = await mihomoApi('PUT', `/proxies/${encodeURIComponent(group || 'PROXY')}`, { name }, 4000);
  return { ok: r.status >= 200 && r.status < 300 };
});
ipcMain.handle('vpn:testPing', async (_e, name) => ({ delay: await benchmark.pingOnce(name) }));
ipcMain.handle('vpn:fetchIp', async () => {
  try {
    const res = await fetch('https://ipwho.is/', { signal: AbortSignal.timeout(7000) });
    const j = await res.json();
    return { ok: true, ip: j.ip || '', country: j.country || '', countryCode: j.country_code || '', city: j.city || '', isp: j.connection?.isp || '' };
  } catch (e) { return { ok: false, error: e.message }; }
});
ipcMain.handle('vpn:addSubUrl', async (_e, { name, url }) => {
  try {
    const res = await fetch(url, { headers: { 'User-Agent': 'clash.meta mihomo' } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = normalizeToYaml(await res.text());
    const health = YamlHealthChecker.validate(body);
    if (!health.ok) throw new Error(health.issues[0]?.message || 'محتوای لینک معتبر نیست.');
    const userInfo = SubUserInfoParser.parse(res.headers.get('subscription-userinfo') || '');
    const id = crypto.randomUUID().slice(0, 8);
    fs.writeFileSync(path.join(profilesDir(), `${id}.yaml`), body, 'utf8');
    const store = loadStore();
    store.profiles.push({
      id,
      name: (name || '').trim() || new URL(url).hostname,
      url,
      sourceType: 'URL',
      nodeCount: health.nodeCount,
      userInfo,
      updatedAt: Date.now()
    });
    store.activeProfileId = id;
    store.timestamps.activeProfileUpdatedAt = Date.now();
    saveStore(store);
    return { ok: true, store };
  } catch (err) { return { ok: false, error: err.message }; }
});
ipcMain.handle('vpn:importDirect', (_e, { name, rawConfig }) => {
  const yaml = normalizeToYaml(rawConfig);
  const health = YamlHealthChecker.validate(yaml);
  if (!health.ok) return { ok: false, error: health.issues[0]?.message || 'فرمت کانفیگ معتبر نیست.' };
  const id = crypto.randomUUID().slice(0, 8);
  fs.writeFileSync(path.join(profilesDir(), `${id}.yaml`), yaml, 'utf8');
  const store = loadStore();
  store.profiles.push({
    id, name: (name || '').trim() || 'Direct Config', url: String(rawConfig).slice(0, 300),
    sourceType: 'DIRECT_CONFIG', nodeCount: health.nodeCount, updatedAt: Date.now()
  });
  store.activeProfileId = id;
  store.timestamps.activeProfileUpdatedAt = Date.now();
  saveStore(store);
  return { ok: true, store };
});
ipcMain.handle('vpn:selectProfile', (_e, id) => {
  const store = loadStore();
  store.activeProfileId = id;
  store.timestamps.activeProfileUpdatedAt = Date.now();
  saveStore(store);
  return store;
});
ipcMain.handle('vpn:deleteProfile', (_e, id) => {
  const store = loadStore();
  store.profiles = store.profiles.filter((p) => p.id !== id);
  try { fs.unlinkSync(path.join(profilesDir(), `${id}.yaml`)); } catch {}
  if (store.activeProfileId === id) store.activeProfileId = store.profiles[0]?.id || '';
  saveStore(store);
  return store;
});
ipcMain.handle('vpn:saveRules', (_e, rules) => {
  const store = loadStore();
  store.rules = Array.isArray(rules) ? rules : [];
  saveStore(store);
  return store;
});
ipcMain.handle('vpn:runDiagnostics', async () => {
  const tcpCheck = (label, port) => new Promise((resolve) => {
    const start = Date.now();
    const sock = net.connect({ host: '127.0.0.1', port, timeout: 2000 }, () => {
      sock.destroy(); resolve({ name: label, ok: true, detail: `OPEN (${Date.now() - start}ms)` });
    });
    sock.on('error', (e) => resolve({ name: label, ok: false, detail: e.message }));
    sock.on('timeout', () => { sock.destroy(); resolve({ name: label, ok: false, detail: 'TIMEOUT' }); });
  });
  const dnsCheck = async () => DnsLeakGuard.testDomainResolution('www.gstatic.com')
    .then((r) => ({ name: `DNS (${r.domain})`, ok: r.ok, detail: r.ok ? `${r.addresses[0]} (${r.latencyMs}ms)` : r.error }));
  return [
    await tcpCheck(`Local Proxy (${MIXED_PORT})`, MIXED_PORT),
    await tcpCheck(`Mihomo Controller (${CONTROLLER_PORT})`, CONTROLLER_PORT),
    await dnsCheck()
  ];
});
ipcMain.handle('vpn:getLogs', () => runtime.logs.join('\n'));
ipcMain.handle('vpn:clearLogs', () => { runtime.logs = []; return true; });
ipcMain.handle('vpn:exportBackup', () => {
  const store = loadStore();
  const yamls = {};
  for (const p of store.profiles) {
    const f = path.join(profilesDir(), `${p.id}.yaml`);
    if (fs.existsSync(f)) yamls[p.id] = fs.readFileSync(f, 'utf8');
  }
  return JSON.stringify({ backupVersion: 1, store, yamls }, null, 2);
});
ipcMain.handle('vpn:importBackup', (_e, jsonStr) => {
  try {
    const parsed = JSON.parse(jsonStr);
    if (!parsed.store) throw new Error('ساختار بکاپ نامعتبر است.');
    saveStore(parsed.store);
    for (const [id, content] of Object.entries(parsed.yamls || {})) {
      fs.writeFileSync(path.join(profilesDir(), `${id}.yaml`), String(content), 'utf8');
    }
    return { ok: true, store: loadStore() };
  } catch (err) { return { ok: false, error: err.message }; }
});
ipcMain.handle('vpn:saveCloudConfig', (_e, cfg) => {
  const store = loadStore();
  store.cloudSync = { ...store.cloudSync, ...cfg, serverUrl: normalizeUrl(cfg.serverUrl) };
  saveStore(store);
  return store.cloudSync;
});
ipcMain.handle('vpn:cloudPush', (_e, cfg) => cloudPush(cfg));
ipcMain.handle('vpn:cloudPull', (_e, cfg) => cloudPull(cfg));

// ---------- Pro Modules IPC ----------
ipcMain.handle('pro:pacStart', () => pacServer.start());
ipcMain.handle('pro:pacStop', () => { pacServer.stop(); return { ok: true }; });
ipcMain.handle('pro:pacStatus', () => ({ running: Boolean(pacServer.server), url: pacServer.getUrl() }));
ipcMain.handle('pro:trafficSnapshot', () => trafficMonitor.snapshot());
ipcMain.handle('pro:closeConn', (_e, id) => trafficMonitor.closeConnection(id));
ipcMain.handle('pro:closeAllConns', () => trafficMonitor.closeAllConnections());
ipcMain.handle('pro:benchmark', async (_e, opts) => {
  const r = await mihomoApi('GET', '/proxies', null, 4000);
  if (r.status < 200 || r.status >= 300) return { ok: false, error: 'ابتدا VPN را متصل کنید.' };
  const grp = JSON.parse(r.body).proxies?.PROXY;
  if (!grp?.all) return { ok: false, error: 'گروه PROXY پیدا نشد.' };
  const nodes = grp.all.filter((n) => !['DIRECT', 'REJECT'].includes(n));
  return { ok: true, ...(await benchmark.runBenchmark(nodes, opts || {})) };
});
ipcMain.handle('pro:encryptBackup', (_e, password) => {
  const store = loadStore();
  const yamls = {};
  for (const p of store.profiles) {
    const f = path.join(profilesDir(), `${p.id}.yaml`);
    if (fs.existsSync(f)) yamls[p.id] = fs.readFileSync(f, 'utf8');
  }
  return SecurityVault.encryptBackup(JSON.stringify({ backupVersion: 1, store, yamls }), password);
});
ipcMain.handle('pro:decryptBackup', (_e, { vaultJson, password }) => {
  try {
    const plain = SecurityVault.decryptBackup(vaultJson, password);
    const parsed = JSON.parse(plain);
    saveStore(parsed.store);
    for (const [id, content] of Object.entries(parsed.yamls || {})) {
      fs.writeFileSync(path.join(profilesDir(), `${id}.yaml`), String(content), 'utf8');
    }
    return { ok: true, store: loadStore() };
  } catch (err) { return { ok: false, error: err.message }; }
});
ipcMain.handle('pro:securityAudit', () => SecurityVault.runSecurityAudit(loadStore().settings));
ipcMain.handle('pro:tunStatus', async () => ({
  admin: await tunManager.isWindowsAdmin(),
  wintun: tunManager.checkWintunExists()
}));
ipcMain.handle('pro:dnsCheck', async () => ({
  systemDns: await DnsLeakGuard.getSystemDnsServers(),
  test: await DnsLeakGuard.testDomainResolution('www.cloudflare.com')
}));
ipcMain.handle('pro:listProcesses', () => SplitProcessRouter.listRunningProcesses());
ipcMain.handle('pro:saveProcessRules', (_e, entries) => {
  const store = loadStore();
  store.processRules = Array.isArray(entries) ? entries : [];
  saveStore(store);
  return store;
});
ipcMain.handle('pro:geoStatus', () => geoUpdater.getLocalStatus());
ipcMain.handle('pro:geoUpdateAll', () => geoUpdater.updateAll());
ipcMain.handle('pro:lanEndpoints', () => LanShareInfo.getEndpoints(MIXED_PORT));
ipcMain.handle('pro:usageProjection', () => UsageProjector.analyze(loadStore().dailyTraffic));
ipcMain.handle('pro:validateYaml', (_e, yaml) => YamlHealthChecker.validate(yaml));
ipcMain.handle('pro:getPresets', () => ModePresets.list());
ipcMain.handle('pro:applyPreset', (_e, id) => {
  const preset = ModePresets.get(id);
  if (!preset) return { ok: false };
  const store = loadStore();
  store.settings = { ...store.settings, ...preset };
  if (preset.mode) runtime.mode = preset.mode;
  saveStore(store);
  emitState();
  return { ok: true, store };
});
ipcMain.handle('pro:saveHosts', (_e, entries) => {
  const store = loadStore();
  store.hostsEntries = Array.isArray(entries) ? entries : [];
  saveStore(store);
  return store;
});
ipcMain.handle('pro:wifiSsid', () => WifiProfileDetector.getCurrentSsid());
ipcMain.handle('pro:analyzeLogs', () => LogAnalyzer.analyze(runtime.logs.join('\n')));
ipcMain.handle('pro:sleepStart', (_e, mins) => sleepTimer.start(mins));
ipcMain.handle('pro:sleepCancel', () => { sleepTimer.cancel(); return sleepTimer.getStatus(); });
ipcMain.handle('pro:sleepStatus', () => sleepTimer.getStatus());
ipcMain.handle('pro:detectClipboard', (_e, raw) => ClipboardDetector.detect(raw));
ipcMain.handle('pro:toggleFav', (_e, id) => {
  const added = favMeta.toggleFavorite(id);
  const store = loadStore();
  store.serverMeta = favMeta.exportState();
  saveStore(store);
  return { added, serverMeta: store.serverMeta };
});
ipcMain.handle('pro:setNote', (_e, { id, note }) => {
  favMeta.setNote(id, note);
  const store = loadStore();
  store.serverMeta = favMeta.exportState();
  saveStore(store);
  return store.serverMeta;
});
ipcMain.handle('pro:speedTest', () => SpeedTestRunner.runDownloadTest({ proxyPort: MIXED_PORT }));
ipcMain.handle('pro:checkPorts', () => ProxyPortScanner.checkCorePorts([MIXED_PORT, CONTROLLER_PORT, PAC_PORT]));
ipcMain.handle('pro:template', (_e, mode) => ConfigTemplateGenerator.generate(mode));
ipcMain.handle('pro:sessions', () => sessionStore.getSummary());
ipcMain.handle('pro:firewallAllow', () => {
  const bin = findMihomoBinary();
  if (!bin) return { ok: false, error: 'mihomo.exe پیدا نشد.' };
  return WindowsFirewallHelper.addAllowRule(bin);
});
ipcMain.handle('pro:sysInfo', () => SystemInfoReporter.collect());

app.whenReady().then(() => {
  const store = loadStore();
  favMeta = new FavoritesAndNotes(store.serverMeta);
  sessionStore = new SessionHistoryStore(store.sessions);
  subScheduler.start(() => loadStore().profiles);
  createWindow();

  try {
    globalShortcut.register(GLOBAL_HOTKEY, () => {
      if (runtime.connected || runtime.connecting) stopVpn();
      else startVpn();
    });
    addLog(`[Hotkey] Registered ${GLOBAL_HOTKEY}`);
  } catch {}

  const deepLink = process.argv.find((a) => a.startsWith('alivpn://'));
  if (deepLink) {
    const parsed = UrlSchemeHandler.parse(deepLink);
    if (parsed.valid) addLog(`[DeepLink] ${parsed.action} ${parsed.url}`);
  }

  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
});

app.on('will-quit', () => {
  globalShortcut.unregisterAll();
});

app.on('before-quit', () => {
  app.isQuitting = true;
  stopVpn();
  pacServer.stop();
  subScheduler.stop();
});
