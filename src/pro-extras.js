/**
 * Ali VPN Desktop — 10 Extra Features Suite (All-in-One Module)
 * Zero external dependencies (pure Node.js built-ins).
 *
 * Includes:
 * 1. FavoritesAndNotes       — Pin/star servers, tags & short personal notes
 * 2. SpeedTestRunner         — Real HTTP download throughput test through local proxy
 * 3. ProxyPortScanner        — Check port availability & suggest free fallback ports
 * 4. SubUserInfoParser       — Parse Subscription-Userinfo headers into readable stats
 * 5. ConfigTemplateGenerator — Generate starter Clash YAML templates
 * 6. SessionHistoryStore     — Track VPN connection sessions (duration, profile, exit IP)
 * 7. AutoReconnectBackoff    — Exponential backoff retry helper for unstable networks
 * 8. WindowsFirewallHelper   — Build/apply Windows Firewall allow rules for mihomo.exe
 * 9. UrlSchemeHandler        — Parse & build alivpn:// deep links
 * 10. SystemInfoReporter     — Collect lightweight OS/hardware diagnostic info
 */

const os = require('os');
const net = require('net');
const http = require('http');
const { execFile } = require('child_process');

// ---------------------------------------------------------------------------
// 1. FavoritesAndNotes — Server stars, tags & notes
// ---------------------------------------------------------------------------
class FavoritesAndNotes {
  constructor(initialMeta = {}) {
    this.favorites = new Set(Array.isArray(initialMeta.favorites) ? initialMeta.favorites : []);
    this.notes = { ...(initialMeta.notes || {}) };
    this.tags = { ...(initialMeta.tags || {}) };
  }

  toggleFavorite(serverId) {
    const key = String(serverId || '').trim();
    if (!key) return false;
    if (this.favorites.has(key)) {
      this.favorites.delete(key);
      return false;
    }
    this.favorites.add(key);
    return true;
  }

  isFavorite(serverId) {
    return this.favorites.has(String(serverId || '').trim());
  }

  setNote(serverId, note) {
    const key = String(serverId || '').trim();
    if (!key) return;
    const clean = String(note || '').trim().slice(0, 140);
    if (!clean) delete this.notes[key];
    else this.notes[key] = clean;
  }

  setTag(serverId, tag) {
    const key = String(serverId || '').trim();
    if (!key) return;
    const clean = String(tag || '').trim().slice(0, 24);
    if (!clean) delete this.tags[key];
    else this.tags[key] = clean;
  }

  exportState() {
    return {
      favorites: Array.from(this.favorites),
      notes: { ...this.notes },
      tags: { ...this.tags }
    };
  }
}

// ---------------------------------------------------------------------------
// 2. SpeedTestRunner — Download throughput test via local HTTP proxy
// ---------------------------------------------------------------------------
const SpeedTestRunner = {
  runDownloadTest({
    proxyHost = '127.0.0.1',
    proxyPort = 7890,
    targetUrl = 'http://speed.cloudflare.com/__down?bytes=2000000',
    timeoutMs = 15000
  } = {}) {
    return new Promise((resolve) => {
      const start = Date.now();
      let bytes = 0;

      const req = http.request({
        host: proxyHost,
        port: proxyPort,
        path: targetUrl,
        method: 'GET',
        headers: { Host: new URL(targetUrl).host, 'User-Agent': 'AliVPN-SpeedTest/1.0' },
        timeout: timeoutMs
      }, (res) => {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          res.resume();
          return resolve({ ok: false, error: `HTTP ${res.statusCode}`, mbps: 0, bytes: 0, durationMs: Date.now() - start });
        }
        res.on('data', (chunk) => { bytes += chunk.length; });
        res.on('end', () => {
          const durationMs = Math.max(1, Date.now() - start);
          const mbps = Number(((bytes * 8) / (durationMs / 1000) / 1_000_000).toFixed(2));
          resolve({ ok: true, bytes, durationMs, mbps });
        });
      });

      req.on('error', (err) => {
        resolve({ ok: false, error: err.message, mbps: 0, bytes, durationMs: Date.now() - start });
      });
      req.on('timeout', () => {
        req.destroy();
        resolve({ ok: false, error: 'TIMEOUT', mbps: 0, bytes, durationMs: Date.now() - start });
      });
      req.end();
    });
  }
};

// ---------------------------------------------------------------------------
// 3. ProxyPortScanner — Detect occupied ports & suggest free ones
// ---------------------------------------------------------------------------
const ProxyPortScanner = {
  isPortFree(port, host = '127.0.0.1') {
    return new Promise((resolve) => {
      const srv = net.createServer();
      srv.once('error', () => resolve(false));
      srv.once('listening', () => {
        srv.close(() => resolve(true));
      });
      srv.listen(Number(port), host);
    });
  },

  async findNextFreePort(startPort = 7890, maxAttempts = 30) {
    for (let i = 0; i < maxAttempts; i++) {
      const candidate = Number(startPort) + i;
      if (candidate > 65535) break;
      if (await this.isPortFree(candidate)) return candidate;
    }
    return null;
  },

  async checkCorePorts(ports = [7890, 9090, 7892]) {
    const out = [];
    for (const p of ports) {
      out.push({ port: p, free: await this.isPortFree(p) });
    }
    return out;
  }
};

// ---------------------------------------------------------------------------
// 4. SubUserInfoParser — Parse Subscription-Userinfo headers
// ---------------------------------------------------------------------------
const SubUserInfoParser = {
  parse(headerValue = '') {
    const raw = String(headerValue || '');
    const map = {};
    for (const m of raw.matchAll(/([a-zA-Z]+)\s*=\s*(\d+)/g)) {
      map[m[1].toLowerCase()] = Number(m[2]);
    }
    const upload = map.upload || 0;
    const download = map.download || 0;
    const total = map.total || 0;
    const used = upload + download;
    const remaining = total > 0 ? Math.max(0, total - used) : null;
    const usedPercent = total > 0 ? Math.min(100, Math.round((used * 100) / total)) : null;

    let expireAtMs = null;
    let remainingDays = null;
    if (map.expire > 0) {
      expireAtMs = map.expire * 1000;
      remainingDays = Math.ceil((expireAtMs - Date.now()) / 86_400_000);
    }

    return { upload, download, used, total, remaining, usedPercent, expireAtMs, remainingDays };
  }
};

// ---------------------------------------------------------------------------
// 5. ConfigTemplateGenerator — Starter Clash YAML templates
// ---------------------------------------------------------------------------
const ConfigTemplateGenerator = {
  generate(type = 'rule') {
    const mode = ['rule', 'global', 'direct'].includes(type) ? type : 'rule';
    const base = [
      'mixed-port: 7890',
      'allow-lan: false',
      `mode: ${mode}`,
      'log-level: info',
      'dns:',
      '  enable: true',
      '  enhanced-mode: fake-ip',
      '  default-nameserver:',
      '    - 1.1.1.1',
      '    - 8.8.8.8',
      '  nameserver:',
      '    - "https://1.1.1.1/dns-query"',
      '',
      'proxies:',
      '  # نودهای خود را اینجا اضافه کنید',
      '',
      'proxy-groups:',
      '  - name: PROXY',
      '    type: select',
      '    proxies:',
      '      - DIRECT',
      '',
      'rules:'
    ];

    if (mode === 'rule') {
      base.push('  - DOMAIN-SUFFIX,ir,DIRECT');
      base.push('  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve');
      base.push('  - MATCH,PROXY');
    } else if (mode === 'global') {
      base.push('  - MATCH,PROXY');
    } else {
      base.push('  - MATCH,DIRECT');
    }
    return base.join('\n') + '\n';
  }
};

// ---------------------------------------------------------------------------
// 6. SessionHistoryStore — Track VPN sessions
// ---------------------------------------------------------------------------
class SessionHistoryStore {
  constructor(initialList = [], maxItems = 50) {
    this.maxItems = maxItems;
    this.sessions = Array.isArray(initialList) ? initialList.slice(0, maxItems) : [];
    this.active = null;
  }

  startSession({ profileName = '', serverName = '', exitIp = '', country = '' } = {}) {
    this.active = {
      id: `${Date.now()}`,
      startedAt: Date.now(),
      endedAt: 0,
      durationSec: 0,
      profileName,
      serverName,
      exitIp,
      country
    };
    return this.active;
  }

  endSession() {
    if (!this.active) return null;
    const endedAt = Date.now();
    const record = {
      ...this.active,
      endedAt,
      durationSec: Math.max(0, Math.round((endedAt - this.active.startedAt) / 1000))
    };
    this.sessions.unshift(record);
    if (this.sessions.length > this.maxItems) this.sessions.pop();
    this.active = null;
    return record;
  }

  getSummary() {
    const totalDurationSec = this.sessions.reduce((a, s) => a + Number(s.durationSec || 0), 0);
    return {
      totalSessions: this.sessions.length,
      totalDurationSec,
      lastSession: this.sessions[0] || null,
      sessions: this.sessions
    };
  }
}

// ---------------------------------------------------------------------------
// 7. AutoReconnectBackoff — Exponential backoff scheduler
// ---------------------------------------------------------------------------
class AutoReconnectBackoff {
  constructor({ baseDelayMs = 2000, maxDelayMs = 60000, maxAttempts = 6 } = {}) {
    this.baseDelayMs = baseDelayMs;
    this.maxDelayMs = maxDelayMs;
    this.maxAttempts = maxAttempts;
    this.attempts = 0;
    this.timer = null;
  }

  reset() {
    this.attempts = 0;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  schedule(retryFn) {
    if (this.attempts >= this.maxAttempts) {
      return { scheduled: false, attempt: this.attempts, delayMs: 0 };
    }
    const delayMs = Math.min(this.maxDelayMs, this.baseDelayMs * Math.pow(2, this.attempts));
    this.attempts++;
    this.timer = setTimeout(() => {
      this.timer = null;
      retryFn(this.attempts);
    }, delayMs);
    return { scheduled: true, attempt: this.attempts, delayMs };
  }
}

// ---------------------------------------------------------------------------
// 8. WindowsFirewallHelper — Build/apply firewall rule for mihomo.exe
// ---------------------------------------------------------------------------
const WindowsFirewallHelper = {
  buildAllowArgs(exePath, ruleName = 'AliVPN-Mihomo') {
    return [
      'advfirewall', 'firewall', 'add', 'rule',
      `name=${ruleName}`,
      'dir=in',
      'action=allow',
      `program=${exePath}`,
      'enable=yes'
    ];
  },

  addAllowRule(exePath, ruleName = 'AliVPN-Mihomo') {
    if (process.platform !== 'win32') {
      return Promise.resolve({ ok: false, error: 'فقط روی ویندوز پشتیبانی می‌شود.' });
    }
    const args = this.buildAllowArgs(exePath, ruleName);
    return new Promise((resolve) => {
      execFile('netsh', args, { windowsHide: true }, (err, stdout, stderr) => {
        if (err) resolve({ ok: false, error: (stderr || err.message).trim() });
        else resolve({ ok: true, output: stdout.trim() });
      });
    });
  }
};

// ---------------------------------------------------------------------------
// 9. UrlSchemeHandler — Build & parse alivpn:// deep links
// ---------------------------------------------------------------------------
const UrlSchemeHandler = {
  buildImportLink(subUrl, name = '') {
    const params = new URLSearchParams({ url: String(subUrl || '') });
    if (name) params.set('name', String(name));
    return `alivpn://import?${params.toString()}`;
  },

  parse(rawUri = '') {
    try {
      const u = new URL(String(rawUri || '').trim());
      if (u.protocol !== 'alivpn:') return { valid: false };
      const action = (u.hostname || u.pathname.replace(/^\/+/, '')).toLowerCase();
      return {
        valid: true,
        action,
        url: u.searchParams.get('url') || '',
        name: u.searchParams.get('name') || ''
      };
    } catch {
      return { valid: false };
    }
  }
};

// ---------------------------------------------------------------------------
// 10. SystemInfoReporter — Lightweight hardware/OS diagnostic report
// ---------------------------------------------------------------------------
const SystemInfoReporter = {
  collect() {
    const totalMemMb = Math.round(os.totalmem() / (1024 * 1024));
    const freeMemMb = Math.round(os.freemem() / (1024 * 1024));
    return {
      platform: os.platform(),
      release: os.release(),
      arch: os.arch(),
      hostname: os.hostname(),
      cpuCount: (os.cpus() || []).length,
      totalMemMb,
      freeMemMb,
      uptimeSec: Math.round(os.uptime()),
      nodeVersion: process.version,
      electronVersion: process.versions.electron || 'n/a',
      collectedAt: Date.now()
    };
  }
};

module.exports = {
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
};
