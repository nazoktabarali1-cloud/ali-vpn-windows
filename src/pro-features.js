/**
 * Ali VPN Desktop — Pro Features Suite (All-in-One Module)
 * Zero external dependencies (pure Node.js built-ins).
 *
 * Includes:
 * 1. PacServer              — Local dynamic proxy.pac server with bypass rules
 * 2. TrafficMonitor         — Live connection inspector, per-host stats & connection killer
 * 3. LatencyBenchmark       — Concurrent multi-sample ping, jitter, loss% & stability scorer
 * 4. SubscriptionScheduler  — Background auto-updater with node diff detection
 * 5. SecurityVault          — AES-256-GCM encrypted backup/restore & security posture audit
 */

const http = require('http');
const crypto = require('crypto');

// ---------------------------------------------------------------------------
// 1. PacServer — Dynamic proxy.pac HTTP server
// ---------------------------------------------------------------------------
class PacServer {
  constructor({ proxyHost = '127.0.0.1', proxyPort = 7890, pacPort = 7892 } = {}) {
    this.proxyHost = proxyHost;
    this.proxyPort = proxyPort;
    this.pacPort = pacPort;
    this.server = null;
    this.directDomains = ['*.ir', 'localhost', '*.local', '127.*', '10.*', '192.168.*', '172.16.*'];
    this.blockDomains = [];
  }

  updateRules({ directDomains = [], blockDomains = [] } = {}) {
    this.directDomains = Array.from(new Set(directDomains.map((d) => String(d).trim()).filter(Boolean)));
    this.blockDomains = Array.from(new Set(blockDomains.map((d) => String(d).trim()).filter(Boolean)));
  }

  buildPacScript() {
    const directList = JSON.stringify(this.directDomains);
    const blockList = JSON.stringify(this.blockDomains);
    return `function FindProxyForURL(url, host) {
  host = (host || "").toLowerCase();
  if (isPlainHostName(host)) return "DIRECT";

  var block = ${blockList};
  for (var i = 0; i < block.length; i++) {
    if (shExpMatch(host, block[i])) return "PROXY 127.0.0.1:0";
  }

  var direct = ${directList};
  for (var j = 0; j < direct.length; j++) {
    if (shExpMatch(host, direct[j])) return "DIRECT";
  }

  return "PROXY ${this.proxyHost}:${this.proxyPort}; DIRECT";
}\n`;
  }

  start() {
    if (this.server) return { ok: true, url: this.getUrl() };
    return new Promise((resolve) => {
      const srv = http.createServer((req, res) => {
        if ((req.url || '').startsWith('/proxy.pac')) {
          const script = this.buildPacScript();
          res.writeHead(200, {
            'Content-Type': 'application/x-ns-proxy-autoconfig; charset=utf-8',
            'Cache-Control': 'no-store'
          });
          res.end(script);
        } else {
          res.writeHead(404);
          res.end('Not found');
        }
      });
      srv.on('error', (err) => resolve({ ok: false, error: err.message }));
      srv.listen(this.pacPort, '127.0.0.1', () => {
        this.server = srv;
        resolve({ ok: true, url: this.getUrl() });
      });
    });
  }

  stop() {
    if (!this.server) return;
    try { this.server.close(); } catch {}
    this.server = null;
  }

  getUrl() {
    return `http://127.0.0.1:${this.pacPort}/proxy.pac`;
  }
}

// ---------------------------------------------------------------------------
// 2. TrafficMonitor — Live Mihomo connection inspector & speed history
// ---------------------------------------------------------------------------
class TrafficMonitor {
  constructor(mihomoApiFn, maxSamples = 60) {
    this.mihomoApi = mihomoApiFn;
    this.maxSamples = maxSamples;
    this.speedHistory = [];
    this.prevDown = 0;
    this.prevUp = 0;
    this.prevTs = 0;
  }

  reset() {
    this.speedHistory = [];
    this.prevDown = 0;
    this.prevUp = 0;
    this.prevTs = 0;
  }

  async snapshot() {
    const res = await this.mihomoApi('GET', '/connections', null, 3000);
    if (res.status < 200 || res.status >= 300 || !res.body.startsWith('{')) {
      return { ok: false, error: res.body || `HTTP ${res.status}` };
    }

    const json = JSON.parse(res.body);
    const now = Date.now();
    const curDown = Number(json.downloadTotal || 0);
    const curUp = Number(json.uploadTotal || 0);

    let downBps = 0;
    let upBps = 0;
    if (this.prevTs > 0 && now > this.prevTs) {
      const dt = (now - this.prevTs) / 1000;
      downBps = Math.round(Math.max(0, curDown - this.prevDown) / dt);
      upBps = Math.round(Math.max(0, curUp - this.prevUp) / dt);
    }
    this.prevDown = curDown;
    this.prevUp = curUp;
    this.prevTs = now;

    this.speedHistory.push({ ts: now, downBps, upBps });
    if (this.speedHistory.length > this.maxSamples) this.speedHistory.shift();

    const conns = Array.isArray(json.connections) ? json.connections : [];
    const byHost = new Map();

    const list = conns.map((c) => {
      const meta = c.metadata || {};
      const host = meta.host || meta.destinationIP || 'unknown';
      const down = Number(c.download || 0);
      const up = Number(c.upload || 0);
      const prev = byHost.get(host) || { host, down: 0, up: 0, count: 0 };
      prev.down += down;
      prev.up += up;
      prev.count += 1;
      byHost.set(host, prev);

      return {
        id: c.id,
        host,
        port: meta.destinationPort || '',
        network: meta.network || 'tcp',
        rule: c.rule || '',
        chain: Array.isArray(c.chains) ? c.chains.join(' → ') : '',
        down,
        up
      };
    });

    const topHosts = Array.from(byHost.values())
      .sort((a, b) => (b.down + b.up) - (a.down + a.up))
      .slice(0, 15);

    return {
      ok: true,
      downBps,
      upBps,
      totalDown: curDown,
      totalUp: curUp,
      activeCount: list.length,
      connections: list.slice(0, 80),
      topHosts,
      speedHistory: this.speedHistory
    };
  }

  async closeConnection(id) {
    if (!id) return false;
    const r = await this.mihomoApi('DELETE', `/connections/${encodeURIComponent(id)}`, null, 3000);
    return r.status >= 200 && r.status < 300;
  }

  async closeAllConnections() {
    const r = await this.mihomoApi('DELETE', '/connections', null, 3000);
    return r.status >= 200 && r.status < 300;
  }
}

// ---------------------------------------------------------------------------
// 3. LatencyBenchmark — Parallel ping, jitter, packet loss & score (0–100)
// ---------------------------------------------------------------------------
class LatencyBenchmark {
  constructor(mihomoApiFn) {
    this.mihomoApi = mihomoApiFn;
  }

  async pingOnce(nodeName, timeoutMs = 4000, testUrl = 'http://www.gstatic.com/generate_204') {
    const enc = encodeURIComponent(nodeName);
    const r = await this.mihomoApi(
      'GET',
      `/proxies/${enc}/delay?timeout=${timeoutMs}&url=${encodeURIComponent(testUrl)}`,
      null,
      timeoutMs + 1500
    );
    if (r.status >= 200 && r.status < 300 && r.body.startsWith('{')) {
      try {
        const d = Number(JSON.parse(r.body).delay || 0);
        return d > 0 ? d : -1;
      } catch {
        return -1;
      }
    }
    return -1;
  }

  computeMetrics(nodeName, samples) {
    const valid = samples.filter((v) => v > 0);
    const lossPercent = samples.length
      ? Math.round(((samples.length - valid.length) * 100) / samples.length)
      : 100;

    if (!valid.length) {
      return {
        name: nodeName,
        samples,
        avgMs: -1,
        minMs: -1,
        maxMs: -1,
        jitterMs: 0,
        lossPercent,
        score: 0
      };
    }

    const avgMs = Math.round(valid.reduce((a, b) => a + b, 0) / valid.length);
    const minMs = Math.min(...valid);
    const maxMs = Math.max(...valid);
    let jitterSum = 0;
    for (let i = 1; i < valid.length; i++) jitterSum += Math.abs(valid[i] - valid[i - 1]);
    const jitterMs = valid.length > 1 ? Math.round(jitterSum / (valid.length - 1)) : 0;

    // Score formula: penalize latency, jitter, and packet loss
    const latencyPenalty = Math.min(60, avgMs / 10);
    const jitterPenalty = Math.min(20, jitterMs / 5);
    const lossPenalty = lossPercent * 0.6;
    const score = Math.max(0, Math.min(100, Math.round(100 - latencyPenalty - jitterPenalty - lossPenalty)));

    return { name: nodeName, samples, avgMs, minMs, maxMs, jitterMs, lossPercent, score };
  }

  async runBenchmark(nodeNames, { rounds = 2, concurrency = 5 } = {}) {
    const queue = Array.from(new Set(nodeNames)).filter(Boolean);
    const results = [];

    const worker = async () => {
      while (queue.length > 0) {
        const name = queue.shift();
        if (!name) break;
        const samples = [];
        for (let i = 0; i < Math.max(1, rounds); i++) {
          samples.push(await this.pingOnce(name));
        }
        results.push(this.computeMetrics(name, samples));
      }
    };

    const workers = Array.from({ length: Math.max(1, Math.min(concurrency, queue.length || 1)) }, () => worker());
    await Promise.all(workers);

    results.sort((a, b) => b.score - a.score || ((a.avgMs > 0 ? a.avgMs : 99999) - (b.avgMs > 0 ? b.avgMs : 99999)));
    return {
      testedAt: Date.now(),
      total: results.length,
      healthy: results.filter((r) => r.avgMs > 0).length,
      best: results.find((r) => r.avgMs > 0) || null,
      results
    };
  }
}

// ---------------------------------------------------------------------------
// 4. SubscriptionScheduler — Periodic auto-updater & node diff checker
// ---------------------------------------------------------------------------
class SubscriptionScheduler {
  constructor({ intervalMs = 6 * 60 * 60 * 1000, onUpdateProfile, onLog = () => {} } = {}) {
    this.intervalMs = intervalMs;
    this.onUpdateProfile = onUpdateProfile;
    this.onLog = onLog;
    this.timer = null;
    this.lastDiffReport = [];
  }

  static extractNodeNamesFromYaml(yaml) {
    const names = [];
    let inProxies = false;
    for (const line of String(yaml || '').split(/\r?\n/)) {
      const isTop = line.length > 0 && !/^\s/.test(line) && !line.trim().startsWith('#');
      if (isTop) inProxies = line.trim().toLowerCase().startsWith('proxies:');
      else if (inProxies && /^\s*-/.test(line)) {
        const m = line.match(/name\s*:\s*["']?([^"',}\n]+)["']?/);
        if (m && m[1]) names.push(m[1].trim());
      }
    }
    return names;
  }

  static computeNodeDiff(oldYaml, newYaml) {
    const oldSet = new Set(SubscriptionScheduler.extractNodeNamesFromYaml(oldYaml));
    const newSet = new Set(SubscriptionScheduler.extractNodeNamesFromYaml(newYaml));
    const added = Array.from(newSet).filter((n) => !oldSet.has(n));
    const removed = Array.from(oldSet).filter((n) => !newSet.has(n));
    return { added, removed, oldCount: oldSet.size, newCount: newSet.size };
  }

  start(getProfilesFn) {
    this.stop();
    this.timer = setInterval(async () => {
      const profiles = (typeof getProfilesFn === 'function' ? getProfilesFn() : []) || [];
      const now = Date.now();
      for (const p of profiles) {
        if (!p || p.sourceType !== 'URL' || !p.url) continue;
        if (p.autoUpdate === false) continue;
        if (now - Number(p.updatedAt || 0) < this.intervalMs) continue;
        try {
          const diff = await this.onUpdateProfile(p);
          if (diff) {
            const entry = { profileId: p.id, name: p.name, ts: now, ...diff };
            this.lastDiffReport.unshift(entry);
            if (this.lastDiffReport.length > 20) this.lastDiffReport.pop();
            this.onLog(`[AutoUpdate] ${p.name}: +${diff.added.length} / -${diff.removed.length} nodes`);
          }
        } catch (err) {
          this.onLog(`[AutoUpdate ERR] ${p.name}: ${err.message}`);
        }
      }
    }, 10 * 60 * 1000); // Check every 10 minutes
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}

// ---------------------------------------------------------------------------
// 5. SecurityVault — AES-256-GCM encrypted backup & security posture audit
// ---------------------------------------------------------------------------
const SecurityVault = {
  encryptBackup(plainJsonString, password) {
    if (!password || String(password).length < 4) {
      throw new Error('رمز عبور باید حداقل ۴ کاراکتر باشد.');
    }
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.scryptSync(String(password), salt, 32);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(String(plainJsonString), 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();

    return JSON.stringify({
      format: 'ali-vpn-vault-v1',
      alg: 'aes-256-gcm',
      salt: salt.toString('base64'),
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      data: encrypted.toString('base64'),
      createdAt: Date.now()
    }, null, 2);
  },

  decryptBackup(vaultJsonString, password) {
    const pkg = JSON.parse(vaultJsonString);
    if (pkg.format !== 'ali-vpn-vault-v1') {
      throw new Error('فرمت فایل رمزنگاری‌شده نامعتبر است.');
    }
    const salt = Buffer.from(pkg.salt, 'base64');
    const iv = Buffer.from(pkg.iv, 'base64');
    const tag = Buffer.from(pkg.tag, 'base64');
    const data = Buffer.from(pkg.data, 'base64');
    const key = crypto.scryptSync(String(password || ''), salt, 32);

    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(data), decipher.final()]);
    return decrypted.toString('utf8');
  },

  runSecurityAudit(settings = {}) {
    const checks = [];
    let score = 100;

    if (settings.allowLan) {
      score -= 20;
      checks.push({ id: 'allow_lan', level: 'warn', message: 'Allow LAN فعال است؛ دستگاه‌های شبکه محلی می‌توانند به پروکسی متصل شوند.' });
    } else {
      checks.push({ id: 'allow_lan', level: 'ok', message: 'پروکسی فقط روی 127.0.0.1 بسته است.' });
    }

    if (settings.dnsMode === 'system') {
      score -= 20;
      checks.push({ id: 'dns', level: 'warn', message: 'DNS روی حالت پیش‌فرض سیستم است؛ استفاده از DoH یا DoT توصیه می‌شود.' });
    } else {
      checks.push({ id: 'dns', level: 'ok', message: `DNS رمزنگاری‌شده (${String(settings.dnsMode).toUpperCase()}) فعال است.` });
    }

    if (settings.ipv6) {
      score -= 10;
      checks.push({ id: 'ipv6', level: 'info', message: 'IPv6 فعال است؛ از عدم نشت IPv6 روی اپراتور خود مطمئن شوید.' });
    } else {
      checks.push({ id: 'ipv6', level: 'ok', message: 'IPv6 برای جلوگیری از نشت غیرفعال است.' });
    }

    if (!settings.smartFailover) {
      score -= 5;
      checks.push({ id: 'failover', level: 'info', message: 'Smart Failover خاموش است.' });
    } else {
      checks.push({ id: 'failover', level: 'ok', message: 'Smart Failover برای پایداری اتصال فعال است.' });
    }

    return {
      score: Math.max(0, Math.min(100, score)),
      checkedAt: Date.now(),
      checks
    };
  }
};

module.exports = {
  PacServer,
  TrafficMonitor,
  LatencyBenchmark,
  SubscriptionScheduler,
  SecurityVault
};
