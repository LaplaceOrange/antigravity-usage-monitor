/**
 * @fileoverview 跨平台网络代理核心基础设施 (`network-proxy.mjs`)。
 *
 * 职责边界：
 * 1. 跨平台系统代理探测（Windows 注册表 Internet Settings、macOS `scutil --proxy`、Linux `gsettings` 与环境变量），
 *    带 15 秒短 TTL 缓存与并发去重，并支持在托管代理窗口内忽略自身注入的环境变量以读取真实 OS 系统代理；
 * 2. 零外部依赖的 HTTP/HTTPS CONNECT 与 RFC 1928 SOCKS5（IPv4/IPv6/域名远程解析 + Basic/UserPass 鉴权）隧道与 HTTPS 请求封装；
 * 3. 两段式连通性诊断（TCP 端口探测 + 真实目标隧道握手）与重拉前快速端口存活检查；
 * 4. 统一宿主启动代理规格 (`HostLaunchProxyProfile`) 与运行时状态比对 (`inspectNetworkProxyRuntime`)，
 *    同时服务于 Desktop/IDE 重拉、账号切换重拉、macOS 启动器以及插件自身外网链路。
 */

import { createHash } from 'node:crypto';
import {
  DEFAULT_NETWORK_PROXY_BYPASS,
  formatNetworkProxyHost,
  isNetworkProxyGateOpen,
  maskNetworkProxyUrl,
  normalizeNetworkProxyBypass,
  normalizeNetworkProxyMode,
  normalizeNetworkProxyUrl,
} from '../shared/settings-normalization.mjs';

export const NETWORK_PROXY_MANAGED_ENV_KEY = 'USAGE_MONITOR_PROXY_SPEC';
export const NETWORK_PROXY_DEFAULT_PROBE_HOST = 'daily-cloudcode-pa.googleapis.com';
export const NETWORK_PROXY_DEFAULT_PROBE_PORT = 443;
export const MANAGED_PROXY_ENV_KEYS = Object.freeze([
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'http_proxy',
  'https_proxy',
  'all_proxy',
  'NO_PROXY',
  'no_proxy',
]);

const NP_SYS_PROXY_CACHE_MS = 15_000;
const NP_DEFAULT_TUNNEL_TIMEOUT_MS = 15_000;
const NP_DEFAULT_FETCH_MAX_BYTES = 16 * 1024 * 1024;
const NP_MAX_REDIRECTS = 5;
const NP_NOOP_SOCKET_ERROR = () => {};

let npNodeModulesPromise = null;

async function loadNpNodeModules() {
  if (!npNodeModulesPromise) {
    npNodeModulesPromise = Promise.all([
      import('node:http'),
      import('node:https'),
      import('node:net'),
      import('node:tls'),
      import('node:child_process'),
    ]).then(([httpMod, httpsMod, netMod, tlsMod, cpMod]) => ({
      http: httpMod.default || httpMod,
      https: httpsMod.default || httpsMod,
      net: netMod.default || netMod,
      tls: tlsMod.default || tlsMod,
      execFile: cpMod.execFile,
    }));
  }
  return npNodeModulesPromise;
}

function npIsLoopbackHost(hostname) {
  const host = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '0.0.0.0';
}

function npSafeDecodeUriPart(raw) {
  if (!raw) return '';
  try {
    return decodeURIComponent(raw);
  } catch {
    return String(raw);
  }
}

function npDefaultPortForProtocol(protocol) {
  const p = String(protocol || '').toLowerCase();
  if (p === 'https:') return 443;
  if (p === 'socks5:' || p === 'socks5h:') return 1080;
  return 80;
}

function npParseIpv4Uint32(host) {
  const parts = String(host || '').split('.');
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc;
}

function npMatchIpv4Cidr(targetHost, cidrRule) {
  const slashIdx = cidrRule.indexOf('/');
  if (slashIdx === -1) return false;
  const targetNum = npParseIpv4Uint32(targetHost);
  if (targetNum === null) return false;
  const netNum = npParseIpv4Uint32(cidrRule.slice(0, slashIdx));
  const prefix = Number(cidrRule.slice(slashIdx + 1));
  if (netNum === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (targetNum & mask) === (netNum & mask);
}

/**
 * 判断目标主机名是否命中 `NO_PROXY` / Windows `ProxyOverride` / macOS `ExceptionsList` 绕过规则。
 *
 * @param {string} hostname
 * @param {string} noProxyRaw
 * @returns {boolean}
 */
export function shouldNetworkProxyBypassHost(hostname, noProxyRaw) {
  const target = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const list = String(noProxyRaw || '').trim();
  if (!target || !list) return false;
  for (const part of list.split(/[;,\s]+/)) {
    const raw = part.trim().toLowerCase();
    if (!raw) continue;
    if (raw === '*') return true;
    if (raw === '<local>') {
      if (npIsLoopbackHost(target) || (!target.includes('.') && !target.includes(':'))) {
        return true;
      }
      continue;
    }
    if (raw.includes('/') && npMatchIpv4Cidr(target, raw)) {
      return true;
    }
    const strippedPort = raw.startsWith('[')
      ? raw.replace(/^\[([^\]]+)\](?::\d+)?$/, '$1')
      : raw.includes(':') && raw.indexOf(':') === raw.lastIndexOf(':')
        ? raw.replace(/:\d+$/, '')
        : raw;
    if (!strippedPort) continue;
    if (
      strippedPort.includes('*') &&
      !(strippedPort.startsWith('*.') && !strippedPort.slice(2).includes('*'))
    ) {
      const collapsed = strippedPort.replace(/\*+/g, '*');
      const pattern = `^${collapsed.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`;
      if (new RegExp(pattern, 'i').test(target)) return true;
      continue;
    }
    const rule = strippedPort.replace(/^\*\./, '.');
    if (!rule) continue;
    if (rule.startsWith('.')) {
      if (target.endsWith(rule) || target === rule.slice(1)) return true;
    } else if (target === rule || target.endsWith(`.${rule}`)) {
      return true;
    }
  }
  return false;
}

/**
 * 宽松归一化系统代理候选项（兼容无协议前缀的 `host:port` 与 `socks://` 简写）。
 *
 * @param {unknown} rawVal
 * @returns {string}
 */
export function normalizeSystemProxyCandidateUrl(rawVal) {
  let s = String(rawVal || '').trim();
  if (!s) return '';
  if (/^socks:\/\//i.test(s)) {
    s = `socks5://${s.slice('socks://'.length)}`;
  }
  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s);
  if (hasExplicitScheme && !/^(?:https?|socks5h?):\/\//i.test(s)) {
    return '';
  }
  const candidate = hasExplicitScheme ? s : `http://${s}`;
  return normalizeNetworkProxyUrl(candidate);
}

export function parseWindowsProxyServerValue(rawVal) {
  const srv = String(rawVal || '').trim();
  if (!srv) return '';
  if (srv.includes('=')) {
    const parts = srv
      .split(';')
      .map((p) => p.trim())
      .filter(Boolean);
    const httpsPart = parts.find((p) => p.toLowerCase().startsWith('https='));
    const httpPart = parts.find((p) => p.toLowerCase().startsWith('http='));
    const socksPart = parts.find((p) => p.toLowerCase().startsWith('socks='));
    const chosen = httpsPart || httpPart || socksPart || '';
    if (!chosen) return '';
    const rawHostPort = chosen.slice(chosen.indexOf('=') + 1).trim();
    if (!rawHostPort) return '';
    if (chosen === socksPart && !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(rawHostPort)) {
      return normalizeSystemProxyCandidateUrl(`socks5://${rawHostPort}`);
    }
    return normalizeSystemProxyCandidateUrl(rawHostPort);
  }
  return normalizeSystemProxyCandidateUrl(srv);
}

/**
 * 解析 macOS `scutil --proxy` 文本输出。
 *
 * @param {string} rawText
 * @returns {{ url: string, bypass: string }}
 */
export function parseDarwinScutilProxyOutput(rawText) {
  const text = String(rawText || '');
  if (!text.trim()) return { url: '', bypass: '' };
  const kv = new Map();
  const exceptions = [];
  let inExceptions = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (/^ExceptionsList\s*:\s*<array>/i.test(line)) {
      inExceptions = true;
      continue;
    }
    if (inExceptions) {
      if (line === '}') {
        inExceptions = false;
        continue;
      }
      const itemMatch = line.match(/^\d+\s*:\s*(.+)$/);
      if (itemMatch && itemMatch[1]) {
        exceptions.push(itemMatch[1].trim());
      }
      continue;
    }
    const m = line.match(/^([A-Za-z0-9_]+)\s*:\s*(.+)$/);
    if (m) {
      kv.set(m[1], m[2].trim());
    }
  }
  const formatHostPort = (scheme, hostRaw, portRaw) => {
    const formattedHost = formatNetworkProxyHost(hostRaw);
    const port = String(portRaw || '').trim();
    if (!formattedHost) return '';
    const portPart = /^\d+$/.test(port) && Number(port) > 0 && Number(port) <= 65535 ? `:${port}` : '';
    return normalizeSystemProxyCandidateUrl(`${scheme}://${formattedHost}${portPart}`);
  };
  let url = '';
  if (kv.get('HTTPSEnable') === '1') {
    url = formatHostPort('http', kv.get('HTTPSProxy'), kv.get('HTTPSPort'));
  }
  if (!url && kv.get('HTTPEnable') === '1') {
    url = formatHostPort('http', kv.get('HTTPProxy'), kv.get('HTTPPort'));
  }
  if (!url && kv.get('SOCKSEnable') === '1') {
    url = formatHostPort('socks5', kv.get('SOCKSProxy'), kv.get('SOCKSPort'));
  }
  return { url, bypass: exceptions.join(',') };
}

const npOsProxyMemo = {
  platform: '',
  url: '',
  bypass: '',
  fetchedAtMs: 0,
  inFlight: null,
};

export function clearOsSystemProxyCache() {
  npOsProxyMemo.platform = '';
  npOsProxyMemo.url = '';
  npOsProxyMemo.bypass = '';
  npOsProxyMemo.fetchedAtMs = 0;
  npOsProxyMemo.inFlight = null;
}

export function getCachedOsSystemProxyUrl(platform = process.platform) {
  if (
    npOsProxyMemo.platform !== platform ||
    npOsProxyMemo.fetchedAtMs <= 0 ||
    Date.now() - npOsProxyMemo.fetchedAtMs >= NP_SYS_PROXY_CACHE_MS
  ) {
    return '';
  }
  return npOsProxyMemo.url || '';
}

function npExecFileText(execFileFn, cmd, args, timeoutMs = 2500) {
  return new Promise((resolveOut) => {
    try {
      execFileFn(
        cmd,
        args,
        { encoding: 'utf8', timeout: timeoutMs, windowsHide: true },
        (err, stdout) => {
          resolveOut(err ? '' : String(stdout || ''));
        }
      );
    } catch {
      resolveOut('');
    }
  });
}

async function queryWindowsRegistryProxy(execFileFn) {
  const out = await npExecFileText(execFileFn, 'reg', [
    'query',
    'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings',
  ]);
  if (!out || !/ProxyEnable\s+REG_DWORD\s+0x1\b/i.test(out)) {
    return { url: '', bypass: '' };
  }
  const overrideMatch = out.match(/ProxyOverride\s+REG_(?:EXPAND_)?SZ\s+([^\r\n]+)/i);
  const serverMatch = out.match(/ProxyServer\s+REG_(?:EXPAND_)?SZ\s+([^\r\n]+)/i);
  return {
    url: serverMatch ? parseWindowsProxyServerValue(serverMatch[1]) : '',
    bypass: overrideMatch ? String(overrideMatch[1] || '').trim() : '',
  };
}

async function queryDarwinScutilProxy(execFileFn) {
  const out = await npExecFileText(execFileFn, 'scutil', ['--proxy']);
  return parseDarwinScutilProxyOutput(out);
}

/**
 * 解析 Linux GNOME `gsettings list-recursively org.gnome.system.proxy` 输出。
 * 自动处理 GVariant 类型前缀（例如空列表 `@as []`）。
 *
 * @param {string} rawText
 * @returns {{ url: string, bypass: string }}
 */
export function parseLinuxGsettingsProxyOutput(rawText) {
  const text = String(rawText || '');
  if (!text.trim()) return { url: '', bypass: '' };
  const map = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const m = rawLine.trim().match(/^(\S+)\s+(\S+)\s+(.*)$/);
    if (m) {
      map.set(`${m[1]}::${m[2]}`, m[3].trim());
    }
  }
  const stripQuotes = (v) => String(v || '').trim().replace(/^['"]|['"]$/g, '');
  if (stripQuotes(map.get('org.gnome.system.proxy::mode')) !== 'manual') {
    return { url: '', bypass: '' };
  }
  const tryScheme = (schema, scheme) => {
    const formattedHost = formatNetworkProxyHost(stripQuotes(map.get(`${schema}::host`)));
    const portNum = Number(stripQuotes(map.get(`${schema}::port`)));
    if (!formattedHost || !Number.isInteger(portNum) || portNum <= 0 || portNum > 65535) return '';
    return normalizeSystemProxyCandidateUrl(`${scheme}://${formattedHost}:${portNum}`);
  };
  const url =
    tryScheme('org.gnome.system.proxy.https', 'http') ||
    tryScheme('org.gnome.system.proxy.http', 'http') ||
    tryScheme('org.gnome.system.proxy.socks', 'socks5');
  const rawIgnore = String(map.get('org.gnome.system.proxy::ignore-hosts') || '')
    .trim()
    .replace(/^@[a-z]+\s+/i, '');
  const innerList = rawIgnore.replace(/^\[|\]$/g, '').trim();
  const bypass = innerList
    ? innerList
        .split(',')
        .map((s) => s.trim().replace(/^['"]|['"]$/g, ''))
        .filter(Boolean)
        .join(',')
    : '';
  return { url, bypass };
}

async function queryLinuxGsettingsProxy(execFileFn) {
  const out = await npExecFileText(
    execFileFn,
    'gsettings',
    ['list-recursively', 'org.gnome.system.proxy'],
    2200
  );
  return parseLinuxGsettingsProxyOutput(out);
}

/**
 * 读取当前操作系统的真实系统代理快照（Windows 注册表 / macOS `scutil` / Linux `gsettings`）。
 * 支持按需绕过缓存（如用户点击刷新或打开代理卡片时）。
 *
 * @param {{
 *   platform?: string,
 *   env?: Record<string, string|undefined>,
 *   execFileFn?: Function|null,
 *   forceRefresh?: boolean,
 *   fallbackExternalEnv?: boolean,
 * }} [options]
 * @returns {Promise<{ url: string, bypass: string, source: 'os'|'env'|'none' }>}
 */
export async function detectOsSystemProxySnapshot({
  platform = process.platform,
  env = process.env,
  execFileFn = null,
  forceRefresh = false,
  fallbackExternalEnv = true,
} = {}) {
  const useSharedCache = !execFileFn && platform === process.platform;
  const nowMs = Date.now();
  let osEntry = null;

  if (
    useSharedCache &&
    !forceRefresh &&
    npOsProxyMemo.platform === platform &&
    npOsProxyMemo.fetchedAtMs > 0 &&
    nowMs - npOsProxyMemo.fetchedAtMs < NP_SYS_PROXY_CACHE_MS
  ) {
    osEntry = { url: npOsProxyMemo.url, bypass: npOsProxyMemo.bypass };
  } else if (useSharedCache && !forceRefresh && npOsProxyMemo.inFlight) {
    osEntry = await npOsProxyMemo.inFlight;
  } else {
    const runQuery = async () => {
      try {
        const runner = execFileFn || (await loadNpNodeModules()).execFile;
        if (typeof runner !== 'function') return { url: '', bypass: '' };
        if (platform === 'win32') return await queryWindowsRegistryProxy(runner);
        if (platform === 'darwin') return await queryDarwinScutilProxy(runner);
        if (platform === 'linux') return await queryLinuxGsettingsProxy(runner);
        return { url: '', bypass: '' };
      } catch {
        return { url: '', bypass: '' };
      }
    };
    if (useSharedCache) {
      npOsProxyMemo.inFlight = runQuery()
        .then((res) => {
          npOsProxyMemo.platform = platform;
          npOsProxyMemo.url = res?.url || '';
          npOsProxyMemo.bypass = res?.bypass || '';
          npOsProxyMemo.fetchedAtMs = Date.now();
          return { url: npOsProxyMemo.url, bypass: npOsProxyMemo.bypass };
        })
        .finally(() => {
          npOsProxyMemo.inFlight = null;
        });
      osEntry = await npOsProxyMemo.inFlight;
    } else {
      osEntry = await runQuery();
    }
  }

  if (osEntry?.url) {
    return { url: osEntry.url, bypass: osEntry.bypass || '', source: 'os' };
  }

  const managedByPlugin = Boolean(String(env?.[NETWORK_PROXY_MANAGED_ENV_KEY] || '').trim());
  if (fallbackExternalEnv && !managedByPlugin) {
    for (const rawCand of [
      env?.HTTPS_PROXY,
      env?.https_proxy,
      env?.HTTP_PROXY,
      env?.http_proxy,
      env?.ALL_PROXY,
      env?.all_proxy,
    ]) {
      const normalized = normalizeSystemProxyCandidateUrl(rawCand);
      if (normalized) {
        return {
          url: normalized,
          bypass: String(env?.NO_PROXY || env?.no_proxy || '').trim(),
          source: 'env',
        };
      }
    }
  }

  return { url: '', bypass: '', source: 'none' };
}

/**
 * 探测指向 `targetHostname` 应使用的系统/环境变量 HTTPS 代理（兼容旧 `detectSystemHttpsProxy` 契约）。
 *
 * @param {string} [targetHostname='']
 * @param {{ env?: Record<string, string|undefined>, platform?: string, execFileFn?: Function|null, forceRefresh?: boolean }} [options]
 * @returns {Promise<string>}
 */
export async function detectSystemHttpsProxy(
  targetHostname = '',
  { env = process.env, platform = process.platform, execFileFn = null, forceRefresh = false } = {}
) {
  const managedByPlugin = Boolean(String(env?.[NETWORK_PROXY_MANAGED_ENV_KEY] || '').trim());
  if (!managedByPlugin) {
    const noProxy = env?.NO_PROXY || env?.no_proxy || '';
    if (shouldNetworkProxyBypassHost(targetHostname, noProxy)) return '';
    for (const rawCandidate of [
      env?.HTTPS_PROXY,
      env?.https_proxy,
      env?.ALL_PROXY,
      env?.all_proxy,
    ]) {
      const normalized = normalizeSystemProxyCandidateUrl(rawCandidate);
      if (normalized) return normalized;
    }
  }
  const osSnap = await detectOsSystemProxySnapshot({
    platform,
    env,
    execFileFn,
    forceRefresh,
    fallbackExternalEnv: false,
  });
  if (!osSnap.url) return '';
  if (osSnap.bypass && shouldNetworkProxyBypassHost(targetHostname, osSnap.bypass)) {
    return '';
  }
  return osSnap.url;
}

/**
 * 解析插件自身出站请求应使用的有效代理地址（统一供 `cloudcode-proxy`、`account-http`、`host-i18n`、`plugin-updater`、`fx-rates` 复用）。
 *
 * @param {string} [targetHostname='']
 * @param {{
 *   settings?: Record<string, unknown>|null,
 *   env?: Record<string, string|undefined>,
 *   platform?: string,
 *   execFileFn?: Function|null,
 * }} [options]
 * @returns {Promise<string>}
 */
export async function resolveEffectivePluginProxyUrl(
  targetHostname = '',
  { settings = null, env = process.env, platform = process.platform, execFileFn = null } = {}
) {
  if (isNetworkProxyGateOpen(settings)) {
    const mode = normalizeNetworkProxyMode(settings?.networkProxyMode);
    const bypass = normalizeNetworkProxyBypass(settings?.networkProxyBypass);
    if (mode === 'manual') {
      const manualUrl = normalizeNetworkProxyUrl(settings?.networkProxyUrl);
      if (manualUrl) {
        if (shouldNetworkProxyBypassHost(targetHostname, bypass)) return '';
        return manualUrl;
      }
    } else if (mode === 'system') {
      if (shouldNetworkProxyBypassHost(targetHostname, bypass)) return '';
      const snap = await detectOsSystemProxySnapshot({ platform, env, execFileFn });
      if (!snap.url) return '';
      if (snap.bypass && shouldNetworkProxyBypassHost(targetHostname, snap.bypass)) return '';
      return snap.url;
    }
  }
  return detectSystemHttpsProxy(targetHostname, { env, platform, execFileFn });
}

// ---------------------------------------------------------------------------
// 原生零依赖代理隧道（HTTP/HTTPS CONNECT + RFC 1928 SOCKS5）
// ---------------------------------------------------------------------------

function npReadExactBytes(socket, count) {
  return new Promise((resolve, reject) => {
    let acc = Buffer.alloc(0);
    const cleanup = () => {
      socket.off('data', onData);
      socket.off('error', onErr);
      socket.off('close', onClose);
      socket.off('end', onClose);
    };
    const onErr = (err) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error('SOCKS5 proxy closed connection prematurely'));
    };
    const onData = (chunk) => {
      acc = acc.length === 0 ? chunk : Buffer.concat([acc, chunk]);
      if (acc.length >= count) {
        cleanup();
        socket.pause();
        const needed = acc.subarray(0, count);
        const rest = acc.subarray(count);
        if (rest.length > 0) {
          socket.unshift(rest);
        }
        resolve(needed);
      }
    };
    socket.on('data', onData);
    socket.once('error', onErr);
    socket.once('close', onClose);
    socket.once('end', onClose);
    socket.resume();
  });
}

function npEncodeIpv6Bytes(ipv6Str) {
  let host = String(ipv6Str || '').trim().replace(/^\[|\]$/g, '');
  const zoneIdx = host.indexOf('%');
  if (zoneIdx !== -1) host = host.slice(0, zoneIdx);
  const lastColon = host.lastIndexOf(':');
  if (lastColon !== -1 && host.slice(lastColon + 1).includes('.')) {
    const v4Parts = host
      .slice(lastColon + 1)
      .split('.')
      .map((n) => Number(n));
    if (v4Parts.length !== 4 || v4Parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return null;
    }
    const hi = ((v4Parts[0] << 8) | v4Parts[1]).toString(16);
    const lo = ((v4Parts[2] << 8) | v4Parts[3]).toString(16);
    host = `${host.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const dblParts = host.split('::');
  if (dblParts.length > 2) return null;
  const left = dblParts[0] ? dblParts[0].split(':') : [];
  const right = dblParts.length === 2 && dblParts[1] ? dblParts[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (dblParts.length === 1 ? left.length !== 8 : missing < 1) return null;
  const groups = dblParts.length === 2 ? [...left, ...new Array(missing).fill('0'), ...right] : left;
  if (groups.length !== 8) return null;
  const buf = Buffer.allocUnsafe(16);
  for (let i = 0; i < 8; i += 1) {
    const val = Number.parseInt(groups[i], 16);
    if (!Number.isInteger(val) || val < 0 || val > 0xffff) return null;
    buf.writeUInt16BE(val, i * 2);
  }
  return buf;
}

async function npConnectSocks5RawSocket(
  net,
  parsedProxy,
  targetHost,
  targetPort,
  { timeoutMs = NP_DEFAULT_TUNNEL_TIMEOUT_MS, signal = undefined, onSocket = null } = {}
) {
  const proxyHost = parsedProxy.hostname.replace(/^\[|\]$/g, '');
  const proxyPort = Number(parsedProxy.port || 1080);
  const rawUser = npSafeDecodeUriPart(parsedProxy.username);
  const rawPass = npSafeDecodeUriPart(parsedProxy.password);
  const hasAuth = Boolean(rawUser || rawPass);

  if (signal?.aborted) {
    const err = signal.reason instanceof Error ? signal.reason : new Error('SOCKS5 tunnel aborted');
    err.proxyErrorCode = 'tunnel_aborted';
    throw err;
  }

  let socket = null;
  let timer = null;
  let abortError = null;
  const onAbort = () => {
    abortError = signal?.reason instanceof Error ? signal.reason : new Error('SOCKS5 tunnel aborted');
    abortError.proxyErrorCode = 'tunnel_aborted';
    try {
      socket?.destroy(abortError);
    } catch {}
  };
  if (signal) {
    signal.addEventListener('abort', onAbort, { once: true });
  }
  if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
    timer = setTimeout(() => {
      abortError = new Error(`SOCKS5 tunnel timed out after ${timeoutMs}ms`);
      abortError.proxyErrorCode = 'tunnel_timeout';
      try {
        socket?.destroy(abortError);
      } catch {}
    }, timeoutMs);
    timer.unref?.();
  }

  const cleanupGuards = () => {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (signal) {
      signal.removeEventListener('abort', onAbort);
    }
  };

  try {
    socket = await new Promise((resolve, reject) => {
      const s = net.connect({ host: proxyHost, port: proxyPort });
      socket = s;
      try {
        onSocket?.(s);
      } catch {}
      if (abortError) {
        s.destroy();
        reject(abortError);
        return;
      }
      const onErr = (err) => {
        s.destroy();
        reject(abortError || err);
      };
      const onClose = () => {
        s.destroy();
        reject(abortError || new Error('SOCKS5 socket closed before connect'));
      };
      s.once('error', onErr);
      s.once('close', onClose);
      s.once('connect', () => {
        s.off('error', onErr);
        s.off('close', onClose);
        s.on('error', NP_NOOP_SOCKET_ERROR);
        resolve(s);
      });
    });

    const greeting = hasAuth
      ? Buffer.from([0x05, 0x02, 0x00, 0x02])
      : Buffer.from([0x05, 0x01, 0x00]);
    socket.write(greeting);
    const methodReply = await npReadExactBytes(socket, 2);
    if (methodReply[0] !== 0x05) {
      const err = new Error('Target port is not a valid SOCKS5 proxy');
      err.proxyErrorCode = 'socks_invalid';
      throw err;
    }
    if (methodReply[1] === 0xff) {
      const err = new Error('SOCKS5 proxy rejected authentication methods');
      err.proxyErrorCode = 'socks_auth_failed';
      throw err;
    }
    if (methodReply[1] === 0x02) {
      if (!hasAuth) {
        const err = new Error('SOCKS5 proxy requires username/password authentication');
        err.proxyErrorCode = 'socks_auth_failed';
        throw err;
      }
      const userBuf = Buffer.from(rawUser, 'utf8');
      const passBuf = Buffer.from(rawPass, 'utf8');
      if (userBuf.length > 255 || passBuf.length > 255) {
        const err = new Error('SOCKS5 credentials exceed 255 bytes');
        err.proxyErrorCode = 'socks_auth_failed';
        throw err;
      }
      const authReq = Buffer.concat([
        Buffer.from([0x01, userBuf.length]),
        userBuf,
        Buffer.from([passBuf.length]),
        passBuf,
      ]);
      socket.write(authReq);
      const authReply = await npReadExactBytes(socket, 2);
      if (authReply[0] !== 0x01 || authReply[1] !== 0x00) {
        const err = new Error('SOCKS5 username/password authentication failed');
        err.proxyErrorCode = 'socks_auth_failed';
        throw err;
      }
    } else if (methodReply[1] !== 0x00) {
      const err = new Error(`Unsupported SOCKS5 auth method (${methodReply[1]})`);
      err.proxyErrorCode = 'socks_auth_failed';
      throw err;
    }

    const cleanHost = String(targetHost || '').replace(/^\[|\]$/g, '');
    const ipVer = net.isIP(cleanHost);
    let addrPart;
    if (ipVer === 4) {
      const octets = cleanHost.split('.').map((n) => Number(n));
      addrPart = Buffer.from([0x01, octets[0], octets[1], octets[2], octets[3]]);
    } else if (ipVer === 6) {
      const ipv6Bytes = npEncodeIpv6Bytes(cleanHost);
      if (!ipv6Bytes) {
        throw new Error('Invalid SOCKS5 target IPv6 address');
      }
      addrPart = Buffer.concat([Buffer.from([0x04]), ipv6Bytes]);
    } else {
      const hostBuf = Buffer.from(cleanHost, 'utf8');
      if (hostBuf.length === 0 || hostBuf.length > 255) {
        throw new Error('Invalid SOCKS5 target hostname');
      }
      addrPart = Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf]);
    }
    const portBuf = Buffer.allocUnsafe(2);
    portBuf.writeUInt16BE(Number(targetPort), 0);
    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrPart, portBuf]));

    const repHead = await npReadExactBytes(socket, 4);
    if (repHead[0] !== 0x05 || repHead[1] !== 0x00) {
      const err = new Error(`SOCKS5 CONNECT failed (code 0x${repHead[1].toString(16).padStart(2, '0')})`);
      err.proxyErrorCode = 'proxy_rejected';
      throw err;
    }
    const atyp = repHead[3];
    if (atyp === 0x01) {
      await npReadExactBytes(socket, 4 + 2);
    } else if (atyp === 0x03) {
      const lenBuf = await npReadExactBytes(socket, 1);
      await npReadExactBytes(socket, lenBuf[0] + 2);
    } else if (atyp === 0x04) {
      await npReadExactBytes(socket, 16 + 2);
    } else {
      throw new Error(`Unsupported SOCKS5 reply address type (${atyp})`);
    }
    cleanupGuards();
    return socket;
  } catch (err) {
    cleanupGuards();
    try {
      socket?.destroy();
    } catch {}
    throw abortError || err;
  }
}

/**
 * 通过 HTTP/HTTPS CONNECT 或 SOCKS5 代理打开指向目标主机的已握手 TLS Socket。
 *
 * @param {{ http: any, https: any, net: any, tls: any }} mods
 * @param {string} targetHost
 * @param {number} targetPort
 * @param {string} proxyUrl
 * @param {{ timeoutMs?: number, tlsOptions?: object|null }} [options]
 * @returns {Promise<any|null>}
 */
export function openNetworkProxyTunnelSocket(
  mods,
  targetHost,
  targetPort,
  proxyUrl,
  { timeoutMs = NP_DEFAULT_TUNNEL_TIMEOUT_MS, tlsOptions = null, signal = undefined } = {}
) {
  const normalizedUrl = normalizeSystemProxyCandidateUrl(proxyUrl);
  if (!normalizedUrl) return Promise.resolve(null);
  const parsedProxy = new URL(normalizedUrl);
  const { http, https, net, tls } = mods;
  const cleanTargetHost = String(targetHost || '').replace(/^\[|\]$/g, '');
  const sniOpts = net && net.isIP(cleanTargetHost) !== 0 ? {} : { servername: cleanTargetHost };
  const connectAuthority = `${formatNetworkProxyHost(cleanTargetHost)}:${targetPort}`;

  return new Promise((resolve, reject) => {
    let settled = false;
    let connectReq = null;
    let rawSocket = null;
    let tlsSocket = null;

    const onAbort = () => {
      fail(signal?.reason instanceof Error ? signal.reason : new Error('Proxy tunnel aborted'));
    };

    const timer =
      Number.isFinite(timeoutMs) && timeoutMs > 0
        ? setTimeout(() => {
            fail(new Error(`Proxy tunnel timed out after ${timeoutMs}ms`));
          }, timeoutMs)
        : null;
    timer?.unref?.();

    function cleanupGuards() {
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
    }

    function fail(err) {
      if (settled) return;
      settled = true;
      cleanupGuards();
      try {
        connectReq?.destroy();
      } catch {}
      try {
        tlsSocket?.destroy();
      } catch {}
      try {
        rawSocket?.destroy();
      } catch {}
      reject(err);
    }

    if (signal?.aborted) {
      onAbort();
      return;
    }
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    function upgradeToTls(sock, headBuf = null) {
      rawSocket = sock;
      sock.on('error', NP_NOOP_SOCKET_ERROR);
      if (headBuf && headBuf.length > 0) {
        sock.unshift(headBuf);
      }
      tlsSocket = tls.connect({
        socket: sock,
        ALPNProtocols: ['http/1.1'],
        ...sniOpts,
        ...(tlsOptions && typeof tlsOptions === 'object' ? tlsOptions : {}),
      });
      tlsSocket.on('error', NP_NOOP_SOCKET_ERROR);
      const onTlsClosed = () => {
        fail(new Error('Proxy closed connection before TLS handshake completed'));
      };
      tlsSocket.once('secureConnect', () => {
        tlsSocket.off('error', fail);
        tlsSocket.off('close', onTlsClosed);
        tlsSocket.off('end', onTlsClosed);
        if (settled) {
          tlsSocket.destroy();
          return;
        }
        settled = true;
        cleanupGuards();
        resolve(tlsSocket);
      });
      tlsSocket.once('error', fail);
      tlsSocket.once('close', onTlsClosed);
      tlsSocket.once('end', onTlsClosed);
    }

    const proto = parsedProxy.protocol.toLowerCase();
    if (proto === 'socks5:' || proto === 'socks5h:') {
      npConnectSocks5RawSocket(net, parsedProxy, cleanTargetHost, targetPort, {
        timeoutMs,
        signal,
        onSocket: (s) => {
          rawSocket = s;
          if (settled) s.destroy();
        },
      })
        .then((sock) => {
          if (settled) {
            sock.destroy();
            return;
          }
          upgradeToTls(sock);
        })
        .catch(fail);
      return;
    }

    const isHttpsProxy = proto === 'https:';
    const proxyTransport = isHttpsProxy ? https : http;
    const headers = { Host: connectAuthority };
    if (parsedProxy.username || parsedProxy.password) {
      const user = npSafeDecodeUriPart(parsedProxy.username);
      const pass = npSafeDecodeUriPart(parsedProxy.password);
      const token = Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
      headers['Proxy-Authorization'] = `Basic ${token}`;
    }

    connectReq = proxyTransport.request({
      hostname: parsedProxy.hostname.replace(/^\[|\]$/g, ''),
      port: Number(parsedProxy.port || (isHttpsProxy ? 443 : 80)),
      method: 'CONNECT',
      path: connectAuthority,
      headers,
    });
    connectReq.on('connect', (res, socket, head) => {
      socket.on('error', NP_NOOP_SOCKET_ERROR);
      if (settled) {
        socket.destroy();
        return;
      }
      if (res.statusCode !== 200) {
        socket.destroy();
        const err = new Error(`Proxy CONNECT failed (${res.statusCode})`);
        err.statusCode = res.statusCode;
        err.proxyErrorCode = res.statusCode === 407 ? 'auth_required_407' : 'proxy_rejected';
        fail(err);
        return;
      }
      upgradeToTls(socket, head);
    });
    connectReq.on('error', fail);
    connectReq.end();
  });
}

/**
 * 通过指定代理执行 HTTPS GET 请求（支持重定向校验、超时、AbortSignal 与体积上限）。
 *
 * @param {string} rawUrl
 * @param {{
 *   proxyUrl: string,
 *   headers?: Record<string, string>,
 *   timeoutMs?: number,
 *   maxBytes?: number,
 *   signal?: AbortSignal,
 *   maxRedirects?: number,
 *   validateUrl?: ((url: URL) => void)|null,
 * }} options
 */
export async function fetchHttpsViaExplicitProxy(
  rawUrl,
  {
    proxyUrl,
    headers = {},
    timeoutMs = 15_000,
    maxBytes = NP_DEFAULT_FETCH_MAX_BYTES,
    signal = undefined,
    maxRedirects = NP_MAX_REDIRECTS,
    validateUrl = null,
  } = {}
) {
  const mods = await loadNpNodeModules();
  const { http, https, net, tls } = mods;
  let currentHref = String(rawUrl || '').trim();
  let activeHeaders = { ...headers };
  const deadlineMs = Date.now() + Math.max(500, Number(timeoutMs) || 15_000);

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    signal?.throwIfAborted?.();
    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Request timeout after ${timeoutMs}ms`);
    }
    const target = new URL(currentHref);
    if (target.protocol !== 'https:') {
      throw new Error(`Unsupported proxied protocol: ${target.protocol}`);
    }
    if (typeof validateUrl === 'function') {
      validateUrl(target);
    }
    const targetPort = Number(target.port || 443);
    const socket = await openNetworkProxyTunnelSocket(
      { http, https, net, tls },
      target.hostname,
      targetPort,
      proxyUrl,
      { timeoutMs: Math.min(remainingMs, 10_000), signal }
    );
    if (!socket) {
      throw new Error('Invalid proxy URL');
    }
    if (signal?.aborted) {
      socket.destroy();
      signal.throwIfAborted();
    }

    let socketConsumed = false;
    const agent = new https.Agent({ keepAlive: false });
    agent.createConnection = () => {
      socketConsumed = true;
      return socket;
    };

    const hopTimeoutMs = Math.max(100, deadlineMs - Date.now());
    const resData = await new Promise((resolve, reject) => {
      let settled = false;
      const onAbort = () => {
        if (!socketConsumed) {
          try {
            socket.destroy();
          } catch {}
        }
        finish(false, signal?.reason || new Error('Request aborted'));
      };
      const finish = (ok, val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener?.('abort', onAbort);
        if (!socketConsumed) {
          try {
            socket.destroy();
          } catch {}
        }
        try {
          agent.destroy();
        } catch {}
        if (ok) resolve(val);
        else reject(val);
      };
      signal?.addEventListener?.('abort', onAbort, { once: true });

      const req = https.request(
        target,
        {
          method: 'GET',
          headers: {
            'User-Agent': 'antigravity-usage-monitor/1.0',
            ...activeHeaders,
          },
          agent,
        },
        (res) => {
          const status = Number(res.statusCode || 0);
          if (
            [301, 302, 303, 307, 308].includes(status) &&
            res.headers?.location &&
            hop < maxRedirects
          ) {
            res.resume();
            try {
              const nextUrl = new URL(String(res.headers.location), target);
              finish(true, { redirectTo: nextUrl.href, nextOrigin: nextUrl.origin });
            } catch (err) {
              finish(false, err);
            }
            return;
          }
          const chunks = [];
          let totalBytes = 0;
          res.on('data', (chunk) => {
            totalBytes += chunk.length;
            if (totalBytes > maxBytes) {
              req.destroy(new Error(`Response exceeds ${maxBytes} bytes`));
              return;
            }
            chunks.push(chunk);
          });
          res.on('error', (err) => finish(false, err));
          res.on('end', () => {
            const buf = Buffer.concat(chunks);
            finish(true, {
              ok: status >= 200 && status < 300,
              status,
              url: target.href,
              headers: res.headers,
              buf,
            });
          });
        }
      );

      const timer = setTimeout(() => {
        req.destroy(new Error(`Request timeout after ${timeoutMs}ms`));
      }, hopTimeoutMs);
      timer.unref?.();

      req.on('error', (err) => finish(false, err));
      req.end();
    });

    if (resData.redirectTo) {
      if (resData.nextOrigin && resData.nextOrigin !== target.origin) {
        const sanitized = {};
        for (const [k, v] of Object.entries(activeHeaders)) {
          const lower = k.toLowerCase();
          if (lower === 'authorization' || lower === 'cookie' || lower === 'proxy-authorization') {
            continue;
          }
          sanitized[k] = v;
        }
        activeHeaders = sanitized;
      }
      currentHref = resData.redirectTo;
      continue;
    }

    return {
      ok: resData.ok,
      status: resData.status,
      url: resData.url,
      headers: resData.headers,
      async text() {
        return resData.buf.toString('utf8');
      },
      async json() {
        return JSON.parse(resData.buf.toString('utf8'));
      },
      async arrayBuffer() {
        return resData.buf.buffer.slice(
          resData.buf.byteOffset,
          resData.buf.byteOffset + resData.buf.byteLength
        );
      },
    };
  }

  throw new Error('Too many redirects');
}

// ---------------------------------------------------------------------------
// 两段式连通性诊断 & 快速端口存活探测
// ---------------------------------------------------------------------------

/**
 * 快速检查代理端口是否正在监听 TCP 连接（重拉前防呆门禁）。
 *
 * @param {string} rawUrl
 * @param {number} [timeoutMs=900]
 * @returns {Promise<{ ok: boolean, reachable: boolean, host: string, port: number, latencyMs: number, errorCode: string, error: string }>}
 */
export async function checkNetworkProxyPortOpen(rawUrl, timeoutMs = 900) {
  const normalized = normalizeNetworkProxyUrl(rawUrl);
  if (!normalized) {
    return {
      ok: false,
      reachable: false,
      host: '',
      port: 0,
      latencyMs: 0,
      errorCode: 'invalid_url',
      error: 'Invalid proxy URL',
    };
  }
  const { net } = await loadNpNodeModules();
  const parsed = new URL(normalized);
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const port = parsed.port ? Number(parsed.port) : npDefaultPortForProtocol(parsed.protocol);
  const startedAt = Date.now();

  return new Promise((resolve) => {
    let settled = false;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {}
      resolve({
        ...res,
        host,
        port,
        latencyMs: Math.max(0, Date.now() - startedAt),
      });
    };
    const socket = net.createConnection({ host, port });
    socket.setTimeout(timeoutMs);
    socket.once('connect', () =>
      finish({ ok: true, reachable: true, errorCode: '', error: '' })
    );
    socket.once('timeout', () =>
      finish({
        ok: false,
        reachable: false,
        errorCode: 'port_timeout',
        error: `Proxy port ${host}:${port} timed out`,
      })
    );
    socket.once('error', (err) =>
      finish({
        ok: false,
        reachable: false,
        errorCode: err?.code === 'ECONNREFUSED' ? 'port_refused' : 'port_error',
        error: `Cannot connect to ${host}:${port} (${err?.code || err?.message || 'error'})`,
      })
    );
  });
}

async function probeHttpConnectTunnel(
  mods,
  parsed,
  { host, port, targetHost, targetPort, timeoutMs }
) {
  const { net, tls } = mods;
  return new Promise((resolve) => {
    let settled = false;
    const startedAt = Date.now();
    const finish = (res) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {}
      resolve({ ...res, tunnelLatencyMs: Math.max(0, Date.now() - startedAt) });
    };
    const isIpHost = net.isIP(host) !== 0;
    const socket =
      parsed.protocol === 'https:'
        ? tls.connect({ host, port, ...(isIpHost ? {} : { servername: host }) })
        : net.createConnection({ host, port });
    socket.setTimeout(timeoutMs);

    const onConnected = () => {
      const authority = `${formatNetworkProxyHost(targetHost)}:${targetPort}`;
      const lines = [
        `CONNECT ${authority} HTTP/1.1`,
        `Host: ${authority}`,
        'Proxy-Connection: keep-alive',
      ];
      if (parsed.username || parsed.password) {
        const creds = `${npSafeDecodeUriPart(parsed.username)}:${npSafeDecodeUriPart(parsed.password)}`;
        lines.push(`Proxy-Authorization: Basic ${Buffer.from(creds, 'utf8').toString('base64')}`);
      }
      socket.write(`${lines.join('\r\n')}\r\n\r\n`);
    };

    if (parsed.protocol === 'https:') socket.once('secureConnect', onConnected);
    else socket.once('connect', onConnected);

    let buffer = '';
    socket.on('data', (chunk) => {
      buffer += chunk.toString('latin1');
      const idx = buffer.indexOf('\r\n');
      if (idx === -1) {
        if (buffer.length > 4096) {
          finish({
            tunnelOk: false,
            statusCode: 0,
            errorCode: 'invalid_response',
            error: 'Proxy returned an invalid HTTP response header',
          });
        }
        return;
      }
      const statusLine = buffer.slice(0, idx).trim();
      const match = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})(?:\s+(.*))?$/i);
      if (!match) {
        finish({
          tunnelOk: false,
          statusCode: 0,
          errorCode: 'invalid_response',
          error: `Unexpected proxy response: ${statusLine.slice(0, 64)}`,
        });
        return;
      }
      const code = Number(match[1]);
      if (code >= 200 && code < 300) {
        finish({ tunnelOk: true, statusCode: code, errorCode: '', error: '' });
      } else if (code === 407) {
        finish({
          tunnelOk: false,
          statusCode: code,
          errorCode: 'auth_required_407',
          error: 'Proxy requires authentication (HTTP 407)',
        });
      } else {
        finish({
          tunnelOk: false,
          statusCode: code,
          errorCode: 'proxy_rejected',
          error: `Proxy rejected CONNECT tunnel (HTTP ${code})`,
        });
      }
    });

    socket.once('timeout', () =>
      finish({
        tunnelOk: false,
        statusCode: 0,
        errorCode: 'tunnel_timeout',
        error: `Proxy tunnel timed out (${host}:${port})`,
      })
    );
    socket.once('error', (err) =>
      finish({
        tunnelOk: false,
        statusCode: 0,
        errorCode: 'tunnel_error',
        error: `Proxy tunnel error (${err?.code || err?.message || 'error'})`,
      })
    );
    const onClosedEarly = () =>
      finish({
        tunnelOk: false,
        statusCode: 0,
        errorCode: 'tunnel_closed',
        error: 'Proxy closed connection before completing CONNECT',
      });
    socket.once('end', onClosedEarly);
    socket.once('close', onClosedEarly);
  });
}

async function probeSocks5Tunnel(
  mods,
  parsed,
  { targetHost, targetPort, timeoutMs }
) {
  const startedAt = Date.now();
  let sock = null;
  try {
    sock = await npConnectSocks5RawSocket(mods.net, parsed, targetHost, targetPort, {
      timeoutMs,
    });
    try {
      sock?.destroy();
    } catch {}
    return {
      tunnelOk: true,
      statusCode: 0,
      tunnelLatencyMs: Math.max(0, Date.now() - startedAt),
      errorCode: '',
      error: '',
    };
  } catch (err) {
    try {
      sock?.destroy();
    } catch {}
    return {
      tunnelOk: false,
      statusCode: 0,
      tunnelLatencyMs: Math.max(0, Date.now() - startedAt),
      errorCode: err?.proxyErrorCode || 'tunnel_error',
      error: String(err?.message || 'SOCKS5 tunnel failed'),
    };
  }
}

/**
 * 两段式代理诊断：
 * Stage 1：TCP 端口可达性与延迟；
 * Stage 2：真实协议握手（HTTP CONNECT / SOCKS5 远程域名 CONNECT）直达目标主机。
 *
 * @param {string} rawUrl
 * @param {{ timeoutMs?: number, targetHost?: string, targetPort?: number }} [options]
 */
export async function probeNetworkProxyDiagnostics(
  rawUrl,
  {
    timeoutMs = 4500,
    targetHost = NETWORK_PROXY_DEFAULT_PROBE_HOST,
    targetPort = NETWORK_PROXY_DEFAULT_PROBE_PORT,
  } = {}
) {
  const normalized = normalizeNetworkProxyUrl(rawUrl);
  if (!normalized) {
    return {
      ok: false,
      stage: 'validate',
      tcpOk: false,
      tcpLatencyMs: 0,
      tunnelOk: false,
      tunnelLatencyMs: 0,
      statusCode: 0,
      displayUrl: '',
      targetHost,
      targetPort,
      errorCode: 'invalid_url',
      error: 'Invalid proxy URL',
    };
  }

  const displayUrl = maskNetworkProxyUrl(normalized);
  const tcpCheck = await checkNetworkProxyPortOpen(normalized, Math.min(timeoutMs, 1500));
  if (!tcpCheck.ok) {
    return {
      ok: false,
      stage: 'tcp',
      tcpOk: false,
      tcpLatencyMs: tcpCheck.latencyMs,
      tunnelOk: false,
      tunnelLatencyMs: 0,
      statusCode: 0,
      displayUrl,
      host: tcpCheck.host,
      port: tcpCheck.port,
      targetHost,
      targetPort,
      errorCode: tcpCheck.errorCode,
      error: tcpCheck.error,
    };
  }

  const mods = await loadNpNodeModules();
  const parsed = new URL(normalized);
  const proto = parsed.protocol.toLowerCase();
  const tunnelRes =
    proto === 'socks5:' || proto === 'socks5h:'
      ? await probeSocks5Tunnel(mods, parsed, {
          targetHost,
          targetPort,
          timeoutMs,
        })
      : await probeHttpConnectTunnel(mods, parsed, {
          host: tcpCheck.host,
          port: tcpCheck.port,
          targetHost,
          targetPort,
          timeoutMs,
        });

  return {
    ok: Boolean(tunnelRes.tunnelOk),
    stage: tunnelRes.tunnelOk ? 'ok' : 'tunnel',
    tcpOk: true,
    tcpLatencyMs: tcpCheck.latencyMs,
    tunnelOk: Boolean(tunnelRes.tunnelOk),
    tunnelLatencyMs: tunnelRes.tunnelLatencyMs,
    statusCode: tunnelRes.statusCode || 0,
    displayUrl,
    host: tcpCheck.host,
    port: tcpCheck.port,
    targetHost,
    targetPort,
    errorCode: tunnelRes.errorCode || '',
    error: tunnelRes.error || '',
  };
}

// ---------------------------------------------------------------------------
// 宿主启动代理规格 (`HostLaunchProxyProfile`) 与运行时状态比对
// ---------------------------------------------------------------------------

/**
 * 生成 Chromium `--proxy-server` 与 `--proxy-bypass-list` 参数数组。
 * - 自动剥离认证信息（Chromium 命令行参数不接受明文凭据）；
 * - 将 `socks5h://` 转为 Chromium 识别的 `socks5://`；
 * - 将 IPv6 `::1` 转为 `[::1]` 并以 `;` 拼接。
 *
 * @param {string} proxyUrl
 * @param {string} [bypassList=DEFAULT_NETWORK_PROXY_BYPASS]
 * @returns {{ server: string, bypassList: string, args: string[] }}
 */
export function buildChromiumProxyArgs(proxyUrl, bypassList = DEFAULT_NETWORK_PROXY_BYPASS) {
  const normalized = normalizeNetworkProxyUrl(proxyUrl);
  if (!normalized) {
    return { server: '', bypassList: '', args: [] };
  }
  const parsed = new URL(normalized);
  const scheme = parsed.protocol === 'socks5h:' ? 'socks5:' : parsed.protocol;
  const host = formatNetworkProxyHost(parsed.hostname);
  const port = parsed.port ? `:${parsed.port}` : '';
  const server = `${scheme}//${host}${port}`;
  const cleanBypass = normalizeNetworkProxyBypass(bypassList);
  const chromiumBypass = cleanBypass
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
    .map((item) => (item === '::1' ? '[::1]' : item))
    .join(';');
  return {
    server,
    bypassList: chromiumBypass,
    args: [`--proxy-server=${server}`, `--proxy-bypass-list=${chromiumBypass}`],
  };
}

function npHasHttp2ClientDisabled(godebug = '') {
  return String(godebug || '')
    .split(',')
    .map((tok) => tok.trim())
    .includes('http2client=0');
}

/**
 * 按逗号 token 粒度安全合并或移除 `GODEBUG` 中的 `http2client=0`，绝不覆盖用户已有的其他 `GODEBUG` 项。
 *
 * @param {string} [existingGodebug='']
 * @param {boolean} [enable=false]
 * @returns {string}
 */
export function mergeGodebugForceHttp1(existingGodebug = '', enable = false) {
  const tokens = String(existingGodebug || '')
    .split(',')
    .map((tok) => tok.trim())
    .filter((tok) => tok && tok !== 'http2client=0');
  if (enable) {
    tokens.push('http2client=0');
  }
  return tokens.join(',');
}

/**
 * 在目标环境对象上统一应用或清理托管代理环境变量（复用在桌面重拉、切号与 git 更新链路）。
 *
 * @param {Record<string, string|undefined>} targetEnv
 * @param {ReturnType<typeof buildHostLaunchProxyProfile>|null|undefined} profile
 * @param {{ hadManagedInEnv?: boolean }} [options]
 */
export function applyOrClearManagedProxyEnv(
  targetEnv,
  profile,
  { hadManagedInEnv = false } = {}
) {
  if (!targetEnv || typeof targetEnv !== 'object') return targetEnv;
  if (profile?.active && profile?.url) {
    const nextGodebug = mergeGodebugForceHttp1(targetEnv.GODEBUG, Boolean(profile.forceHttp1));
    for (const [k, v] of Object.entries(profile.envSet || {})) {
      if (k === 'GODEBUG') continue;
      targetEnv[k] = String(v);
    }
    if (nextGodebug) {
      targetEnv.GODEBUG = nextGodebug;
    } else {
      delete targetEnv.GODEBUG;
    }
    return targetEnv;
  }
  if (profile?.clearManaged && hadManagedInEnv) {
    for (const key of MANAGED_PROXY_ENV_KEYS) {
      delete targetEnv[key];
    }
    delete targetEnv[NETWORK_PROXY_MANAGED_ENV_KEY];
    const nextGodebug = mergeGodebugForceHttp1(targetEnv.GODEBUG, false);
    if (nextGodebug) {
      targetEnv.GODEBUG = nextGodebug;
    } else {
      delete targetEnv.GODEBUG;
    }
  }
  return targetEnv;
}

/**
 * 统一从配置对象解析当前宿主启动代理规格（在 `system` 模式下按需即时探测真实系统代理）。
 *
 * @param {Record<string, unknown>|null|undefined} settings
 * @param {{
 *   platform?: string,
 *   env?: Record<string, string|undefined>,
 *   execFileFn?: Function|null,
 *   forceRefresh?: boolean,
 *   detectSystemProxyFn?: Function|null,
 * }} [options]
 */
export async function resolveHostLaunchProxyProfileForSettings(
  settings = {},
  {
    platform = process.platform,
    env = process.env,
    execFileFn = null,
    forceRefresh = true,
    detectSystemProxyFn = null,
  } = {}
) {
  let systemProxyUrl = '';
  if (
    isNetworkProxyGateOpen(settings) &&
    normalizeNetworkProxyMode(settings?.networkProxyMode) === 'system'
  ) {
    const snap =
      typeof detectSystemProxyFn === 'function'
        ? await detectSystemProxyFn({ platform, env, forceRefresh }).catch(() => null)
        : await detectOsSystemProxySnapshot({
            platform,
            env,
            execFileFn,
            forceRefresh,
          }).catch(() => null);
    systemProxyUrl = typeof snap === 'string' ? snap : String(snap?.url || '');
  }
  const profile = buildHostLaunchProxyProfile(settings, { systemProxyUrl });
  return { profile, systemProxyUrl };
}

function npHashProxyUrlForSpec(effectiveUrl) {
  return createHash('sha256').update(String(effectiveUrl || '')).digest('hex').slice(0, 16);
}

function npPsSingleQuote(val) {
  return `'${String(val ?? '').replace(/'/g, "''")}'`;
}

function npShSingleQuote(val) {
  return `'${String(val ?? '').replace(/'/g, "'\\''")}'`;
}

/**
 * 构建 `agy` CLI 终端可一键复制的代理环境变量导出片段（PowerShell 与 POSIX Bash/Zsh）。
 *
 * @param {{ active: boolean, url: string, bypass: string, forceHttp1: boolean }} profile
 * @returns {{ powershell: string, bash: string }|null}
 */
export function buildCliProxyEnvSnippets(profile) {
  if (!profile?.active || !profile.displayUrl) return null;
  const u = profile.displayUrl;
  const b = profile.bypass || DEFAULT_NETWORK_PROXY_BYPASS;
  const psLines = [
    `$env:HTTP_PROXY=${npPsSingleQuote(u)}`,
    `$env:HTTPS_PROXY=${npPsSingleQuote(u)}`,
    `$env:ALL_PROXY=${npPsSingleQuote(u)}`,
    `$env:NO_PROXY=${npPsSingleQuote(b)}`,
    ...(profile.forceHttp1 ? ["$env:GODEBUG='http2client=0'"] : []),
  ];
  const shExports = [
    `HTTP_PROXY=${npShSingleQuote(u)}`,
    `HTTPS_PROXY=${npShSingleQuote(u)}`,
    `ALL_PROXY=${npShSingleQuote(u)}`,
    `NO_PROXY=${npShSingleQuote(b)}`,
    ...(profile.forceHttp1 ? ["GODEBUG='http2client=0'"] : []),
  ];
  return {
    powershell: psLines.join('; '),
    bash: `export ${shExports.join(' ')}`,
  };
}

/**
 * 根据偏好设置与系统代理快照构建统一的宿主启动代理规格 (`HostLaunchProxyProfile`)。
 * 严格受 `developerModeEnabled` 闸门约束：关闭开发者模式后始终产出 `active: false, clearManaged: true`。
 *
 * @param {Record<string, unknown>|null|undefined} settings
 * @param {{ systemProxyUrl?: string }} [options]
 */
export function buildHostLaunchProxyProfile(settings = {}, { systemProxyUrl = '' } = {}) {
  const devOpen = isNetworkProxyGateOpen(settings);
  const mode = devOpen ? normalizeNetworkProxyMode(settings?.networkProxyMode) : 'off';
  const bypass = normalizeNetworkProxyBypass(settings?.networkProxyBypass);
  const forceHttp1 = Boolean(devOpen && settings?.networkProxyForceHttp1 === true);
  const manualUrl = normalizeNetworkProxyUrl(settings?.networkProxyUrl);
  const resolvedSysUrl = normalizeSystemProxyCandidateUrl(systemProxyUrl);

  const effectiveUrl = mode === 'manual' ? manualUrl : mode === 'system' ? resolvedSysUrl : '';
  const active = Boolean(devOpen && mode !== 'off' && effectiveUrl);

  if (!active) {
    return {
      active: false,
      clearManaged: true,
      mode,
      url: '',
      displayUrl: '',
      bypass,
      forceHttp1: false,
      specKey: '',
      chromiumServer: '',
      chromiumBypass: '',
      chromiumArgs: [],
      envSet: {},
      clearGodebugIfHttp1: true,
    };
  }

  const chromium = buildChromiumProxyArgs(effectiveUrl, bypass);
  const specKey = `${mode}|${npHashProxyUrlForSpec(effectiveUrl)}|${bypass}|${forceHttp1 ? 'h1' : 'auto'}`;
  const envSet = {
    HTTP_PROXY: effectiveUrl,
    HTTPS_PROXY: effectiveUrl,
    ALL_PROXY: effectiveUrl,
    http_proxy: effectiveUrl,
    https_proxy: effectiveUrl,
    all_proxy: effectiveUrl,
    NO_PROXY: bypass,
    no_proxy: bypass,
    [NETWORK_PROXY_MANAGED_ENV_KEY]: specKey,
    ...(forceHttp1 ? { GODEBUG: 'http2client=0' } : {}),
  };

  return {
    active: true,
    clearManaged: false,
    mode,
    url: effectiveUrl,
    displayUrl: maskNetworkProxyUrl(effectiveUrl),
    bypass,
    forceHttp1,
    specKey,
    chromiumServer: chromium.server,
    chromiumBypass: chromium.bypassList,
    chromiumArgs: chromium.args,
    envSet,
    clearGodebugIfHttp1: !forceHttp1,
  };
}

/**
 * 比对当前保存的代理配置、操作系统真实系统代理以及当前宿主的运行环境变量，
 * 产出面向 UI 展示与状态横幅的纯净脱敏状态对象。
 *
 * @param {Record<string, unknown>|null|undefined} settings
 * @param {{
 *   env?: Record<string, string|undefined>,
 *   platform?: string,
 *   systemProxyUrl?: string,
 *   isRemote?: boolean,
 * }} [options]
 */
export function inspectNetworkProxyRuntime(
  settings = {},
  { env = process.env, platform = process.platform, systemProxyUrl = '', isRemote = false } = {}
) {
  const developerModeEnabled = isNetworkProxyGateOpen(settings);
  const mode = developerModeEnabled ? normalizeNetworkProxyMode(settings?.networkProxyMode) : 'off';
  const normalizedSysUrl = normalizeSystemProxyCandidateUrl(systemProxyUrl);
  const profile = buildHostLaunchProxyProfile(settings, { systemProxyUrl: normalizedSysUrl });
  const managedSpec = String(env?.[NETWORK_PROXY_MANAGED_ENV_KEY] || '').trim();
  const managedByPlugin = Boolean(managedSpec);
  const rawActiveUrl =
    env?.HTTPS_PROXY ||
    env?.https_proxy ||
    env?.HTTP_PROXY ||
    env?.http_proxy ||
    env?.ALL_PROXY ||
    env?.all_proxy ||
    '';
  const activeUrlNormalized = normalizeSystemProxyCandidateUrl(rawActiveUrl);
  const activeForceHttp1 = npHasHttp2ClientDisabled(env?.GODEBUG || '');

  const base = {
    developerModeEnabled,
    supported: !isRemote,
    canRelaunch: !isRemote,
    platform,
    mode,
    configured: profile.active,
    configuredUrl: profile.displayUrl,
    configuredBypass: profile.bypass,
    configuredForceHttp1: profile.forceHttp1,
    systemProxyDetected: maskNetworkProxyUrl(normalizedSysUrl),
    active: Boolean(activeUrlNormalized),
    activeUrl: maskNetworkProxyUrl(activeUrlNormalized),
    activeForceHttp1,
    managedByPlugin,
    cliSnippets: buildCliProxyEnvSnippets(profile),
  };

  if (isRemote) {
    return { ...base, state: 'unsupported_remote', mismatch: false };
  }

  if (mode === 'system' && !normalizedSysUrl) {
    return {
      ...base,
      state: managedByPlugin ? 'needs_restore' : 'system_unavailable',
      mismatch: managedByPlugin,
    };
  }

  if (!profile.active) {
    if (managedByPlugin) {
      return { ...base, state: 'needs_restore', mismatch: true };
    }
    return { ...base, state: 'disabled', mismatch: false };
  }

  const exactManagedMatch = managedByPlugin && managedSpec === profile.specKey;
  const externalEnvMatch =
    !managedByPlugin &&
    Boolean(activeUrlNormalized) &&
    activeUrlNormalized === profile.url &&
    (!profile.forceHttp1 || activeForceHttp1);

  if (exactManagedMatch || externalEnvMatch) {
    return {
      ...base,
      active: true,
      activeUrl: maskNetworkProxyUrl(activeUrlNormalized || profile.url),
      activeForceHttp1: managedByPlugin ? profile.forceHttp1 : activeForceHttp1,
      state: 'active',
      mismatch: false,
    };
  }

  const state = managedByPlugin || activeUrlNormalized ? 'config_changed' : 'not_applied';
  return {
    ...base,
    state,
    mismatch: true,
  };
}
