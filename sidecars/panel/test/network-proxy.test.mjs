import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EventEmitter } from 'node:events';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { backendHarness } from './backend-harness.mjs';
import { createMockDom } from './mock-dom.mjs';

import {
  DEFAULT_NETWORK_PROXY_BYPASS,
  formatNetworkProxyHost,
  isNetworkProxyFeatureActive,
  isNetworkProxyGateOpen,
  isValidNetworkProxyBypass,
  maskNetworkProxyUrl,
  normalizeNetworkProxyBypass,
  normalizeNetworkProxyMode,
  normalizeNetworkProxyUrl,
} from '../shared/settings-normalization.mjs';

import { normalizeFullSettings } from '../backend/settings-schema.mjs';

import {
  NETWORK_PROXY_MANAGED_ENV_KEY,
  applyOrClearManagedProxyEnv,
  buildChromiumProxyArgs,
  buildCliProxyEnvSnippets,
  buildHostLaunchProxyProfile,
  checkNetworkProxyPortOpen,
  clearOsSystemProxyCache,
  detectOsSystemProxySnapshot,
  detectSystemHttpsProxy,
  inspectNetworkProxyRuntime,
  mergeGodebugForceHttp1,
  normalizeSystemProxyCandidateUrl,
  openNetworkProxyTunnelSocket,
  parseDarwinScutilProxyOutput,
  parseLinuxGsettingsProxyOutput,
  parseWindowsProxyServerValue,
  probeNetworkProxyDiagnostics,
  resolveEffectivePluginProxyUrl,
  shouldNetworkProxyBypassHost,
} from '../backend/network-proxy.mjs';

import {
  buildWindowsRelaunchInnerScript,
  triggerDesktopHostRelaunch,
} from '../backend/desktop-launcher-config.mjs';

import { runPosixCredentialStore } from '../backend/account-keyring-store.mjs';
import { createStandaloneWebServer } from '../backend/standalone-server.mjs';

import {
  buildExportableSettingsJson,
  parseImportedSettingsJson,
} from '../src/core/settingsBackup.js';

function listenEphemeral(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      const addr = server.address();
      resolve(addr.port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    try {
      server.close(() => resolve());
    } catch {
      resolve();
    }
  });
}

test('network proxy normalization, password-only auth, CIDR bypass, GODEBUG merge, and settings backup exclusion', () => {
  assert.equal(normalizeNetworkProxyMode('system'), 'system');
  assert.equal(normalizeNetworkProxyMode('MANUAL'), 'manual');
  assert.equal(normalizeNetworkProxyMode('invalid'), 'off');

  assert.equal(formatNetworkProxyHost('::1'), '[::1]');
  assert.equal(formatNetworkProxyHost('[::1]'), '[::1]');
  assert.equal(formatNetworkProxyHost('127.0.0.1'), '127.0.0.1');

  // Strict explicit-scheme URL normalization for user settings
  assert.equal(normalizeNetworkProxyUrl('http://127.0.0.1:7890'), 'http://127.0.0.1:7890');
  assert.equal(normalizeNetworkProxyUrl('SOCKS5://127.0.0.1:7891/'), 'socks5://127.0.0.1:7891');
  assert.equal(normalizeNetworkProxyUrl('http://user:pass@127.0.0.1:8080'), 'http://user:pass@127.0.0.1:8080');
  // Password-only credentials preserved and masked properly
  assert.equal(normalizeNetworkProxyUrl('http://:onlypass@127.0.0.1:8080'), 'http://:onlypass@127.0.0.1:8080');
  assert.equal(maskNetworkProxyUrl('http://:onlypass@127.0.0.1:8080'), 'http://***@127.0.0.1:8080');
  assert.equal(normalizeNetworkProxyUrl('http://[::1]:7890'), 'http://[::1]:7890');
  assert.equal(normalizeNetworkProxyUrl('127.0.0.1:7890'), '');
  assert.equal(normalizeNetworkProxyUrl('ftp://127.0.0.1:21'), '');
  assert.equal(normalizeNetworkProxyUrl('http://127.0.0.1:7890;whoami'), '');
  assert.equal(normalizeNetworkProxyUrl('http://127.0.0.1:7890/path'), '');

  // OS candidate parser tolerates bare host:port & socks://
  assert.equal(normalizeSystemProxyCandidateUrl('127.0.0.1:7890'), 'http://127.0.0.1:7890');
  assert.equal(normalizeSystemProxyCandidateUrl('socks://127.0.0.1:1080'), 'socks5://127.0.0.1:1080');

  assert.equal(maskNetworkProxyUrl('http://alice:secret@127.0.0.1:7890'), 'http://***@127.0.0.1:7890');
  assert.equal(maskNetworkProxyUrl('socks5://127.0.0.1:7891'), 'socks5://127.0.0.1:7891');

  assert.equal(normalizeNetworkProxyBypass(''), DEFAULT_NETWORK_PROXY_BYPASS);
  assert.equal(
    normalizeNetworkProxyBypass('*.corp.local, 10.0.0.0/8, localhost'),
    'localhost,127.0.0.1,::1,*.corp.local,10.0.0.0/8'
  );
  assert.equal(isValidNetworkProxyBypass('localhost,*.corp.local'), true);
  assert.equal(isValidNetworkProxyBypass('localhost,"bad;entry"'), false);
  // Unsafe shell/quote characters fall back safely to loopback defaults
  assert.equal(normalizeNetworkProxyBypass('localhost,"bad;entry"'), DEFAULT_NETWORK_PROXY_BYPASS);

  const normalizedBypass = normalizeNetworkProxyBypass('*.corp.local, 10.0.0.0/8');
  assert.equal(shouldNetworkProxyBypassHost('localhost', normalizedBypass), true);
  assert.equal(shouldNetworkProxyBypassHost('127.0.0.1', normalizedBypass), true);
  assert.equal(shouldNetworkProxyBypassHost('::1', normalizedBypass), true);
  assert.equal(shouldNetworkProxyBypassHost('10.24.0.5', normalizedBypass), true);
  assert.equal(shouldNetworkProxyBypassHost('11.24.0.5', normalizedBypass), false);
  assert.equal(shouldNetworkProxyBypassHost('api.corp.local', 'localhost,.corp.local'), true);
  assert.equal(shouldNetworkProxyBypassHost('daily-cloudcode-pa.googleapis.com', 'localhost,.corp.local'), false);

  // Token-safe GODEBUG merging preserves pre-existing flags
  assert.equal(mergeGodebugForceHttp1('netdns=go', true), 'netdns=go,http2client=0');
  assert.equal(mergeGodebugForceHttp1('netdns=go,http2client=0', true), 'netdns=go,http2client=0');
  assert.equal(mergeGodebugForceHttp1('netdns=go,http2client=0', false), 'netdns=go');
  assert.equal(mergeGodebugForceHttp1('http2client=0', false), '');

  // Developer Mode gate cascades networkProxyMode back to off while retaining saved manual URL
  const locked = normalizeFullSettings({
    developerModeEnabled: false,
    networkProxyMode: 'manual',
    networkProxyUrl: 'http://127.0.0.1:7890',
    networkProxyBypass: 'localhost,*.internal',
    networkProxyForceHttp1: true,
  });
  assert.equal(isNetworkProxyGateOpen(locked), false);
  assert.equal(isNetworkProxyFeatureActive(locked), false);
  assert.equal(locked.networkProxyMode, 'off');
  assert.equal(locked.networkProxyUrl, 'http://127.0.0.1:7890');
  assert.equal(locked.networkProxyForceHttp1, true);

  const unlocked = normalizeFullSettings({
    developerModeEnabled: true,
    networkProxyMode: 'manual',
    networkProxyUrl: 'http://127.0.0.1:7890',
  });
  assert.equal(isNetworkProxyGateOpen(unlocked), true);
  assert.equal(isNetworkProxyFeatureActive(unlocked), true);
  assert.equal(unlocked.networkProxyMode, 'manual');

  // Portable settings backup intentionally excludes machine-local proxy fields
  const exportedJson = buildExportableSettingsJson(unlocked);
  assert.equal(exportedJson.includes('networkProxyMode'), false);
  assert.equal(exportedJson.includes('networkProxyUrl'), false);
  const imported = parseImportedSettingsJson(
    JSON.stringify({
      version: 1,
      settings: {
        language: 'zh-CN',
        networkProxyMode: 'manual',
        networkProxyUrl: 'http://127.0.0.1:7890',
      },
    })
  );
  assert.equal(imported.ok, true);
  assert.equal('networkProxyMode' in imported.patch, false);
  assert.equal('networkProxyUrl' in imported.patch, false);
});

test('OS system proxy parsers (Win/macOS/Linux @as []), hashed specKey, managed env anti-pollution, and runtime state machine', async () => {
  // Windows ProxyServer registry parser
  assert.equal(parseWindowsProxyServerValue('127.0.0.1:7890'), 'http://127.0.0.1:7890');
  assert.equal(
    parseWindowsProxyServerValue('http=127.0.0.1:7890;https=127.0.0.1:7891'),
    'http://127.0.0.1:7891'
  );
  assert.equal(parseWindowsProxyServerValue('socks=127.0.0.1:10808'), 'socks5://127.0.0.1:10808');

  // macOS scutil --proxy parser returns { url, bypass }
  const macOut = [
    '<dictionary> {',
    '  HTTPEnable : 1',
    '  HTTPPort : 7890',
    '  HTTPProxy : 127.0.0.1',
    '  HTTPSEnable : 1',
    '  HTTPSPort : 7891',
    '  HTTPSProxy : 127.0.0.1',
    '}',
  ].join('\n');
  assert.equal(parseDarwinScutilProxyOutput(macOut).url, 'http://127.0.0.1:7891');
  const macSocksOnly = [
    '<dictionary> {',
    '  HTTPEnable : 0',
    '  HTTPSEnable : 0',
    '  SOCKSEnable : 1',
    '  SOCKSPort : 1080',
    '  SOCKSProxy : 127.0.0.1',
    '}',
  ].join('\n');
  assert.equal(parseDarwinScutilProxyOutput(macSocksOnly).url, 'socks5://127.0.0.1:1080');

  // Linux gsettings list-recursively parser handles GVariant @as [] empty ignore-hosts cleanly
  const linuxGsettings = [
    "org.gnome.system.proxy mode 'manual'",
    "org.gnome.system.proxy ignore-hosts @as []",
    "org.gnome.system.proxy.https host '127.0.0.1'",
    'org.gnome.system.proxy.https port 7890',
  ].join('\n');
  assert.deepEqual(parseLinuxGsettingsProxyOutput(linuxGsettings), {
    url: 'http://127.0.0.1:7890',
    bypass: '',
  });

  // detectOsSystemProxySnapshot AND detectSystemHttpsProxy both ignore our own managed env vars
  clearOsSystemProxyCache();
  const failExecFile = (_cmd, _args, _opts, cb) => cb(new Error('no gsettings'));
  const managedEnv = {
    HTTPS_PROXY: 'http://127.0.0.1:7890',
    [NETWORK_PROXY_MANAGED_ENV_KEY]: 'manual|0123456789abcdef|localhost,127.0.0.1,::1|auto',
  };
  const snapManaged = await detectOsSystemProxySnapshot({
    forceRefresh: true,
    platform: 'linux',
    execFileFn: failExecFile,
    env: managedEnv,
  });
  assert.equal(snapManaged.url, '');
  assert.equal(snapManaged.source, 'none');

  const sysHttpsManaged = await detectSystemHttpsProxy('daily-cloudcode-pa.googleapis.com', {
    platform: 'linux',
    execFileFn: failExecFile,
    env: managedEnv,
  });
  assert.equal(sysHttpsManaged, '');

  const snapExternalEnv = await detectOsSystemProxySnapshot({
    forceRefresh: true,
    platform: 'linux',
    execFileFn: failExecFile,
    env: {
      HTTPS_PROXY: 'http://127.0.0.1:9090',
    },
  });
  assert.equal(snapExternalEnv.url, 'http://127.0.0.1:9090');
  assert.equal(snapExternalEnv.source, 'env');

  // Chromium flags strip credentials, map socks5h -> socks5, and bracket IPv6
  const chromium = buildChromiumProxyArgs('socks5h://alice:pw@[::1]:7891', 'localhost,*.local');
  assert.equal(chromium.server, 'socks5://[::1]:7891');
  assert.deepEqual(chromium.args, [
    '--proxy-server=socks5://[::1]:7891',
    '--proxy-bypass-list=localhost;127.0.0.1;[::1];*.local',
  ]);

  // Host launch profile hashes URL in specKey (zero plaintext credentials) & masks CLI snippets
  const settingsManual = {
    developerModeEnabled: true,
    networkProxyMode: 'manual',
    networkProxyUrl: 'http://alice:supersecret@127.0.0.1:7890',
    networkProxyBypass: 'localhost,*.corp',
    networkProxyForceHttp1: true,
  };
  const profile = buildHostLaunchProxyProfile(settingsManual);
  assert.equal(profile.active, true);
  assert.equal(profile.displayUrl, 'http://***@127.0.0.1:7890');
  assert.equal(profile.specKey.includes('supersecret'), false, 'specKey hashes URL without plaintext secrets');
  assert.equal(profile.envSet.HTTPS_PROXY, 'http://alice:supersecret@127.0.0.1:7890');
  assert.equal(profile.envSet.GODEBUG, 'http2client=0');
  assert.ok(profile.chromiumArgs.includes('--proxy-server=http://127.0.0.1:7890'));
  const snippets = buildCliProxyEnvSnippets(profile);
  assert.equal(snippets.bash.includes('supersecret'), false);
  assert.equal(snippets.powershell.includes('supersecret'), false);
  assert.equal(snippets.bash.includes('http://***@127.0.0.1:7890'), true);
  assert.equal(snippets.powershell.includes('GODEBUG'), true);

  // applyOrClearManagedProxyEnv merges and restores GODEBUG tokens cleanly
  const envTarget = { GODEBUG: 'netdns=go' };
  applyOrClearManagedProxyEnv(envTarget, profile);
  assert.equal(envTarget.GODEBUG, 'netdns=go,http2client=0');
  applyOrClearManagedProxyEnv(
    envTarget,
    { active: false, clearManaged: true },
    { hadManagedInEnv: true }
  );
  assert.equal(envTarget.HTTPS_PROXY, undefined);
  assert.equal(envTarget[NETWORK_PROXY_MANAGED_ENV_KEY], undefined);
  assert.equal(envTarget.GODEBUG, 'netdns=go');

  // Runtime state transitions
  const stNotApplied = inspectNetworkProxyRuntime(settingsManual, { env: {} });
  assert.equal(stNotApplied.state, 'not_applied');
  assert.equal(stNotApplied.mismatch, true);

  const stActive = inspectNetworkProxyRuntime(settingsManual, {
    env: {
      [NETWORK_PROXY_MANAGED_ENV_KEY]: profile.specKey,
      HTTPS_PROXY: profile.url,
    },
  });
  assert.equal(stActive.state, 'active');
  assert.equal(stActive.mismatch, false);

  const stChanged = inspectNetworkProxyRuntime(
    { ...settingsManual, networkProxyUrl: 'http://127.0.0.1:7899' },
    {
      env: {
        [NETWORK_PROXY_MANAGED_ENV_KEY]: profile.specKey,
        HTTPS_PROXY: profile.url,
      },
    }
  );
  assert.equal(stChanged.state, 'config_changed');
  assert.equal(stChanged.mismatch, true);

  const stNeedsRestore = inspectNetworkProxyRuntime(
    { developerModeEnabled: true, networkProxyMode: 'off' },
    {
      env: {
        [NETWORK_PROXY_MANAGED_ENV_KEY]: profile.specKey,
        HTTPS_PROXY: profile.url,
      },
    }
  );
  assert.equal(stNeedsRestore.state, 'needs_restore');
  assert.equal(stNeedsRestore.mismatch, true);

  const stRemote = inspectNetworkProxyRuntime(settingsManual, { isRemote: true, env: {} });
  assert.equal(stRemote.state, 'unsupported_remote');
  assert.equal(stRemote.supported, false);

  // Plugin effective proxy precedence: manual overrides OS; loopback bypassed; off ignores our stale managed env
  assert.equal(
    await resolveEffectivePluginProxyUrl('daily-cloudcode-pa.googleapis.com', {
      settings: settingsManual,
      platform: 'linux',
      execFileFn: failExecFile,
      env: { HTTPS_PROXY: 'http://127.0.0.1:1080' },
    }),
    'http://alice:supersecret@127.0.0.1:7890'
  );
  assert.equal(
    await resolveEffectivePluginProxyUrl('127.0.0.1', {
      settings: settingsManual,
      platform: 'linux',
      execFileFn: failExecFile,
      env: { HTTPS_PROXY: 'http://127.0.0.1:1080' },
    }),
    ''
  );
  assert.equal(
    await resolveEffectivePluginProxyUrl('daily-cloudcode-pa.googleapis.com', {
      settings: { developerModeEnabled: false, networkProxyMode: 'off' },
      platform: 'linux',
      execFileFn: failExecFile,
      env: managedEnv,
    }),
    ''
  );
});

test('live loopback TCP, HTTP CONNECT (200 & 407), SOCKS5 auth, and clean SOCKS5 timeout without unhandled rejection', async () => {
  // 1. Local echo target server
  const echoServer = net.createServer((sock) => {
    sock.on('error', () => {});
    sock.on('data', (chunk) => sock.write(chunk));
  });
  const echoPort = await listenEphemeral(echoServer);

  // 2. Local HTTP CONNECT proxy
  const seenAuthHeaders = [];
  const httpProxy = net.createServer((client) => {
    client.on('error', () => {});
    let buf = '';
    const onData = (chunk) => {
      buf += chunk.toString('latin1');
      const idx = buf.indexOf('\r\n\r\n');
      if (idx === -1) return;
      client.removeListener('data', onData);
      const headerText = buf.slice(0, idx);
      const firstLine = headerText.split('\r\n')[0] || '';
      const authLine = headerText
        .split('\r\n')
        .find((l) => l.toLowerCase().startsWith('proxy-authorization:'));
      if (authLine) seenAuthHeaders.push(authLine.trim());
      if (firstLine.includes('require-auth.test')) {
        client.end('HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n');
        return;
      }
      const match = /^CONNECT\s+([^:\s]+):(\d+)/i.exec(firstLine);
      if (!match) {
        client.end('HTTP/1.1 400 Bad Request\r\n\r\n');
        return;
      }
      const targetPort = Number(match[2]);
      const upstream = net.connect({ host: '127.0.0.1', port: targetPort }, () => {
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        client.pipe(upstream);
        upstream.pipe(client);
      });
      client.on('close', () => upstream.destroy());
      upstream.on('close', () => client.destroy());
      upstream.on('error', () => client.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'));
    };
    client.on('data', onData);
  });
  const httpProxyPort = await listenEphemeral(httpProxy);

  // 3. Local SOCKS5 proxy supporting Username/Password auth (method 0x02)
  const socksAuthSeen = [];
  const socksProxy = net.createServer((client) => {
    client.on('error', () => {});
    let stage = 0;
    let acc = Buffer.alloc(0);
    const onData = (chunk) => {
      acc = Buffer.concat([acc, chunk]);
      if (stage === 0) {
        if (acc.length < 2) return;
        const nMethods = acc[1];
        if (acc.length < 2 + nMethods) return;
        const methods = acc.subarray(2, 2 + nMethods);
        acc = acc.subarray(2 + nMethods);
        if (methods.includes(0x02)) {
          stage = 1;
          client.write(Buffer.from([0x05, 0x02]));
        } else {
          stage = 2;
          client.write(Buffer.from([0x05, 0x00]));
        }
      }
      if (stage === 1) {
        if (acc.length < 2) return;
        const uLen = acc[1];
        if (acc.length < 2 + uLen + 1) return;
        const user = acc.subarray(2, 2 + uLen).toString('utf8');
        const pLen = acc[2 + uLen];
        if (acc.length < 2 + uLen + 1 + pLen) return;
        const pass = acc.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
        acc = acc.subarray(3 + uLen + pLen);
        socksAuthSeen.push(`${user}:${pass}`);
        stage = 2;
        client.write(Buffer.from([0x01, 0x00]));
      }
      if (stage === 2) {
        if (acc.length < 4) return;
        const atyp = acc[3];
        let hostLen = 0;
        if (atyp === 0x01) hostLen = 4;
        else if (atyp === 0x03) {
          if (acc.length < 5) return;
          hostLen = 1 + acc[4];
        } else if (atyp === 0x04) hostLen = 16;
        if (acc.length < 4 + hostLen + 2) return;
        const port = acc.readUInt16BE(4 + hostLen);
        client.removeListener('data', onData);
        const upstream = net.connect({ host: '127.0.0.1', port }, () => {
          client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
          client.pipe(upstream);
          upstream.pipe(client);
        });
        client.on('close', () => upstream.destroy());
        upstream.on('close', () => client.destroy());
        upstream.on('error', () => client.destroy());
      }
    };
    client.on('data', onData);
  });
  const socksProxyPort = await listenEphemeral(socksProxy);

  // 4. Hanging TCP server to verify SOCKS5 timeout destroys socket with zero unhandled rejections
  let hangClosedCount = 0;
  const hangServer = net.createServer((sock) => {
    sock.on('error', () => {});
    sock.resume();
    sock.once('close', () => {
      hangClosedCount += 1;
    });
  });
  const hangPort = await listenEphemeral(hangServer);

  const closedDummy = net.createServer();
  const closedPort = await listenEphemeral(closedDummy);
  await closeServer(closedDummy);

  const passthroughTls = {
    connect({ socket }) {
      const wrap = new EventEmitter();
      wrap.rawSocket = socket;
      wrap.write = (...args) => socket.write(...args);
      wrap.destroy = () => socket.destroy();
      socket.on('data', (d) => wrap.emit('data', d));
      socket.on('error', (e) => wrap.emit('error', e));
      socket.resume();
      queueMicrotask(() => wrap.emit('secureConnect'));
      return wrap;
    },
  };

  const unhandled = [];
  const onUnhandled = (err) => unhandled.push(err);
  process.on('unhandledRejection', onUnhandled);

  try {
    const openRes = await checkNetworkProxyPortOpen(`http://127.0.0.1:${httpProxyPort}`, 1500);
    assert.equal(openRes.ok, true);
    assert.equal(openRes.port, httpProxyPort);

    const closedRes = await checkNetworkProxyPortOpen(`http://127.0.0.1:${closedPort}`, 800);
    assert.equal(closedRes.ok, false);

    // HTTP CONNECT with Basic auth
    const httpSock = await openNetworkProxyTunnelSocket(
      { http, https, net, tls: passthroughTls },
      '127.0.0.1',
      echoPort,
      `http://bob:hunter2@127.0.0.1:${httpProxyPort}`,
      { timeoutMs: 2000 }
    );
    const httpEchoed = await new Promise((resolve, reject) => {
      httpSock.once('error', reject);
      httpSock.once('data', (d) => resolve(d.toString('utf8')));
      httpSock.write('ping-http');
    });
    httpSock.destroy();
    assert.equal(httpEchoed, 'ping-http');
    assert.ok(seenAuthHeaders.some((h) => h.includes(Buffer.from('bob:hunter2').toString('base64'))));

    // SOCKS5 with RFC 1929 auth
    const socksSock = await openNetworkProxyTunnelSocket(
      { http, https, net, tls: passthroughTls },
      'echo.local',
      echoPort,
      `socks5://carol:pw99@127.0.0.1:${socksProxyPort}`,
      { timeoutMs: 2000 }
    );
    const socksEchoed = await new Promise((resolve, reject) => {
      socksSock.once('error', reject);
      socksSock.once('data', (d) => resolve(d.toString('utf8')));
      socksSock.write('ping-socks5');
    });
    socksSock.destroy();
    assert.equal(socksEchoed, 'ping-socks5');
    assert.deepEqual(socksAuthSeen, ['carol:pw99']);

    // Two-stage diagnostic probe: HTTP CONNECT 200 OK
    const diagHttpOk = await probeNetworkProxyDiagnostics(`http://127.0.0.1:${httpProxyPort}`, {
      targetHost: '127.0.0.1',
      targetPort: echoPort,
      timeoutMs: 1500,
    });
    assert.equal(diagHttpOk.ok, true);
    assert.equal(diagHttpOk.stage, 'ok');
    assert.equal(diagHttpOk.statusCode, 200);

    // Two-stage diagnostic probe: SOCKS5 OK
    const diagSocksOk = await probeNetworkProxyDiagnostics(
      `socks5://carol:pw99@127.0.0.1:${socksProxyPort}`,
      { targetHost: 'echo.local', targetPort: echoPort, timeoutMs: 1500 }
    );
    assert.equal(diagSocksOk.ok, true);

    // Two-stage diagnostic probe: SOCKS5 timeout cleanly closes socket with zero unhandledRejection
    const diagSocksTimeout = await probeNetworkProxyDiagnostics(`socks5://127.0.0.1:${hangPort}`, {
      targetHost: 'echo.local',
      targetPort: echoPort,
      timeoutMs: 120,
    });
    assert.equal(diagSocksTimeout.ok, false);
    assert.equal(diagSocksTimeout.tcpOk, true);
    assert.equal(diagSocksTimeout.tunnelOk, false);
    assert.equal(diagSocksTimeout.errorCode, 'tunnel_timeout');
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(unhandled.length, 0, 'SOCKS5 timeout must never produce unhandledRejection');
    assert.ok(hangClosedCount >= 2, 'Both TCP probe and SOCKS5 timed-out sockets closed cleanly');

    // Two-stage diagnostic probe: HTTP 407
    const diag407 = await probeNetworkProxyDiagnostics(`http://127.0.0.1:${httpProxyPort}`, {
      targetHost: 'require-auth.test',
      targetPort: 443,
      timeoutMs: 1500,
    });
    assert.equal(diag407.ok, false);
    assert.equal(diag407.stage, 'tunnel');
    assert.equal(diag407.tcpOk, true);
    assert.equal(diag407.errorCode, 'auth_required_407');

    // Two-stage diagnostic probe: closed port
    const diagClosed = await probeNetworkProxyDiagnostics(`http://127.0.0.1:${closedPort}`, {
      timeoutMs: 800,
    });
    assert.equal(diagClosed.ok, false);
    assert.equal(diagClosed.stage, 'tcp');
    assert.equal(diagClosed.tcpOk, false);
  } finally {
    process.off('unhandledRejection', onUnhandled);
    await Promise.all([
      closeServer(echoServer),
      closeServer(httpProxy),
      closeServer(socksProxy),
      closeServer(hangServer),
    ]);
  }
});

test('desktop relaunch & POSIX account switch forward/inject/clear proxy profile safely across platforms', async () => {
  const activeProfile = buildHostLaunchProxyProfile({
    developerModeEnabled: true,
    networkProxyMode: 'manual',
    networkProxyUrl: 'http://127.0.0.1:7890',
    networkProxyBypass: 'localhost,*.corp',
    networkProxyForceHttp1: true,
  });

  // 0. POSIX credential store forwards proxyProfile into background switch workerJob (P0 regression)
  let capturedWorkerJob = null;
  const tempPosixHome = fs.mkdtempSync(join(tmpdir(), 'ag-proxy-posix-'));
  try {
    const posixVault = join(tempPosixHome, 'vault.json');
    const posixStatus = join(tempPosixHome, 'status.json');
    const fakeKeychain = new Map();
    const fakeMacSpawn = (_cmd, args, opts = {}) => {
      if (args[0] === 'find-generic-password') {
        const sIdx = args.indexOf('-s');
        const aIdx = args.indexOf('-a');
        const key = `${args[sIdx + 1]}::${args[aIdx + 1]}`;
        if (!fakeKeychain.has(key)) return { status: 44, stdout: '', stderr: '' };
        return { status: 0, stdout: fakeKeychain.get(key), stderr: '' };
      }
      if (args[0] === '-i') {
        const line = String(opts.input || '');
        const sm = /-s\s+"([^"]+)"/.exec(line);
        const am = /-a\s+"([^"]+)"/.exec(line);
        const wm = /-w\s+"([^"]+)"/.exec(line);
        if (sm && am && wm) fakeKeychain.set(`${sm[1]}::${am[1]}`, wm[1]);
        return { status: 0, stdout: '', stderr: '' };
      }
      return { status: 0, stdout: '', stderr: '' };
    };
    const posixOpts = {
      platform: 'darwin',
      homeDir: tempPosixHome,
      env: {},
      runSpawn: fakeMacSpawn,
      spawnBackgroundWorker: async (job) => {
        capturedWorkerJob = job;
      },
    };
    await runPosixCredentialStore(
      {
        action: 'save',
        email: 'alice@example.com',
        credential: '{"access_token":"tok"}',
        vault: posixVault,
        statusFile: posixStatus,
        fallbacks: [],
      },
      posixOpts
    );
    const switchRes = await runPosixCredentialStore(
      {
        action: 'scheduleSwitch',
        email: 'alice@example.com',
        credential: '{"access_token":"tok"}',
        vaultCredential: '{"access_token":"tok"}',
        expectedCredential: '{"access_token":"tok"}',
        proxyProfile: activeProfile,
        vault: posixVault,
        statusFile: posixStatus,
        fallbacks: [],
      },
      posixOpts
    );
    assert.equal(switchRes.scheduled, true);
    assert.deepEqual(capturedWorkerJob?.proxyProfile, activeProfile);
  } finally {
    fs.rmSync(tempPosixHome, { recursive: true, force: true });
  }

  // 1. Windows PowerShell script generation (active proxy with token-safe GODEBUG merge)
  const winScript = buildWindowsRelaunchInnerScript(
    'C:\\Program Files\\Antigravity\\Antigravity.exe',
    [],
    'desktop',
    { proxyProfile: activeProfile, includeDebugPort: true }
  );
  assert.ok(winScript.includes("$env:HTTPS_PROXY = 'http://127.0.0.1:7890'"));
  assert.ok(winScript.includes("$gdTokens += 'http2client=0'"));
  assert.ok(winScript.includes('--proxy-server=http://127.0.0.1:7890'));
  assert.ok(winScript.includes('--proxy-bypass-list=localhost;127.0.0.1;[::1];*.corp'));
  assert.ok(winScript.includes('$hasProxyEnv = $true'));

  // 2. Windows PowerShell script generation (restore direct)
  const winClearScript = buildWindowsRelaunchInnerScript(
    'C:\\Program Files\\Antigravity\\Antigravity.exe',
    [],
    'desktop',
    { proxyProfile: { active: false, clearManaged: true }, clearManagedProxy: true }
  );
  assert.ok(winClearScript.includes('Remove-Item Env:HTTP_PROXY,Env:HTTPS_PROXY'));
  assert.ok(winClearScript.includes('Env:USAGE_MONITOR_PROXY_SPEC'));

  // On Windows, verify PowerShell AST parses generated scripts AND account-credentials.ps1 cleanly
  if (process.platform === 'win32') {
    const ps1Path = fileURLToPath(new URL('../backend/account-credentials.ps1', import.meta.url));
    const ps1Source = fs.readFileSync(ps1Path, 'utf8');
    for (const [label, code] of [
      ['winScript', winScript],
      ['winClearScript', winClearScript],
      ['account-credentials.ps1', ps1Source],
    ]) {
      const check = spawnSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          '$err=$null; [void][System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$null, [ref]$err); if ($err.Count -gt 0) { $err | ForEach-Object { Write-Error $_.Message }; exit 1 }',
        ],
        { input: code, encoding: 'utf8', timeout: 8000 }
      );
      assert.equal(check.status, 0, `${label} failed PowerShell AST parse: ${check.stderr}`);
    }
  }

  // 3. macOS relaunch passes proxy config via child env to shell script & uses open -n -a --env
  const macSpawns = [];
  const macRes = await triggerDesktopHostRelaunch({
    platform: 'darwin',
    preferredProduct: 'desktop',
    proxyProfile: activeProfile,
    allowInTest: true,
    env: {},
    existsFn: (p) => String(p).includes('Antigravity.app'),
    spawnFn: (cmd, args, opts) => {
      macSpawns.push({ cmd, args, opts });
      return { unref() {} };
    },
  });
  assert.equal(macRes.ok, true);
  assert.equal(macSpawns.length, 1);
  const macSh = macSpawns[0].args[1];
  assert.ok(macSh.includes('--env "HTTPS_PROXY=$p_url"'));
  assert.ok(macSh.includes('"--proxy-server=$p_chrome"'));
  assert.equal(macSpawns[0].opts.env.AGY_PROXY_URL, 'http://127.0.0.1:7890');
  assert.equal(macSpawns[0].opts.env.AGY_PROXY_FORCE_HTTP1, '1');

  // 4. Linux relaunch exports proxy env + Chromium flags, and strips managed env while preserving user GODEBUG
  const linuxSpawns = [];
  const linuxRes = await triggerDesktopHostRelaunch({
    platform: 'linux',
    preferredProduct: 'desktop',
    proxyProfile: buildHostLaunchProxyProfile({
      developerModeEnabled: true,
      networkProxyMode: 'manual',
      networkProxyUrl: 'socks5://127.0.0.1:1080',
    }),
    allowInTest: true,
    env: {},
    existsFn: (p) => p === '/usr/bin/antigravity',
    spawnFn: (cmd, args, opts) => {
      linuxSpawns.push({ cmd, args, opts });
      return { unref() {} };
    },
  });
  assert.equal(linuxRes.ok, true);
  assert.ok(linuxSpawns[0].args[1].includes('HTTPS_PROXY="$p_url"'));
  assert.equal(linuxSpawns[0].opts.env.AGY_PROXY_URL, 'socks5://127.0.0.1:1080');

  const linuxRestoreSpawns = [];
  const linuxRestore = await triggerDesktopHostRelaunch({
    platform: 'linux',
    preferredProduct: 'desktop',
    proxyProfile: buildHostLaunchProxyProfile({
      developerModeEnabled: true,
      networkProxyMode: 'off',
    }),
    allowInTest: true,
    env: {
      HTTPS_PROXY: 'http://127.0.0.1:7890',
      GODEBUG: 'netdns=go,http2client=0',
      [NETWORK_PROXY_MANAGED_ENV_KEY]: activeProfile.specKey,
    },
    existsFn: (p) => p === '/usr/bin/antigravity',
    spawnFn: (cmd, args, opts) => {
      linuxRestoreSpawns.push({ cmd, args, opts });
      return { unref() {} };
    },
  });
  assert.equal(linuxRestore.ok, true);
  assert.equal(linuxRestoreSpawns[0].opts.env.HTTPS_PROXY, undefined);
  assert.equal(linuxRestoreSpawns[0].opts.env.GODEBUG, 'netdns=go');
  assert.equal(linuxRestoreSpawns[0].opts.env[NETWORK_PROXY_MANAGED_ENV_KEY], undefined);
  assert.equal(linuxRestoreSpawns[0].args[1].includes('--proxy-server='), false);
});

test('backend /api/network-proxy enforces dev-mode gate, refresh flag parsing, SSRF block, 400 validation, and standalone loopback isolation', async () => {
  const h = backendHarness();

  // Default state: developerModeEnabled is false -> 403 developer_mode_required on BOTH GET and POST
  const lockedGet = await h.executeNetworkProxyGetAction({});
  assert.equal(lockedGet.status, 403);
  assert.equal(JSON.parse(lockedGet.body).errorCode, 'developer_mode_required');

  const lockedPost = await h.executeNetworkProxyPostAction({ action: 'test' });
  assert.equal(lockedPost.status, 403);
  assert.equal(JSON.parse(lockedPost.body).errorCode, 'developer_mode_required');

  // Enable Developer Mode + manual proxy pointing to a closed loopback port
  const closedDummy = net.createServer();
  const closedPort = await listenEphemeral(closedDummy);
  await closeServer(closedDummy);

  const saveRes = h.executeSettingsAction({
    developerModeEnabled: true,
    windowMountMode: 'sidebar',
    networkProxyMode: 'manual',
    networkProxyUrl: `http://127.0.0.1:${closedPort}`,
    networkProxyBypass: 'localhost,*.corp',
  });
  assert.equal(saveRes.updated.developerModeEnabled, true);
  assert.equal(saveRes.updated.networkProxyMode, 'manual');

  // Query param refresh='0' vs refresh='1' parsed accurately (P1 regression)
  const seenRefreshFlags = [];
  await h.executeNetworkProxyGetAction(
    { refresh: '0' },
    {
      detectSystemProxyFn: async ({ forceRefresh }) => {
        seenRefreshFlags.push(forceRefresh);
        return '';
      },
    }
  );
  await h.executeNetworkProxyGetAction(
    { refresh: '1' },
    {
      detectSystemProxyFn: async ({ forceRefresh }) => {
        seenRefreshFlags.push(forceRefresh);
        return '';
      },
    }
  );
  assert.deepEqual(seenRefreshFlags, [false, true]);

  // action: 'test' ignores untrusted HTTP body targetHost/targetPort (P0 SSRF regression)
  let capturedProbeOpts = null;
  const testRes = await h.executeNetworkProxyPostAction(
    {
      action: 'test',
      mode: 'manual',
      proxyUrl: 'http://127.0.0.1:7890',
      targetHost: '169.254.169.254',
      targetPort: 80,
    },
    {
      probeProxyFn: async (_url, opts) => {
        capturedProbeOpts = opts;
        return { ok: true, tcpOk: true, tunnelOk: true };
      },
    }
  );
  assert.equal(testRes.status, 200);
  assert.equal(capturedProbeOpts?.targetHost, undefined);
  assert.equal(capturedProbeOpts?.targetPort, undefined);

  // Invalid settingsPatch returns HTTP 400 instead of silently wiping URL/bypass
  const badUrlRes = await h.executeNetworkProxyPostAction({
    action: 'relaunch',
    settingsPatch: { networkProxyUrl: 'ftp://evil:21' },
  });
  assert.equal(badUrlRes.status, 400);
  assert.equal(JSON.parse(badUrlRes.body).errorCode, 'invalid_proxy_url');

  const badBypassRes = await h.executeNetworkProxyPostAction({
    action: 'relaunch',
    settingsPatch: { networkProxyBypass: 'localhost,"bad"' },
  });
  assert.equal(badBypassRes.status, 400);
  assert.equal(JSON.parse(badBypassRes.body).errorCode, 'invalid_proxy_bypass');

  // Relaunch without force is intercepted by the port-reachability guard
  const guardedRelaunch = await h.executeNetworkProxyPostAction(
    { action: 'relaunch' },
    { checkPortFn: checkNetworkProxyPortOpen }
  );
  assert.equal(guardedRelaunch.status, 200);
  const guardedBody = JSON.parse(guardedRelaunch.body);
  assert.equal(guardedBody.ok, false);
  assert.equal(guardedBody.portUnreachable, true);
  assert.equal(guardedBody.port, closedPort);

  // Forced relaunch in sidebar-only mode sets includeDebugPort: false (P1 regression)
  let relaunchArgs = null;
  const forcedRelaunch = await h.executeNetworkProxyPostAction(
    { action: 'relaunch', force: true },
    {
      skipCooldown: true,
      relaunchFn: async (args) => {
        relaunchArgs = args;
        return { ok: true, relaunching: true };
      },
    }
  );
  assert.equal(forcedRelaunch.status, 200);
  assert.equal(relaunchArgs?.includeDebugPort, false);

  // Standalone server enforces loopback-only access for /api/network-proxy & /api/bridge/relaunch
  const srv = createStandaloneWebServer({
    port: 0,
    host: '127.0.0.1',
    token: 'test-token',
    skipStartupDiscovery: true,
    handleApiRequest: async () => ({ status: 200, body: '{"ok":true}' }),
    readAssetFn: async () => 'ok',
  });
  const srvStatus = await srv.start();
  try {
    const loopbackRes = await fetch(`${srvStatus.url}/api/network-proxy`, {
      headers: { Authorization: 'Bearer test-token' },
    });
    assert.equal(loopbackRes.status, 200);
    const standaloneSrc = fs.readFileSync(
      fileURLToPath(new URL('../backend/standalone-server.mjs', import.meta.url)),
      'utf8'
    );
    assert.ok(standaloneSrc.includes("pathname === '/api/network-proxy'"));
    assert.ok(standaloneSrc.includes("pathname === '/api/bridge/relaunch'"));
    assert.ok(standaloneSrc.includes("typeof data.__networkProxyAction === 'string'"));
    assert.ok(standaloneSrc.includes("typeof data.__bridgeAction === 'string'"));
  } finally {
    await srv.stop();
  }

  // Turning off developerModeEnabled immediately cascades networkProxyMode back to 'off' and re-locks API
  const relock = h.executeSettingsAction({ developerModeEnabled: false });
  assert.equal(relock.updated.networkProxyMode, 'off');
  const afterLockGet = await h.executeNetworkProxyGetAction({});
  assert.equal(afterLockGet.status, 403);
});

test('SettingsOtherTab & NetworkProxyCard survive polls mid-edit, safely parse paste, clear stale auth, and preserve needs_restore recovery', async () => {
  const { document } = createMockDom();
  const origDocument = globalThis.document;
  const origWindow = globalThis.window;
  const origFetch = globalThis.fetch;
  const savedPatches = [];
  const fetchHits = [];
  let simulateCooldown429 = false;

  globalThis.document = document;
  globalThis.window = {
    location: { origin: 'http://127.0.0.1:41234', href: 'http://127.0.0.1:41234/' },
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    const method = init.method || 'GET';
    fetchHits.push(`${method} ${u.replace(/^https?:\/\/[^/]+/, '')}`);
    if (u.includes('/api/settings') && method === 'POST') {
      const patch = JSON.parse(init.body || '{}');
      savedPatches.push(patch);
      return { ok: true, status: 200, json: async () => ({ ...patch }) };
    }
    if (u.includes('/api/network-proxy') && method === 'POST' && simulateCooldown429) {
      return {
        ok: false,
        status: 429,
        json: async () => ({ ok: false, error: 'relaunch_cooldown', errorCode: 'relaunch_cooldown' }),
      };
    }
    if (u.includes('/api/network-proxy') && method === 'GET') {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          ok: true,
          supported: true,
          canRelaunch: true,
          mode: 'off',
          state: 'disabled',
          configuredUrl: '',
          systemProxyDetected: '',
        }),
      };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };

  try {
    const [{ setI18nLanguage }, { telemetryStore }, { SettingsOtherTab }] = await Promise.all([
      import('../src/i18n/index.js'),
      import('../src/store/telemetryStore.js'),
      import('../src/views/settings/SettingsOtherTab.js'),
    ]);
    setI18nLanguage('zh-CN');
    const tab = SettingsOtherTab({ onLayoutChange: () => {} });
    const proxyCard = tab.refs.networkProxyCard;
    assert.ok(proxyCard);

    // Mounted right after developerPanel inside SettingsOtherTab
    const children = tab.el.children;
    const devIdx = children.indexOf(tab.refs.developerPanel);
    const proxyIdx = children.indexOf(proxyCard.el);
    assert.equal(proxyIdx, devIdx + 1);

    // Hidden when developerModeEnabled is false and state is disabled
    tab.refs.renderSettings({ developerModeEnabled: false, networkProxyMode: 'off' });
    assert.equal(proxyCard.el.hasAttribute('hidden'), true);

    // Visible when developerModeEnabled is true (even without riskyFeaturesEnabled)
    tab.refs.renderSettings(
      { developerModeEnabled: true, riskyFeaturesEnabled: false, networkProxyMode: 'off' },
      [],
      { state: 'active' },
      'win32',
      null,
      null,
      { supported: true, canRelaunch: true, state: 'disabled' }
    );
    assert.equal(proxyCard.el.hasAttribute('hidden'), false);
    assert.equal(tab.refs.baselinePanel.hasAttribute('hidden'), true);

    // P0 #2 regression: switching to Manual survives subsequent 2s telemetry poll reporting networkProxyMode='off'
    const manualSegBtn = proxyCard.refs.modeSwitch.el.querySelectorAll('button')[2];
    manualSegBtn.dispatchEvent({ type: 'click', target: manualSegBtn, stopPropagation() {} });
    tab.refs.renderSettings({ developerModeEnabled: true, networkProxyMode: 'off' });
    assert.equal(
      proxyCard.refs.hostInput.parentNode.parentNode.hasAttribute('hidden'),
      false,
      'Manual inputs stay open across telemetry polls before saving'
    );

    // P1 #9 regression: mid-keystroke input '127.0.0.1:7' is NOT hijacked
    proxyCard.refs.hostInput.value = '127.0.0.1:7';
    proxyCard.refs.hostInput.dispatchEvent({ type: 'input' });
    assert.equal(proxyCard.refs.hostInput.value, '127.0.0.1:7');
    assert.equal(proxyCard.refs.portInput.value, '');

    // P0 #5 + P1 #9: paste splits credentials/host/port, masks preview, and editing host clears stale draftAuth
    let prevented = false;
    proxyCard.refs.hostInput.dispatchEvent({
      type: 'paste',
      clipboardData: { getData: () => 'socks5://alice:topsecret@127.0.0.1:7891' },
      preventDefault() {
        prevented = true;
      },
    });
    assert.equal(prevented, true);
    assert.equal(proxyCard.refs.hostInput.value, '127.0.0.1');
    assert.equal(proxyCard.refs.portInput.value, '7891');
    const previewEl = proxyCard.el.querySelector('.proxy-url-preview');
    assert.equal(previewEl.textContent, 'socks5://***@127.0.0.1:7891');
    assert.equal(proxyCard.refs.clearAuthBtn.hasAttribute('hidden'), false);

    // Editing host to proxyB.local MUST wipe stale draftAuth so proxyA's secret never leaks!
    proxyCard.refs.hostInput.value = 'proxyB.local';
    proxyCard.refs.hostInput.dispatchEvent({ type: 'input' });
    assert.equal(proxyCard.refs.clearAuthBtn.hasAttribute('hidden'), true);
    assert.equal(previewEl.textContent, 'socks5://proxyB.local:7891');

    // Paste IPv6 [::1]:7890 keeps current SOCKS5 protocol, and :80/:443 default ports populate cleanly
    proxyCard.refs.hostInput.dispatchEvent({
      type: 'paste',
      clipboardData: { getData: () => '[::1]:7890' },
      preventDefault() {},
    });
    assert.equal(proxyCard.refs.hostInput.value, '::1');
    assert.equal(proxyCard.refs.portInput.value, '7890');
    assert.equal(previewEl.textContent, 'socks5://[::1]:7890');

    proxyCard.refs.hostInput.dispatchEvent({
      type: 'paste',
      clipboardData: { getData: () => 'https://proxy.corp:443' },
      preventDefault() {},
    });
    assert.equal(proxyCard.refs.hostInput.value, 'proxy.corp');
    assert.equal(proxyCard.refs.portInput.value, '443');

    // P2 #22: invalid bypass disables Save and marks bypass hint as error
    proxyCard.refs.bypassInput.value = 'localhost,"bad"';
    proxyCard.refs.bypassInput.dispatchEvent({ type: 'input' });
    assert.equal(proxyCard.refs.saveBtn.hasAttribute('disabled'), true);
    proxyCard.refs.bypassInput.value = 'localhost,127.0.0.1,::1';
    proxyCard.refs.bypassInput.dispatchEvent({ type: 'input' });
    assert.equal(proxyCard.refs.saveBtn.hasAttribute('disabled'), false);

    // P1 #10: HTTP 429 cooldown from /api/network-proxy does NOT replay POST /api/settings & shows localized text
    telemetryStore.setState({ telemetry: { runningConversations: [] } });
    savedPatches.length = 0;
    fetchHits.length = 0;
    simulateCooldown429 = true;
    proxyCard.refs.applyBtn.dispatchEvent({ type: 'click', stopPropagation() {}, preventDefault() {} });
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(
      fetchHits.filter((h) => h === 'POST /api/network-proxy').length,
      1,
      'Relaunch posts once to /api/network-proxy'
    );
    assert.equal(
      savedPatches.some((p) => p.__networkProxyAction),
      false,
      'HTTP 429 must not replay __networkProxyAction via /api/settings'
    );
    assert.ok(proxyCard.refs.feedbackBoxEl.textContent.includes('刚刚已触发过重启'));

    // P1 #8: Disabling Developer Mode while host still has managed proxy keeps recovery-only restore banner visible!
    tab.refs.renderSettings(
      { developerModeEnabled: false, networkProxyMode: 'off' },
      [],
      { state: 'active' },
      'win32',
      null,
      null,
      { supported: true, canRelaunch: true, state: 'needs_restore' }
    );
    assert.equal(proxyCard.el.hasAttribute('hidden'), false, 'Recovery banner stays visible when needs_restore');
    assert.equal(proxyCard.refs.restoreDirectBtn.hasAttribute('hidden'), false);
    assert.equal(proxyCard.refs.modeSwitch.el.parentNode.hasAttribute('hidden'), true);

    // Once host restarts to direct (state='disabled'), card hides completely
    tab.refs.renderSettings(
      { developerModeEnabled: false, networkProxyMode: 'off' },
      [],
      { state: 'active' },
      'win32',
      null,
      null,
      { supported: true, canRelaunch: true, state: 'disabled' }
    );
    assert.equal(proxyCard.el.hasAttribute('hidden'), true);

    tab.destroy();
  } finally {
    globalThis.document = origDocument;
    globalThis.window = origWindow;
    globalThis.fetch = origFetch;
  }
});
