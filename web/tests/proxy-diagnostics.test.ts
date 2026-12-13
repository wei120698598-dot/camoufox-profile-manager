import assert from 'node:assert/strict'
import test from 'node:test'
import { readProxyCheck, type ProxyCheckRecord } from '../src/lib/api'

const record: ProxyCheckRecord = { checked_at: '2026-01-01T00:00:00Z', reachable: false, error: 'The proxy rejected the credentials.', latency_ms: null, ip: null, country: null, timezone: null, findings: [] }

test('known proxy diagnostics use the UI language and unknown upstream text preserves fallback', () => {
  const chinese = readProxyCheck(record, 'zh-CN')
  assert.ok(chinese.detail.includes('代理拒绝了凭据。'))
  assert.ok(readProxyCheck(record, 'ru').detail.includes('Прокси отклонил учётные данные.'))
  assert.equal(chinese.tone, 'danger')
  assert.ok(readProxyCheck({ ...record, error: 'Unknown upstream diagnostic' }, 'zh-CN').detail.includes('Unknown upstream diagnostic'))
  const invalid = readProxyCheck({ ...record, error: null, findings: [{ level: 'error', field: 'proxy', message: 'SOCKS5 username and password must each be 1–255 UTF-8 bytes.' }] }, 'zh-CN')
  assert.ok(invalid.detail.includes('SOCKS5 用户名和密码各需包含 1–255 个 UTF-8 字节。'))
})

test('location-resource advice stays visible without reporting a reachable proxy as broken', () => {
  const info = { ...record, reachable: true, error: null, findings: [{ level: 'info' as const, field: 'proxy', message: "The proxy works, but its address could not be placed on the map. Run 'camoufox fetch' to install the location database." }] }
  for (const [locale, action] of [['en', 'Settings → Browser setup'], ['ru', 'Настройки → Установка браузера'], ['zh-CN', '设置 → 浏览器安装']] as const) {
    const result = readProxyCheck(info, locale)
    assert.equal(result.tone, 'ok')
    assert.ok(result.detail.includes(action))
    assert.ok(!result.detail.includes('camoufox fetch'))
  }
  assert.equal(readProxyCheck({ ...info, findings: [{ level: 'warning', field: 'timezone', message: 'Unknown advisory' }] }, 'ru').tone, 'warn')
  assert.equal(readProxyCheck({ ...info, findings: [{ level: 'error', field: 'proxy', message: 'Unknown error' }] }, 'ru').tone, 'danger')
  assert.ok(readProxyCheck({ ...info, findings: [{ level: 'info', field: 'proxy', message: '<unknown upstream text>' }] }, 'ru').detail.includes('<unknown upstream text>'))
})

import {
  parseShadowsocksUrl,
  parseTrojanUrl,
  proxyAuthenticationError,
} from '../src/lib/proxy-auth'

test('authentication policy counts UTF-8 bytes and permits an unchanged hidden password', () => {
  assert.equal(proxyAuthenticationError('socks5', '界'.repeat(85), 'p'), null)
  assert.ok(proxyAuthenticationError('socks5', '界'.repeat(86), 'p'))
  assert.ok(proxyAuthenticationError('socks5', 'u', '😀'.repeat(64)))
  assert.ok(proxyAuthenticationError('socks5', 'u', ''))
  assert.equal(proxyAuthenticationError('socks5', 'u', '', true), null)
  assert.equal(proxyAuthenticationError('socks5', '', ''), null)
  assert.equal(proxyAuthenticationError('socks5', ' user ', ' password '), null)
  assert.ok(proxyAuthenticationError('socks4', 'u', 'p'))
  assert.ok(proxyAuthenticationError('http', '', 'p'))
  assert.equal(proxyAuthenticationError('ss', '', 'secret', false, 'aes-256-gcm'), null)
  assert.equal(proxyAuthenticationError('ss', '', '', true, '2022-blake3-aes-256-gcm'), null)
  assert.ok(proxyAuthenticationError('ss', '', '', false, 'aes-256-gcm'))
  assert.ok(proxyAuthenticationError('ss', '', 'secret', false, 'rc4-md5'))
})

test('parseShadowsocksUrl handles SIP002, plain, and legacy links while skipping plugins', () => {
  const sip002 = 'ss://' + Buffer.from('aes-256-gcm:my-secret').toString('base64') + '@jp.example.com:8388#Tokyo'
  assert.deepEqual(parseShadowsocksUrl(sip002), {
    server: 'jp.example.com:8388',
    method: 'aes-256-gcm',
    password: 'my-secret',
  })
  assert.deepEqual(parseShadowsocksUrl('ss://chacha20-poly1305:pw@[::1]:8388'), {
    server: '[::1]:8388',
    method: 'chacha20-ietf-poly1305',
    password: 'pw',
  })
  const legacy = 'ss://' + Buffer.from('aes-128-cfb:pass@1.2.3.4:1080').toString('base64')
  assert.deepEqual(parseShadowsocksUrl(legacy), {
    server: '1.2.3.4:1080',
    method: 'aes-128-cfb',
    password: 'pass',
  })
  assert.equal(parseShadowsocksUrl('ss://aes-256-gcm:pw@1.2.3.4:8388/?plugin=obfs-local'), null)
})

test('readProxyCheck includes postal_code and suggested languages when present', () => {
  const enriched: ProxyCheckRecord = {
    ...record,
    reachable: true,
    error: null,
    ip: '203.0.113.10',
    country: 'JP',
    timezone: 'Asia/Tokyo',
    postal_code: '100-0001',
    languages: ['ja-JP', 'ja'],
  }
  const summary = readProxyCheck(enriched, 'zh-CN')
  assert.equal(summary.tone, 'ok')
  assert.ok(summary.detail.includes('Asia/Tokyo · 100-0001'))
  assert.ok(summary.detail.includes('ja-JP, ja'))
})

test('Trojan authentication requires only a password', () => {
  assert.equal(proxyAuthenticationError('trojan', '', 'secret'), null)
  assert.equal(proxyAuthenticationError('trojan', 'ignored', '', true), null)
  assert.ok(proxyAuthenticationError('trojan', '', '', false))
})

test('parseTrojanUrl accepts default TLS options and refuses certificate opt-out', () => {
  assert.deepEqual(parseTrojanUrl('trojan://p%40ss@host.example:443?alpn=h2,http/1.1&sni=x#Node'), {
    server: 'host.example:443',
    password: 'p@ss',
  })
  assert.deepEqual(parseTrojanUrl('ss://aes-256-gcm:pw@host:8388'), null)
  assert.equal(parseTrojanUrl('trojan://pw@host:443?skip-cert-verify=true'), null)
  assert.equal(parseTrojanUrl('trojan://pw@host:443?plugin=obfs'), null)
  assert.deepEqual(parseTrojanUrl('trojan://pw@host:443'), { server: 'host:443', password: 'pw' })
})
