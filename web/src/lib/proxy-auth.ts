export const SHADOWSOCKS_METHODS = [
  'aes-256-gcm',
  'aes-128-gcm',
  'aes-192-gcm',
  'chacha20-ietf-poly1305',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-aes-128-gcm',
  '2022-blake3-chacha20-poly1305',
  'aes-256-cfb',
  'aes-192-cfb',
  'aes-128-cfb',
  'aes-256-ctr',
  'aes-192-ctr',
  'aes-128-ctr',
  'chacha20-ietf',
] as const

const SHADOWSOCKS_METHOD_ALIASES: Record<string, string> = {
  'chacha20-poly1305': 'chacha20-ietf-poly1305',
  'aead_aes_128_gcm': 'aes-128-gcm',
  'aead_aes_192_gcm': 'aes-192-gcm',
  'aead_aes_256_gcm': 'aes-256-gcm',
  'aead_chacha20_poly1305': 'chacha20-ietf-poly1305',
}

const SHADOWSOCKS_METHOD_SET = new Set<string>(SHADOWSOCKS_METHODS)

export function normalizeShadowsocksMethod(method: string): string {
  const cleaned = method.trim().toLowerCase()
  return SHADOWSOCKS_METHOD_ALIASES[cleaned] ?? cleaned
}

export interface ParsedShadowsocksUrl {
  server: string
  method: string
  password: string
}

function decodeBase64UrlUtf8(token: string): string | null {
  try {
    const normalized = token.replace(/-/g, '+').replace(/_/g, '/')
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
    const binary = atob(padded)
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0))
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    return null
  }
}

/** Parse SIP002 or legacy ss:// URI pasted into a proxy form. */
export function parseShadowsocksUrl(raw: string): ParsedShadowsocksUrl | null {
  const trimmed = raw.trim()
  let rest: string
  if (trimmed.toLowerCase().startsWith('ss://')) {
    rest = trimmed.slice(5)
  } else if (trimmed.toLowerCase().startsWith('shadowsocks://')) {
    rest = trimmed.slice(14)
  } else {
    return null
  }
  const withoutFragment = rest.split('#', 1)[0]
  const [body, query = ''] = withoutFragment.split('?', 2)
  if (query.toLowerCase().includes('plugin=')) return null

  let userinfo = ''
  let hostPort = ''
  const atIndex = body.lastIndexOf('@')
  if (atIndex !== -1) {
    const rawUser = body.slice(0, atIndex)
    hostPort = body.slice(atIndex + 1).replace(/\/+$/, '')
    if (rawUser.includes(':')) {
      try {
        userinfo = decodeURIComponent(rawUser)
      } catch {
        userinfo = rawUser
      }
    } else {
      const decoded = decodeBase64UrlUtf8(rawUser)
      if (!decoded) return null
      userinfo = decoded
    }
  } else {
    const decoded = decodeBase64UrlUtf8(body.replace(/\/+$/, ''))
    if (!decoded) return null
    const innerAt = decoded.lastIndexOf('@')
    if (innerAt === -1) return null
    userinfo = decoded.slice(0, innerAt)
    hostPort = decoded.slice(innerAt + 1).replace(/\/+$/, '')
  }

  const colonIndex = userinfo.indexOf(':')
  if (colonIndex <= 0) return null
  const method = normalizeShadowsocksMethod(userinfo.slice(0, colonIndex))
  const password = userinfo.slice(colonIndex + 1)
  if (!method || !password || !hostPort) return null
  return { server: hostPort, method, password }
}

export interface ParsedTrojanUrl {
  server: string
  password: string
}

/** Parse a trojan:// share link pasted into a proxy form. */
export function parseTrojanUrl(raw: string): ParsedTrojanUrl | null {
  const trimmed = raw.trim()
  if (!trimmed.toLowerCase().startsWith('trojan://')) return null
  let url: URL
  try {
    url = new URL(trimmed)
  } catch {
    return null
  }
  if (!url.hostname || !url.port || !url.username) return null
  for (const key of url.searchParams.keys()) {
    const normalized = key.toLowerCase()
    // ALPN and SNI use fixed defaults; anything else (skip-cert-verify above
    // all) is refused rather than silently changing the TLS behaviour.
    if (normalized !== 'alpn' && normalized !== 'sni') return null
  }
  let password: string
  try {
    password = decodeURIComponent(url.username)
  } catch {
    return null
  }
  if (!password) return null
  return { server: url.host, password }
}

/** Match protocol byte limits without retrieving a stored library password. */
export function proxyAuthenticationError(
  type: string,
  username: string,
  password: string,
  hasStoredPassword = false,
  method = '',
): string | null {
  if (type === 'trojan') {
    if (!password && !hasStoredPassword) return 'Trojan requires a password.'
    return null
  }
  if (type === 'ss') {
    const normalized = normalizeShadowsocksMethod(method)
    if (!normalized || !SHADOWSOCKS_METHOD_SET.has(normalized)) {
      return 'Select a supported Shadowsocks encryption method.'
    }
    if (!password && !hasStoredPassword) {
      return 'Shadowsocks requires a password.'
    }
    return null
  }
  if (type === 'socks4' && (username || password || hasStoredPassword)) return 'SOCKS4 credentials are not supported. Use SOCKS5, HTTP or HTTPS for authenticated connections.'
  if (type === 'socks5' && (username || password || hasStoredPassword)) {
    const userBytes = new TextEncoder().encode(username).length
    const passwordBytes = new TextEncoder().encode(password).length
    if (userBytes < 1 || userBytes > 255 || ((!hasStoredPassword || password) && (passwordBytes < 1 || passwordBytes > 255))) return 'SOCKS5 username and password must each be 1–255 UTF-8 bytes.'
  }
  if ((password || hasStoredPassword) && !username) return 'A password requires a username. Enter a username or remove the stored password.'
  return null
}
