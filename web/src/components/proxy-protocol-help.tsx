'use client'

import { useI18n } from '@/components/i18n-provider'

export function ProxyProtocolHelp({ type, id, className = '' }: {
  type: string
  id: string
  className?: string
}) {
  const { t } = useI18n()
  return <p id={id} className={`text-ink-dim ${className}`}>
    {type === 'http' || type === 'https'
      ? t('HTTP also works with HTTPS websites. Select HTTPS only when your provider supports a TLS connection to the proxy itself.')
      : type === 'socks5'
        ? t('SOCKS5 supports username/password authentication. Enter host:port here and credentials in the separate fields.')
        : type === 'ss'
          ? t('Shadowsocks tunnels browser traffic through the selected cipher. Enter host:port (or paste ss://), cipher method and password.')
          : type === 'trojan'
            ? t('Trojan tunnels browser traffic over TLS. Enter host:port (or paste trojan:// or a Clash YAML node) and a password. ALPN and SNI use defaults; certificates are always verified and UDP is unsupported.')
            : t('SOCKS4 uses remote DNS (SOCKS4a). Username/password and IPv6 destinations are unsupported; use SOCKS5 for those.')}
  </p>
}
