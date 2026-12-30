function FindProxyForURL(url, host) {
    if (host === 'fallback.test') return 'SOCKS5 office.example:1080; DIRECT';
    return 'DIRECT';
}
