// Sanitized host-only sample. This source explicitly has no opinion on docs.test.
function FindProxyForURL(url, host) {
    if (host === 'docs.test') return 'DIRECT';
    if (dnsDomainIs(host, 'office.test')) {
        return 'SOCKS5 office.example:1080; SOCKS5 backup.example:1080';
    } else if (shExpMatch(host, 'ci?.office-alt.test')) {
        return 'SOCKS5 office.example:1080';
    }
    return 'DIRECT';
}
