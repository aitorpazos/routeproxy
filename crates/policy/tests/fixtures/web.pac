/* No URL-dependent rules. */
function FindProxyForURL(url, host) {
    if (host == "docs.test") return "PROXY web.example:3128";
    if (shExpMatch(host, "*.browser-skip.test")) return "DIRECT";
    return "PROXY web.example:3128";
}
