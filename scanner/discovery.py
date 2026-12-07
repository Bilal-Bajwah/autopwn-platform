"""m9d/m9f: lightweight same-host page discovery for the webvuln scanner.

Depth-2 BFS: starts at base_url, adds known sub-applications, then follows
links found on EACH of those pages too (one more hop), so sub-app index
pages that route to their real vulnerable endpoints via query-string links
(e.g. Mutillidae's page=... navigation) are actually reached.
"""
import re
import urllib.parse

KNOWN_SUBAPPS = (
    "mutillidae/", "dvwa/", "phpMyAdmin/", "twiki/", "dav/",
)

_LINK_RE = re.compile(r'href=["\']([^"\'#]+)["\']', re.I)
_FORM_ACTION_RE = re.compile(r'<form[^>]+action=["\']([^"\']+)["\']', re.I)
_SKIP_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg",
             ".ico", ".woff", ".woff2", ".ttf", ".pdf", ".zip")


def _same_host_links(base_url, text, host):
    """m9f/m9m: collect both <a href=...> navigation links and
    <form action=...> targets. Many vulnerable endpoints (e.g.
    Mutillidae's user-info.php) are reachable only via a form's
    action attribute, not a plain href, so skipping forms silently
    drops those pages from scan coverage."""
    out = []
    for href in _LINK_RE.findall(text):
        if href.lower().endswith(_SKIP_EXT):
            continue
        url = urllib.parse.urljoin(base_url, href)
        if urllib.parse.urlparse(url).netloc != host:
            continue
        out.append(url)
    for action in _FORM_ACTION_RE.findall(text):
        if not action or action.lower().endswith(_SKIP_EXT):
            continue
        url = urllib.parse.urljoin(base_url, action)
        if urllib.parse.urlparse(url).netloc != host:
            continue
        out.append(url)
    return out


def discover_urls(base_url, session, timeout=10, max_pages=16, max_depth=2):
    """Return a list of absolute, same-host URLs worth running page-level
    checks against. Always includes base_url itself. Best-effort: network
    errors are swallowed and simply reduce what gets discovered.

    BFS up to max_depth hops: depth 0 = base_url, depth 1 = known
    sub-apps + links on base_url, depth 2 = links found on each depth-1
    page (this is what reaches, e.g., Mutillidae's real vulnerable pages,
    which are linked from its own index, not from the server root).
    """
    discovered = [base_url]
    seen = {base_url}
    host = urllib.parse.urlparse(base_url).netloc
    if not session:
        return discovered

    frontier = [(base_url, 0)]
    fetched_text = {}

    def _get_text(url):
        if url in fetched_text:
            return fetched_text[url]
        try:
            resp = session.get(url, timeout=timeout, allow_redirects=True)
            txt = resp.text if resp.status_code < 400 else None
        except Exception:
            txt = None
        fetched_text[url] = txt
        return txt

    # depth 1: known sub-apps are always probed first (highest value targets)
    if max_depth >= 1:
        for sub in KNOWN_SUBAPPS:
            if len(discovered) >= max_pages:
                break
            url = urllib.parse.urljoin(base_url, sub)
            if url in seen:
                continue
            txt = _get_text(url)
            if txt is not None:
                discovered.append(url)
                seen.add(url)
                frontier.append((url, 1))

    idx = 0
    while idx < len(frontier) and len(discovered) < max_pages:
        page_url, depth = frontier[idx]
        idx += 1
        if depth >= max_depth:
            continue
        txt = _get_text(page_url)
        if txt is None:
            continue
        for url in _same_host_links(page_url, txt, host):
            if len(discovered) >= max_pages:
                break
            if url in seen:
                continue
            discovered.append(url)
            seen.add(url)
            frontier.append((url, depth + 1))

    return discovered
