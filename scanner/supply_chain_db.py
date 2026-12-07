"""Curated software supply-chain knowledge base (Module 8, Group 2).

Maps client-side JavaScript libraries, web-server banners and CMS
generations to known CVEs and end-of-life status, and validates exposed
dependency manifests. Matching is purely version based and deliberately
conservative: when a version cannot be determined, nothing is reported.
This table is hand-curated, so it must be reviewed against NVD / vendor
advisories before it is relied upon for a new engagement.
"""

import json
import re
from urllib.parse import urlparse

_VER = r"(\d+\.\d+(?:\.\d+)?)"


def parse_version(text):
    """Return (major, minor, patch) for '1.12.4', '8.5' or '7'; None if invalid."""
    if text is None:
        return None
    m = re.match(r"^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(text))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))


def _entry(cve, severity, description, *ranges):
    """Build one vulnerability entry; each range is (introduced, fixed)."""
    return {"cve": cve, "severity": severity,
            "description": description, "ranges": list(ranges)}


def _affected(version_tuple, entry):
    """True if version_tuple lies in any [introduced, fixed) range of entry."""
    for introduced, fixed in entry["ranges"]:
        low = parse_version(introduced) if introduced else (0, 0, 0)
        high = parse_version(fixed) if fixed else None
        if version_tuple >= low and (high is None or version_tuple < high):
            return True
    return False


# ------------------------------------------------------------------
# Client-side JavaScript libraries
# ------------------------------------------------------------------
LIBRARIES = {
    "jquery-ui": {
        "label": "jQuery UI",
        "url_re": r"jquery[-.]?ui[-./@_]?v?" + _VER,
        "name_re": r"jquery[-.]?ui",
        "content_res": [r"jquery\s+ui\s*(?:-\s*)?v?" + _VER],
        "content_needs": None,
        "vulns": [
            _entry("CVE-2021-41182", "medium",
                   "XSS in the altField option of the Datepicker widget",
                   (None, "1.13.0")),
            _entry("CVE-2021-41183", "medium",
                   "XSS in the *Text options of the Datepicker widget",
                   (None, "1.13.0")),
            _entry("CVE-2021-41184", "medium",
                   "XSS in the 'of' option of the position() utility",
                   (None, "1.13.0")),
            _entry("CVE-2022-31160", "medium",
                   "XSS in the checkboxradio widget",
                   (None, "1.13.2")),
        ],
        "eol": None,
    },
    "jquery": {
        "label": "jQuery",
        "url_re": r"jquery(?![-.]?ui)[-./@_]?v?" + _VER,
        "name_re": r"jquery(?![-.]?ui)",
        "content_res": [r"jquery(?:\s+javascript\s+library)?\s+v?" + _VER],
        "content_needs": None,
        "vulns": [
            _entry("CVE-2020-11022", "medium",
                   "XSS in htmlPrefilter when untrusted HTML reaches DOM manipulation methods",
                   ("1.2.0", "3.5.0")),
            _entry("CVE-2020-11023", "medium",
                   "XSS when HTML containing option elements reaches DOM manipulation methods",
                   ("1.0.3", "3.5.0")),
            _entry("CVE-2019-11358", "medium",
                   "prototype pollution through jQuery.extend(true, ...)",
                   (None, "3.4.0")),
            _entry("CVE-2015-9251", "medium",
                   "XSS through cross-domain Ajax requests without an explicit dataType",
                   (None, "3.0.0")),
            _entry("CVE-2012-6708", "medium",
                   "XSS because jQuery(strInput) does not reliably separate selectors from HTML",
                   (None, "1.9.0")),
        ],
        "eol": None,
    },
    "bootstrap": {
        "label": "Bootstrap",
        "url_re": r"bootstrap[-./@_]?v?" + _VER,
        "name_re": r"bootstrap(?![-.]?[a-z]*(?:table|datepicker|select|slider|switch|tour))",
        "content_res": [r"bootstrap\s+v" + _VER],
        "content_needs": None,
        "vulns": [
            _entry("CVE-2019-8331", "medium",
                   "XSS through the tooltip / popover data-template attribute",
                   ("3.0.0", "3.4.1"), ("4.0.0", "4.3.1")),
            _entry("CVE-2018-14040", "medium",
                   "XSS through the collapse data-parent attribute",
                   ("3.0.0", "3.4.0"), ("4.0.0", "4.1.2")),
            _entry("CVE-2018-14041", "medium",
                   "XSS through the scrollspy data-target attribute",
                   ("3.0.0", "3.4.0"), ("4.0.0", "4.1.2")),
            _entry("CVE-2018-14042", "medium",
                   "XSS through the tooltip data-container attribute",
                   ("3.0.0", "3.4.0"), ("4.0.0", "4.1.2")),
        ],
        "eol": None,
    },
    "angularjs": {
        "label": "AngularJS",
        "url_re": r"angular(?:js)?[-./@_]?v?" + _VER,
        "name_re": r"angular(?:js)?(?![-a-z])",
        "content_res": [r"angularjs\s+v" + _VER],
        "content_needs": None,
        "vulns": [
            _entry("CVE-2019-10768", "medium",
                   "prototype pollution through the merge() function",
                   (None, "1.7.9")),
            _entry("CVE-2020-7676", "medium",
                   "XSS through insufficient HTML sanitisation",
                   (None, "1.8.0")),
        ],
        "eol": lambda vt: ("AngularJS 1.x reached end of life on 31 December 2021 "
                           "and no longer receives security fixes") if vt[0] == 1 else None,
    },
    "lodash": {
        "label": "lodash",
        "url_re": r"lodash(?:\.core)?[-./@_]?v?" + _VER,
        "name_re": r"lodash",
        "content_res": [r"lodash(?:\.js)?\s+v?(\d+\.\d+\.\d+)",
                        r"VERSION\s*=\s*['\"](\d+\.\d+\.\d+)['\"]"],
        "content_needs": "lodash",
        "vulns": [
            _entry("CVE-2019-10744", "high",
                   "prototype pollution in defaultsDeep", (None, "4.17.12")),
            _entry("CVE-2020-8203", "high",
                   "prototype pollution in zipObjectDeep", (None, "4.17.19")),
            _entry("CVE-2021-23337", "high",
                   "command injection through the template function",
                   (None, "4.17.21")),
            _entry("CVE-2020-28500", "medium",
                   "ReDoS in toNumber, trim and trimEnd", (None, "4.17.21")),
        ],
        "eol": None,
    },
    "moment": {
        "label": "Moment.js",
        "url_re": r"moment(?:\.js)?[-./@_]?v?" + _VER,
        "name_re": r"moment(?![-.]?[a-z]*(?:timezone|range|duration))",
        "content_res": [r"//!\s*version\s*:\s*(\d+\.\d+\.\d+)",
                        r"moment\.version\s*=\s*['\"](\d+\.\d+\.\d+)['\"]"],
        "content_needs": "moment",
        "vulns": [
            _entry("CVE-2022-24785", "high",
                   "path traversal through user-supplied locale names",
                   (None, "2.29.2")),
            _entry("CVE-2022-31129", "high",
                   "ReDoS in RFC 2822 date parsing", ("2.18.0", "2.29.4")),
        ],
        "eol": None,
    },
}


def identify_from_url(url):
    """Return [(library_key, version_or_None)] for libraries a script URL names."""
    parts = urlparse(url)
    target = (parts.path + ("?" + parts.query if parts.query else "")).lower()
    found = []
    for key, lib in LIBRARIES.items():
        m = re.search(lib["url_re"], target)
        if m:
            found.append((key, m.group(1)))
        elif re.search(lib["name_re"], target):
            found.append((key, None))
    return found


def version_from_content(key, text):
    """Read a library version from the first 300 KB of its script body."""
    lib = LIBRARIES.get(key)
    if not lib or not text:
        return None
    body = text[:300000]
    if lib["content_needs"] and lib["content_needs"] not in body.lower():
        return None
    for rx in lib["content_res"]:
        m = re.search(rx, body, re.IGNORECASE)
        if m:
            return m.group(1)
    return None


def match_library(key, version):
    """Return the vulnerability entries of library `key` that affect `version`."""
    lib = LIBRARIES.get(key)
    vt = parse_version(version)
    if not lib or vt is None:
        return []
    return [e for e in lib["vulns"] if _affected(vt, e)]


def library_eol_note(key, version):
    """Return an end-of-life sentence for the library version, or None."""
    lib = LIBRARIES.get(key)
    vt = parse_version(version)
    if not lib or vt is None or not lib.get("eol"):
        return None
    return lib["eol"](vt)


# ------------------------------------------------------------------
# Web-server banners
# ------------------------------------------------------------------
SERVER_PRODUCTS = {
    "apache": {
        "label": "Apache HTTP Server",
        "re": r"apache/" + _VER,
        "vulns": [
            _entry("CVE-2021-41773", "critical",
                   "path traversal and remote code execution in Apache 2.4.49",
                   ("2.4.49", "2.4.50")),
            _entry("CVE-2021-42013", "critical",
                   "incomplete fix of CVE-2021-41773 allowing path traversal and remote code execution",
                   ("2.4.49", "2.4.51")),
            _entry("CVE-2023-25690", "high",
                   "HTTP request splitting through mod_proxy when RewriteRule or ProxyPassMatch use request data",
                   ("2.4.0", "2.4.56")),
        ],
        "eol": lambda vt: ("Apache HTTP Server 2.2 and earlier are end of life "
                           "(2.2.x since 2017) and receive no security fixes")
        if vt < (2, 4, 0) else None,
    },
    "nginx": {
        "label": "nginx",
        "re": r"nginx/" + _VER,
        "vulns": [
            _entry("CVE-2021-23017", "high",
                   "off-by-one in the DNS resolver that can overwrite memory",
                   ("0.6.18", "1.20.1")),
        ],
        "eol": None,
    },
}


def match_server_banner(banner):
    """Return [(label, version, entries)] for products named in a Server header."""
    results = []
    for prod in SERVER_PRODUCTS.values():
        m = re.search(prod["re"], banner or "", re.IGNORECASE)
        if not m:
            continue
        version = m.group(1)
        vt = parse_version(version)
        entries = [e for e in prod["vulns"] if _affected(vt, e)]
        note = prod["eol"](vt) if prod.get("eol") else None
        if note:
            entries.append({"cve": "END-OF-LIFE", "severity": "medium",
                            "description": note, "ranges": []})
        if entries:
            results.append((prod["label"], version, entries))
    return results


# ------------------------------------------------------------------
# CMS generations
# ------------------------------------------------------------------
CMS_PRODUCTS = {
    "wordpress": {"label": "WordPress", "generator_re": r"wordpress\s+(\d+(?:\.\d+){0,2})"},
    "drupal": {"label": "Drupal", "generator_re": r"drupal\s+(\d+(?:\.\d+){0,2})"},
    "joomla": {"label": "Joomla", "generator_re": None},
}

_DRUPAL_EOL = {7: "5 January 2025", 8: "2 November 2021", 9: "1 November 2023"}


def identify_cms(generator):
    """Return (cms_key, version) from a meta generator string, or None."""
    for key, prod in CMS_PRODUCTS.items():
        if not prod["generator_re"]:
            continue
        m = re.search(prod["generator_re"], generator or "", re.IGNORECASE)
        if m:
            return key, m.group(1)
    return None


def parse_joomla_manifest(text):
    """Return the Joomla version from /administrator/manifests/files/joomla.xml."""
    if not text or "<extension" not in text.lower():
        return None
    m = re.search(r"<version>\s*(\d+\.\d+(?:\.\d+){0,2})\s*</version>", text)
    return m.group(1) if m else None


def cms_eol_note(key, version):
    """Return an end-of-life sentence for a CMS version, or None."""
    vt = parse_version(version)
    if vt is None:
        return None
    if key == "drupal":
        if vt[0] in _DRUPAL_EOL:
            return f"Drupal {vt[0]} reached end of life on {_DRUPAL_EOL[vt[0]]}"
        if vt[0] < 7:
            return f"Drupal {vt[0]} is end of life"
    if key == "joomla" and vt[0] <= 3:
        return "Joomla 3 reached end of life on 17 August 2023"
    return None


# ------------------------------------------------------------------
# Exposed dependency manifests
# ------------------------------------------------------------------
MANIFEST_FILES = [
    ("composer.lock", "medium", "A lock file reveals the exact version of every PHP dependency, which lets an attacker look up matching CVEs"),
    ("composer.json", "low", "The manifest reveals which PHP libraries the application depends on"),
    ("package-lock.json", "medium", "A lock file reveals the exact version of every Node.js dependency, which lets an attacker look up matching CVEs"),
    ("package.json", "low", "The manifest reveals which Node.js libraries the application depends on"),
    ("yarn.lock", "medium", "A lock file reveals the exact version of every Node.js dependency, which lets an attacker look up matching CVEs"),
    ("Pipfile.lock", "medium", "A lock file reveals the exact version of every Python dependency, which lets an attacker look up matching CVEs"),
    ("requirements.txt", "low", "The file reveals which Python packages and versions the application uses"),
    ("Gemfile.lock", "medium", "A lock file reveals the exact version of every Ruby gem, which lets an attacker look up matching CVEs"),
    ("pom.xml", "low", "The Maven descriptor reveals the Java dependencies and build configuration"),
    ("go.mod", "low", "The module file reveals the Go dependencies of the application"),
]


def _count(value):
    """Length of a dict or list, else 0."""
    return len(value) if isinstance(value, (dict, list)) else 0


def validate_manifest(path, text):
    """Return a one-line description if `text` really is the manifest `path`, else None."""
    name = path.lower()
    try:
        if name in ("composer.json", "package.json", "composer.lock",
                    "package-lock.json", "pipfile.lock"):
            data = json.loads(text)
            if not isinstance(data, dict):
                return None
            if name == "composer.json":
                if "require" not in data and "require-dev" not in data:
                    return None
                return (f"declares {_count(data.get('require'))} runtime and "
                        f"{_count(data.get('require-dev'))} development dependencies")
            if name == "package.json":
                if "dependencies" not in data and "devDependencies" not in data:
                    return None
                return (f"declares {_count(data.get('dependencies'))} runtime and "
                        f"{_count(data.get('devDependencies'))} development dependencies")
            if name == "composer.lock":
                if not isinstance(data.get("packages"), list):
                    return None
                return f"pins {len(data['packages'])} exact package versions"
            if name == "package-lock.json":
                if "lockfileVersion" not in data:
                    return None
                return (f"pins {_count(data.get('packages') or data.get('dependencies'))} "
                        "exact package versions")
            if "_meta" not in data or "default" not in data:
                return None
            return f"pins {_count(data.get('default'))} exact package versions"
    except ValueError:
        return None

    if name == "yarn.lock":
        if "# yarn lockfile v1" in text or "__metadata:" in text:
            return "locks the resolved version of every Node.js dependency"
        return None
    if name == "requirements.txt":
        pins = [ln for ln in text.splitlines()
                if re.match(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*(\[[^\]]*\])?\s*(==|>=|<=|~=|>|<)\s*\d", ln.strip())]
        return f"lists {len(pins)} version-pinned Python packages" if len(pins) >= 2 else None
    if name == "gemfile.lock":
        if "GEM" in text and "remote:" in text and "DEPENDENCIES" in text:
            return "locks the resolved version of every Ruby gem"
        return None
    if name == "pom.xml":
        if "<project" in text and "<modelVersion" in text:
            return f"declares {text.count('<dependency>')} Maven dependencies"
        return None
    if name == "go.mod":
        if re.search(r"^module\s+\S+", text, re.M) and re.search(r"^go\s+\d", text, re.M):
            return "declares the Go module and its requirements"
        return None
    return None
