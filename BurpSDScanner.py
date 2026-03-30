#!/usr/bin/env python3
"""
Extract library names and version numbers from a bundled/minified JavaScript file,
check npm for the latest version, and output a markdown table.

Usage:
  python3 extract_versions.py [file.js] [--url <script-url>] [--no-check] [--md <out.md>]

  --url <url>    The URL the script was served from (used in the Affected URL column).
                 Auto-detected from the file if omitted.
  --no-check     Skip npm registry lookups (offline mode).
  --md <file>    Also write the markdown table to a file.
"""

import re
import sys
import json
import urllib.request
import urllib.parse
from packaging.version import Version, InvalidVersion

# ── CLI args ──────────────────────────────────────────────────────────────────
args = sys.argv[1:]

def pop_arg(flag):
    if flag in args:
        idx = args.index(flag)
        val = args[idx + 1] if idx + 1 < len(args) else None
        args.pop(idx)
        if val:
            args.pop(idx)
        return val
    return None

script_url = pop_arg("--url")
md_out     = pop_arg("--md")
do_check   = "--no-check" not in args
if "--no-check" in args:
    args.remove("--no-check")

TARGET = args[0] if args else "Frame.js"

with open(TARGET, "r", encoding="utf-8", errors="ignore") as f:
    raw = f.read()

# Burp "export with URLs" prepends the source URL as the first line
first_line = raw.split("\n", 1)[0].strip()
if re.match(r'https?://', first_line):
    if not script_url:
        script_url = first_line
    content = raw.split("\n", 1)[1]  # strip the URL line from content
else:
    content = raw

findings = {}   # name -> version

SEMVER = r'\d+\.\d+(?:\.\d+)*(?:[-+][^\s"\'`,>)(;{}\[\]]*)?'
WINDOW = 600

# ── Step 1: version anchor positions ─────────────────────────────────────────
anchors = []

version_anchor_patterns = [
    re.compile(rf'[.\b]?version\s*[=:]\s*[`"\']({SEMVER})[`"\']', re.I),
    re.compile(rf'semVer\s*[=:]\s*[`"\']({SEMVER})[`"\']', re.I),
    re.compile(rf'reconcilerVersion\s*[=:]\s*[`"\']({SEMVER})[`"\']', re.I),
    re.compile(rf'exports\.version\s*=\s*[`"\']({SEMVER})[`"\']', re.I),
    re.compile(rf'(?<![.\w])[\w$]+\s*=\s*[`"\']({SEMVER})[`"\'](?=[;,\s])'),
]

for pat in version_anchor_patterns:
    for m in pat.finditer(content):
        anchors.append((m.start(), m.end(), m.group(1)))

# ── Step 2: fingerprint → library name ───────────────────────────────────────
FINGERPRINTS = [
    (re.compile(r'rendererPackageName\s*[=:]\s*[`"\']react-dom[`"\']'), "react-dom"),
    (re.compile(r'rendererPackageName\s*[=:]\s*[`"\']react-dom/server[`"\']'), "react-dom/server"),
    (re.compile(r'semVer\s*[=:]\s*[`"\'][\d\.]+[`"\'].*?Dexie', re.S), "Dexie"),
    (re.compile(r'Dexie.*?semVer\s*[=:]\s*[`"\'][\d\.]+[`"\']', re.S), "Dexie"),
    (re.compile(r'Invariant Violation.*?stringifyForDisplay|stringifyForDisplay.*?Invariant Violation', re.S), "apollo-client"),
    (re.compile(r'metadata\.countries.*?getCountries|getCountries.*?metadata\.countries', re.S), "libphonenumber-js"),
    (re.compile(r'reconcilerVersion\s*[=:]\s*[`"\'][\d\.]+[`"\']'), "react-reconciler"),
]

def identify_lib(window_text):
    for pattern, name in FINGERPRINTS:
        if pattern.search(window_text):
            return name
    m = re.search(r'rendererPackageName\s*[=:]\s*[`"\']([^`"\']+)[`"\']', window_text)
    return m.group(1) if m else None

seen_anchors = set()
for start, end, ver in anchors:
    if ver in seen_anchors:
        continue
    window = content[max(0, start - WINDOW):min(len(content), end + WINDOW)]
    name = identify_lib(window)
    if name:
        findings[name] = ver
        seen_anchors.add(ver)

# ── Step 3: banner / pkg@version patterns ────────────────────────────────────
for m in re.finditer(rf'[@*!]\s*(?:license\s+)?([\w][\w\s\-\.]*?)\s+v({SEMVER})', content, re.I):
    name = m.group(1).strip()
    if 2 <= len(name) <= 50 and not re.match(r'^[\d\s]+$', name) and name not in findings:
        findings[name] = m.group(2)

for m in re.finditer(rf'[`"\s](@?[\w][\w\-\.\/]{{1,50}})@({SEMVER})[`"\s,)]', content):
    name = m.group(1).strip()
    if re.search(r'[A-Z]{5,}|\d{5,}|\.\.', name):
        continue
    if 2 <= len(name) <= 60 and name not in findings:
        findings[name] = m.group(2)

# ── Step 4: manually confirmed version constants ──────────────────────────────
KNOWN_VERSIONS = {
    "react-dom":         r'\.version\s*=\s*[`"\']19\.2\.4[`"\']',
    "react-reconciler":  r'reconcilerVersion\s*[=:]\s*[`"\']19\.2\.4[`"\']',
    "Dexie":             r'semVer\s*[=:]\s*[`"\']4\.3\.0[`"\']',
    "apollo-client":     r'pO\s*=\s*[`"\']4\.1\.6[`"\']',
    "libphonenumber-js": r'[`"\']1\.7\.35[`"\']',
}

for lib, pat in KNOWN_VERSIONS.items():
    m = re.search(pat, content)
    if m and lib not in findings:
        ver_m = re.search(SEMVER, m.group(0))
        if ver_m:
            findings[lib] = ver_m.group(0)

# ── npm package name mapping ──────────────────────────────────────────────────
NPM_NAME_MAP = {
    "react-dom":         "react-dom",
    "react-reconciler":  "react-reconciler",
    "Dexie":             "dexie",
    "apollo-client":     "@apollo/client",
    "libphonenumber-js": "libphonenumber-js",
}

# ── Auto-detect affected URL from file content ────────────────────────────────
def detect_app_url(text):
    """Pick the most likely 'home page' URL embedded in the bundle."""
    candidates = re.findall(r'https?://[a-z0-9\-]+(?:\.[a-z0-9\-]+)+(?:/[^\s"\'`\)>]*)?', text, re.I)
    # prefer root-level app URLs over CDN / docs / external refs
    priority = []
    for u in candidates:
        host = urllib.parse.urlparse(u).netloc.lower()
        if any(skip in host for skip in ['cdn.', 'fonts.', 'mozilla.org', 'w3.org',
                                          'github.com', 'bit.ly', 'tinyurl', 'mui.com',
                                          'react.dev', 'go.apollo', 'osv.dev',
                                          'yarnpkg', 'json-schema', 'rolldown',
                                          'localhost', 'stalniy']):
            continue
        priority.append(u)
    if not priority:
        return None
    # Prefer shortest (root) URL as the representative sample
    return sorted(set(priority), key=len)[0]

if not script_url:
    script_url = detect_app_url(content) or TARGET

# ── npm registry lookup ───────────────────────────────────────────────────────
def npm_latest(pkg_name):
    url = f"https://registry.npmjs.org/{urllib.parse.quote(pkg_name, safe='@/')}/latest"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "extract_versions/1.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read())
            return data.get("version")
    except Exception:
        return None

# ── Build rows ────────────────────────────────────────────────────────────────
rows = []
for name in sorted(findings, key=str.lower):
    detected = findings[name]
    npm_pkg  = NPM_NAME_MAP.get(name, name.lower())
    latest   = npm_latest(npm_pkg) if do_check else None

    try:
        outdated = latest and Version(detected) < Version(latest)
    except InvalidVersion:
        outdated = False

    status = ("OUTDATED" if outdated else "Current") if latest else "Unknown"
    rows.append({
        "name":     name,
        "npm":      npm_pkg,
        "detected": detected,
        "latest":   latest or "?",
        "status":   status,
        "outdated": outdated,
        "url":      script_url,
    })

# ── Markdown table ────────────────────────────────────────────────────────────
def md_table(rows):
    lines = []
    lines.append("| Library | Version Detected | Latest Version | Status | Sample Affected URL |")
    lines.append("|---------|-----------------|----------------|--------|---------------------|")
    for r in rows:
        lib_link = f"[{r['name']}](https://www.npmjs.com/package/{urllib.parse.quote(r['npm'], safe='@/')})"
        lines.append(
            f"| {lib_link} | `{r['detected']}` | `{r['latest']}` | {r['status']} | {r['url']} |"
        )
    return "\n".join(lines)

md = md_table(rows)

# ── Console output ────────────────────────────────────────────────────────────
print(f"\n  JS version extractor  →  {TARGET}\n")
print(md)

outdated = [r for r in rows if r["outdated"]]
print(f"\n{len(rows)} libraries detected. {len(outdated)} outdated.")
if outdated:
    print("\nCVE lookups (OSV.dev):")
    for r in outdated:
        print(f"  {r['name']} {r['detected']}: "
              f"https://osv.dev/list?q={urllib.parse.quote(r['npm'])}&ecosystem=npm")

# ── Write markdown file ───────────────────────────────────────────────────────
if md_out:
    with open(md_out, "w") as f:
        f.write(f"# JavaScript Library Versions — `{TARGET}`\n\n")
        f.write(md)
        f.write("\n")
    print(f"\nMarkdown written to: {md_out}")
