# BurpSDScanner

Extracts JavaScript library names and version numbers from a bundled/minified JS file exported from Burp Suite, checks npm for the latest version of each library, and outputs a markdown table with outdated library findings and OSV.dev CVE lookup links.

---

## Requirements

- Python 3.8+
- Burp Suite Professional

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Exporting Scripts from Burp Suite

> **Note:** The Find Scripts / Engagement Tools feature requires **Burp Suite Professional**.

1. Open Burp Suite and browse to your target so requests are populated in the **Target > Site Map**.
2. In the Site Map, right-click on the in-scope target host.
3. Hover over **Engagement tools** in the context menu.
4. Click **Find scripts**.
5. In the Find Scripts dialog, wait for results to populate (or enable **Dynamic update** to keep results live).
6. Click the **Export** button.
7. In the export dialog:
   - Check **Remove duplicates** to consolidate identical scripts.
   - Check **Include URLs** to prepend each exported file with its source URL (the script will auto-detect this).
8. Choose a save location and export. You will receive one or more `.js` files.

---

## Usage

```
python3 BurpSDScanner.py [file.js] [--url <script-url>] [--no-check] [--md <out.md>]
```

### Arguments

| Argument | Description |
|----------|-------------|
| `file.js` | Path to the exported JS file (defaults to `Frame.js`) |
| `--url <url>` | Manually specify the URL the script was served from. Auto-detected if **Include URLs** was used during export. |
| `--no-check` | Skip npm registry lookups (offline mode) |
| `--md <file>` | Write the markdown table to a file in addition to stdout |

### Examples

Basic scan:
```bash
python3 BurpSDScanner.py exported_script.js
```

Specify the affected URL manually:
```bash
python3 BurpSDScanner.py exported_script.js --url https://example.com
```

Offline mode, output to markdown file:
```bash
python3 BurpSDScanner.py exported_script.js --no-check --md findings.md
```

---

## Output

The script prints a markdown table to stdout:

| Library | Version Detected | Latest Version | Status | Sample Affected URL |
|---------|-----------------|----------------|--------|---------------------|
| [react-dom](https://www.npmjs.com/package/react-dom) | `18.2.0` | `19.2.4` | OUTDATED | https://example.com |

- **Status** is `OUTDATED`, `Current`, or `Unknown` (if the npm lookup failed).
- Outdated libraries are followed by [OSV.dev](https://osv.dev) CVE lookup links.

---

## Notes

- If **Include URLs** was selected during Burp export, the source URL is auto-detected from the first line of the file and used as the **Sample Affected URL** in the output.
- The tool detects common libraries via version anchors, banner comments, and `pkg@version` patterns embedded in minified bundles.
- Fingerprinting is included for: `react-dom`, `react-reconciler`, `Dexie`, `@apollo/client`, `libphonenumber-js`, and any library with a banner comment or `pkg@version` string.
