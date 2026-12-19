"""A single self-contained HTML page: inline CSS, no scripts, no external assets.

Every value from the report is HTML-escaped. Source URLs are shown as text, not
links, so opening the page makes no network requests at all.
"""

from __future__ import annotations

from html import escape

CSS = """
:root{--fg:#1b1f24;--muted:#57606a;--bg:#fff;--line:#d0d7de;--bad:#a40e26;--warn:#7d4e00;--ok:#116329;--chip:#f6f8fa}
@media (prefers-color-scheme:dark){
:root{--fg:#e6edf3;--muted:#9da7b3;--bg:#0d1117;--line:#30363d;--bad:#ff7b72;--warn:#d29922;--ok:#3fb950;--chip:#161b22}
}
*{box-sizing:border-box}
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;
color:var(--fg);background:var(--bg);margin:0 auto;max-width:1200px;padding:24px}
h1{font-size:1.6em;margin:0 0 4px}
h2{font-size:1.2em;margin-top:2em;border-bottom:1px solid var(--line);padding-bottom:4px}
.level{font-size:2.4em;font-weight:700}
.muted{color:var(--muted)}
.note{border-left:4px solid var(--line);padding:4px 12px;color:var(--muted)}
table{border-collapse:collapse;width:100%;font-size:.9em}
th,td{border:1px solid var(--line);padding:4px 6px;text-align:left;vertical-align:top}
th{background:var(--chip)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9em;word-break:break-all}
.chip{display:inline-block;background:var(--chip);border:1px solid var(--line);border-radius:10px;padding:0 6px;margin:1px;font-size:.85em}
.b{color:var(--bad);font-weight:600}
.w{color:var(--warn)}
.ok{color:var(--ok)}
details{margin:2px 0}
summary{cursor:pointer}
"""


def _e(v) -> str:
    return escape("–" if v in (None, "") else str(v), quote=True)


def render(rep: dict) -> str:
    b = rep["body"]
    s = b["summary"]
    level = s["level"] or "n/a"
    out = ["<!doctype html>", '<html lang="en-GB"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
           f"<title>unplugcheck report: {_e(level)}</title><style>{CSS}</style></head><body>",
           "<h1>unplugcheck report</h1>",
           f'<div class="level">{_e(level)}</div><div><strong>{_e(s["level_name"])}</strong> '
           f'<span class="muted">under rubric v{_e(b["rubric_version"])} (the project\'s own draft rubric, not a standard)</span></div>',
           f'<p class="note">{_e(rep["disclaimer"])}</p>',
           f'<p class="muted">Report hash <code>{_e(rep["report_hash"])}</code></p>']
    if s["caps"]:
        out.append("<h2>What capped the level</h2><table><tr><th>Breaker</th><th>Caps at</th><th>Rows</th></tr>")
        for c in s["caps"]:
            out.append(f'<tr><td class="b">{_e(c["breaker"])}</td><td>{_e(c["cap"])}</td><td>'
                       + " ".join(f"<code>{_e(r)}</code>" for r in c["rows"]) + "</td></tr>")
        out.append("</table>")
    if s["not_assessed"]:
        out.append("<p class=\"muted\">Not assessed in this version: "
                   + ", ".join(f"{_e(n['breaker'])} ({_e(n['reason'])})" for n in s["not_assessed"]) + ".</p>")
    dr = s.get("drill")
    if dr is not None:
        out.append("<h2>Disconnect drill</h2><table><tr><th>Runtime</th><th>Result</th><th>Context</th><th>Label</th>"
                   "<th>Version</th><th>Drill hash</th></tr>")
        for d in dr["drills"]:
            out.append(f"<tr><td>{_e(d['runtime'])}</td><td>{_e(d['result'])}</td><td>{_e(d['context'])}</td>"
                       f"<td>{_e(d['label'])}</td><td>{_e(d['version'])}</td><td><code>{_e(d['drill_hash'])}</code></td></tr>")
        out.append("</table>")
        if dr["uncovered_runtimes"]:
            out.append(f"<p class=\"muted\">Runtimes found but not drilled: {_e(', '.join(dr['uncovered_runtimes']))}.</p>")
    diff = rep.get("baseline_diff")
    if diff:
        cls = "b" if diff["regression"] else "ok"
        out.append(f'<h2>Change since baseline</h2><p class="{cls}">{"Regression" if diff["regression"] else "No regression"}: '
                   f'level {_e(diff["level"]["before"])} → {_e(diff["level"]["after"])}</p><ul>')
        for label, key in (("New breakers", "breakers_added"), ("Breakers cleared", "breakers_removed"),
                           ("Rows added", "rows_added"), ("Rows removed", "rows_removed")):
            if diff.get(key):
                out.append(f"<li>{label}: " + ", ".join(f"<code>{_e(x)}</code>" for x in diff[key]) + "</li>")
        for c in diff["rows_changed"]:
            out.append(f"<li>Changed <code>{_e(c['id'])}</code>: "
                       + "; ".join(f"{_e(k)} {_e(v['before'])} → {_e(v['after'])}" for k, v in c["changes"].items()) + "</li>")
        out.append("</ul>")
    cov = s["coverage"]
    out.append(f"<h2>Coverage</h2><p>{cov['rows']} ledger rows; {cov['rows_with_known_jurisdiction']} with a known jurisdiction. "
               "Evidence: " + ", ".join(f"{_e(k)} {v}" for k, v in cov["by_evidence_grade"].items())
               + ". Jurisdictions: " + ", ".join(f"{_e(k)} {v}" for k, v in cov["by_jurisdiction"].items()) + ".</p>")
    if b["inventory"]:
        out.append("<h2>AI components found</h2><ul>")
        for name, info in b["inventory"].items():
            out.append(f"<li><strong>{_e(name)}</strong>: {_e('; '.join(info['detected_by']))}</li>")
        out.append("</ul>")
    out.append("<h2>Dependency ledger</h2>")
    if b["ledger"]:
        out.append("<table><tr><th>Area</th><th>Component</th><th>Target</th><th>Status</th><th>Evidence</th>"
                   "<th>Controller</th><th>Jurisdiction</th><th>Breakers</th></tr>")
        for r in b["ledger"]:
            ctrl = (r["controller"] or {}).get("name") or "unknown"
            jur = (r["jurisdiction"] or {}).get("country") or "unknown"
            ev = "".join(f"<div><span class=\"chip\">{_e(e['grade'])}</span> {_e(e['source'])}: {_e(e['detail'])}</div>"
                         for e in r["evidence"])
            st_cls = "b" if r["status"] in ("enabled", "unknown") and r["breakers"] else ""
            out.append(f"<tr><td>{_e(r['area'])}</td><td>{_e(r['component'])}</td><td><code>{_e(r['target'])}</code>"
                       f"<div class=\"muted\">{_e(r['description'])}</div></td><td class=\"{st_cls}\">{_e(r['status'])}</td>"
                       f"<td><details><summary>{_e(r['evidence_grade'])}</summary>{ev}</details></td><td>{_e(ctrl)}</td>"
                       f"<td>{_e(jur)}</td><td class=\"b\">{_e(', '.join(r['breakers']))}</td></tr>")
        out.append("</table>")
    else:
        out.append("<p>No dependencies were found in the searched locations.</p>")
    if b.get("containers"):
        out.append("<h2>Containers</h2><table><tr><th>Name</th><th>Image</th><th>Registry</th><th>Running</th></tr>")
        for c in b["containers"]:
            out.append(f"<tr><td>{_e(c['name'])}</td><td><code>{_e(c['image'])}</code></td><td>{_e(c['registry'])}</td>"
                       f"<td>{_e(c['running'])}</td></tr>")
        out.append("</table>")
    for imp in b.get("imports") or []:
        out.append(f"<h2>Imported: {_e(imp['tool'])} ({_e(imp['kind'])})</h2>"
                   f"<p class=\"muted\">File {_e(imp['file'])}, <code>{_e(imp['sha256'])}</code>. "
                   "Imported findings are the source tool's; they do not change the unplugcheck level.</p>")
        for n in imp["notes"]:
            out.append(f"<p class=\"muted\">{_e(n)}</p>")
        if imp["findings"]:
            out.append("<table><tr><th>Severity</th><th>ID</th><th>Finding</th><th>Location</th></tr>")
            for f in imp["findings"]:
                cls = "b" if f["severity"] in ("critical", "high") else ("w" if f["severity"] == "medium" else "")
                out.append(f"<tr><td class=\"{cls}\">{_e(f['severity'])}</td><td>{_e(f['id'])}</td><td>{_e(f['title'])}</td>"
                           f"<td><code>{_e(f['location'])}</code></td></tr>")
            out.append("</table>")
    if b["limitations"]:
        out.append("<h2>Limitations of this run</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in b["limitations"]) + "</ul>")
    out.append(f"<p class=\"muted\">Generated {_e(rep['meta']['generated_at'])} by unplugcheck {_e(b['tool']['version'])} "
               f"(dataset v{_e(b['dataset_version'])}). Generation time and host name are not covered by the hash.</p>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"
