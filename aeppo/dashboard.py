"""Offline, read-only dashboard for saved aeppo reports.

It reads a saved ``scan``, ``check`` or ``inventory`` JSON report, or the state of ``aeppo watch``
(``last.json`` and its ``history.jsonl``), and writes one self-contained HTML page.

Report values never become markup or code: findings travel as escaped JSON and are placed with
``textContent``; the tables rendered here are HTML-escaped. The only executable content is the
fixed script below, authorized by its digest in the page's CSP.
"""
import base64
import hashlib
import json
import os
import stat
import sys
import tempfile
from html import escape
from pathlib import Path


_STYLE = """
:root{color-scheme:light;--bg:#f6f5f1;--panel:#fffefa;--ink:#252923;--muted:#62685e;--line:#dddfd5;--accent:#356246;--soft:#e9eee6;--high:#a62d26;--medium:#866000;--low:#426889}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 'Avenir Next','Segoe UI',sans-serif}main{max-width:1440px;margin:auto;padding:28px 32px 36px}header{display:flex;justify-content:space-between;align-items:center;gap:20px;border-bottom:1px solid var(--line);padding-bottom:20px}
.brand{font-size:24px;font-weight:700;letter-spacing:-1px}
.brand span{font-size:13px;font-weight:500;letter-spacing:0;color:var(--muted);margin-left:12px}
.offline{font-size:12px;color:var(--accent);border:1px solid var(--line);padding:5px 10px;border-radius:5px}
.intro{display:flex;justify-content:space-between;align-items:end;gap:20px;margin:24px 0 18px}h1{font-size:23px;letter-spacing:-.6px;margin:0 0 4px}h2{font-size:17px;margin:0}p{margin:5px 0}
.muted,footer{color:var(--muted);font-size:13px}
.mono,code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.stats{display:flex;flex-wrap:wrap;gap:24px;border-block:1px solid var(--line);padding:14px 0;margin-bottom:20px}
.stat{display:flex;align-items:baseline;gap:8px}
.stat b{font-size:21px;font-variant-numeric:tabular-nums}
.stat span{font-size:12px;color:var(--muted)}
.high{color:var(--high)}
.medium{color:var(--medium)}
.low{color:var(--low)}
.filters{display:grid;grid-template-columns:minmax(180px,1fr) 180px 180px auto;gap:12px;align-items:end;margin-bottom:14px}label{display:grid;gap:5px;font-size:12px;font-weight:600;color:var(--muted)}input,select,button{font:inherit;color:inherit}input,select{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:5px;background:var(--panel);min-height:44px}button{cursor:pointer}button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.reset{min-height:44px;border:1px solid var(--line);border-radius:5px;background:transparent;padding:8px 14px}
.workspace{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(290px,1fr);border:1px solid var(--line);border-radius:7px;background:var(--panel);overflow:hidden;margin-top:10px}
.results{border-right:1px solid var(--line)}
.list-heading{padding:12px 16px;border-bottom:1px solid var(--line);font-size:12px;color:var(--muted);display:flex;justify-content:space-between}
.list{max-height:560px;overflow:auto}
.finding{width:100%;background:transparent;text-align:left;border:0;border-bottom:1px solid var(--line);padding:14px 16px;display:grid;grid-template-columns:75px minmax(0,1fr);gap:5px 12px}
.finding:hover{background:var(--bg)}
.finding[aria-pressed=true]{background:var(--soft)}
.badge{text-transform:uppercase;font-size:10px;letter-spacing:.6px;font-weight:700;align-self:start;padding-top:2px}
.finding-title{font-size:13px;font-weight:600;overflow-wrap:anywhere}
.location{font-size:12px;color:var(--muted);grid-column:2;overflow-wrap:anywhere}
.detail{padding:22px 24px;min-width:0;overflow-wrap:anywhere}
.detail h2{font-size:18px;margin:14px 0 12px}
.detail h3{font-size:11px;letter-spacing:.6px;text-transform:uppercase;color:var(--muted);margin:22px 0 6px}
.detail p{white-space:pre-wrap;font-size:14px}
.meta{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin:18px 0}
.meta dt{font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted)}
.meta dd{margin:3px 0 0;font-size:13px;white-space:pre-wrap}
.empty{padding:36px 20px;color:var(--muted)}
.empty strong{display:block;font-size:15px;color:var(--ink);margin-bottom:6px}
.pager{display:flex;justify-content:space-between;align-items:center;padding:10px 16px;gap:12px;border-top:1px solid var(--line);font-size:12px}
.pager button{border:1px solid var(--line);background:transparent;border-radius:4px;padding:6px 12px;min-height:36px}
.pager button:disabled{cursor:default;opacity:.4}footer{display:grid;gap:5px;margin-top:18px;border-top:1px solid var(--line);padding-top:14px}#report-name{overflow-wrap:anywhere}noscript p{padding:16px;border:1px solid var(--line)}
@media(max-width:800px){main{padding:18px 16px}
.filters{grid-template-columns:1fr 1fr}
.filters label:first-child{grid-column:1/-1}
.workspace{grid-template-columns:1fr}
.results{border-right:0;border-bottom:1px solid var(--line)}
.list{max-height:380px}
.intro{display:block}
.detail{padding:18px}
.stats{gap:15px}
.brand span{display:block;margin:0;font-size:12px}
.pager button{min-height:44px}}
.verdict{border:1px solid var(--line);border-left:5px solid var(--muted);border-radius:6px;padding:12px 16px;margin:0 0 18px;background:var(--panel)}
.verdict strong{display:block;font-size:15px;letter-spacing:.3px}
.verdict.danger{border-left-color:var(--high)}.verdict.danger strong{color:var(--high)}
.verdict.review{border-left-color:var(--medium)}.verdict.review strong{color:var(--medium)}
.verdict.clear{border-left-color:var(--accent)}.verdict.clear strong{color:var(--accent)}
.extra{margin-top:22px;border:1px solid var(--line);border-radius:7px;background:var(--panel);padding:16px 18px}
.extra h2{margin-bottom:10px}
.tablewrap{overflow:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);font-weight:600;white-space:nowrap;overflow-wrap:normal}
.filters.wide{grid-template-columns:minmax(180px,1fr) 160px 160px 200px auto}
@media(max-width:800px){.filters.wide{grid-template-columns:1fr 1fr}}
.summary{margin:0 0 20px}
.summary h2{margin-bottom:4px}
.summary .muted{margin-bottom:10px}
.summary td.num{font-variant-numeric:tabular-nums;text-align:right;white-space:nowrap}
.summary th.num{text-align:right}
@media(max-width:800px){.summary .rules{display:none}}
.place{background:transparent;border:0;padding:0;text-align:left;color:var(--accent);text-decoration:underline;text-underline-offset:3px;overflow-wrap:anywhere;min-height:24px}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#181c19;--panel:#202521;--ink:#e8ece4;--muted:#abb5a7;--line:#394238;--accent:#9cc5a6;--soft:#303e32;--high:#ff9a91;--medium:#e4c171;--low:#a0c4e5}}
"""

_SCRIPT = """
'use strict';
const report = JSON.parse(document.getElementById('report-data').textContent);
const findings = report.findings;
const sections = report.sections;
const sectionOrder = new Map(sections.map(([key], position) => [key, position]));
const sectionLabel = key => (sections.find(([k]) => k === key) || [key, key])[1];
const byId = id => document.getElementById(id);
const search = byId('search'), severity = byId('severity'), rule = byId('rule'), section = byId('section'), place = byId('place');
const where = f => f.line ? f.path + ':' + f.line : f.path;
const list = byId('list'), detail = byId('detail');
const pageSize = 100;
let page = 0, selected = -1;
const order = {high:0, medium:1, low:2};
// Check reports keep aeppo check's order: what runs on its own first, tests last; then severity.
const rank = f => sections.length ? (sectionOrder.has(f.section) ? sectionOrder.get(f.section) : sections.length) : 0;
const rows = findings.map((value, index) => ({value, index})).sort((a,b) => rank(a.value) - rank(b.value) || order[a.value.severity] - order[b.value.severity] || a.index - b.index);
function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}
byId('total').textContent = findings.length;
for (const level of ['high','medium','low']) byId('count-' + level).textContent = findings.filter(f => f.severity === level).length;
byId('files').textContent = new Set(findings.map(f => f.path)).size;
for (const id of [...new Set(findings.map(f => f.rule_id))].sort()) {
  const option = node('option', id); option.value = id; rule.append(option);
}
if (section) for (const [key, label] of sections) {
  if (!findings.some(f => f.section === key)) continue;
  const option = node('option', label); option.value = key; section.append(option);
}
if (place) for (const key of report.places) {
  const option = node('option', key); option.value = key; place.append(option);
}
function showDetail(index) {
  selected = index;
  detail.replaceChildren();
  for (const button of list.querySelectorAll('button')) button.setAttribute('aria-pressed', String(Number(button.dataset.index) === selected));
  if (index < 0) { detail.append(node('h2','Finding details'),node('p','Select a finding to inspect its location and recommendation.','muted')); return; }
  const f = findings[index];
  detail.append(node('span',f.severity + ' severity','badge ' + f.severity),node('h2',f.message),node('code',where(f)));
  const metadata = node('dl',undefined,'meta');
  for (const [label,value] of [['Rule',f.rule_id],['Category',f.category],['Confidence',f.confidence],['Line',f.line ? String(f.line) : '\u2014']]) {
    const group = node('div'); group.append(node('dt',label),node('dd',value)); metadata.append(group);
  }
  detail.append(metadata,node('h3','Recommendation'),node('p',f.recommendation));
  if (f.section) detail.append(node('h3','Check section'),node('p',sectionLabel(f.section)));
  detail.append(node('h3','Report only'),node('p','The source file is not opened or executed. Review the original context before deciding what to change.','muted'));
}
function update() {
  const query = search.value.trim().toLocaleLowerCase();
  const filtered = rows.filter(({value:f}) => (!severity.value || f.severity === severity.value) && (!rule.value || f.rule_id === rule.value) && (!section || !section.value || f.section === section.value) && (!place || !place.value || f.place === place.value) &&(!query || [f.path,f.rule_id,f.message,f.category,f.confidence,f.recommendation,f.section ? sectionLabel(f.section) : '',f.line ? String(f.line) : ''].some(v => v.toLocaleLowerCase().includes(query))));
  const pages = Math.max(1,Math.ceil(filtered.length/pageSize)); page = Math.min(page,pages-1);
  byId('result-count').textContent = filtered.length + ' of ' + findings.length + ' findings';
  byId('page-number').textContent = 'Page ' + (page+1) + ' of ' + pages;
  byId('previous').disabled = page === 0; byId('next').disabled = page+1 >= pages;
  list.replaceChildren();
  const visible = filtered.slice(page*pageSize,(page+1)*pageSize);
  for (const {value:f,index} of visible) {
    const button = node('button',undefined,'finding'); button.type='button'; button.dataset.index=index; button.setAttribute('aria-pressed',String(index === selected));
    button.append(node('span',f.severity,'badge ' + f.severity),node('span',f.rule_id + ' \u00b7 ' + f.message,'finding-title'),node('span',(f.section && sections.length ? sectionLabel(f.section) + ' \u00b7 ' : '') + where(f),'location mono'));
    button.addEventListener('click',() => showDetail(index)); list.append(button);
  }
  if (!visible.length) {
    const empty = node('div',undefined,'empty');
    empty.append(node('strong',findings.length ? 'No matching findings' : 'No findings in this saved report'),node('span',findings.length ? 'Change or reset the filters.' : 'This is not a guarantee that the project is safe.')); list.append(empty);
  }
  if (!visible.some(row => row.index === selected)) showDetail(visible.length ? visible[0].index : -1);
}
for (const control of [search,severity,rule,section,place].filter(Boolean)) control.addEventListener(control === search ? 'input' : 'change',() => {page=0;update();});
byId('reset').addEventListener('click',() => {search.value='';severity.value='';rule.value='';if (section) section.value='';if (place) place.value='';page=0;update();search.focus();});
// The summary table's places pick the Place filter; their text came from the report and was escaped.
for (const button of document.querySelectorAll('button.place')) button.addEventListener('click',() => {
  search.value='';severity.value='';rule.value='';place.value=button.dataset.place;page=0;selected=-1;update();place.scrollIntoView({block:'start'});place.focus();
});
byId('previous').addEventListener('click',() => {page--;update();});
byId('next').addEventListener('click',() => {page++;update();});
update();
"""


def _digest(text):
    return base64.b64encode(hashlib.sha256(text.encode('utf-8')).digest()).decode('ascii')


_VERDICTS = {
    "danger": ("DANGER", "Strong signs of malicious or dangerous behaviour. Read these findings before going further."),
    "review": ("REVIEW", "Findings that need a human to judge."),
    "clear": ("NO KNOWN ISSUES", "Nothing found by aeppo's rules. This is not a guarantee of safety."),
}
_TITLES = {"scan": "Scan findings", "check": "Repository check", "inventory": "This machine's inventory", "watch": "Watch: latest check and history"}


def _sections():
    from aeppo.check import SECTIONS
    return [[key, heading] for key, heading, _affects in SECTIONS]


TOP_LEVEL = "(top level)"


def _place(kind, finding):
    """Where a finding belongs in the summary: the tool, project or file an inventory or watch
    finding names, or the first folder of a scan path (one repository when a folder of repositories
    was scanned)."""
    if kind in {"inventory", "watch"}:
        return finding["path"]
    path = finding["path"].replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    head, separator, _rest = path.lstrip("/").partition("/")
    return head if separator and head else TOP_LEVEL


def _summary(report):
    """Findings counted per place, most severe first; None when everything is in one place."""
    kind = report["kind"]
    if kind not in {"scan", "inventory", "watch"}:
        return None
    counts = {}
    for finding in report["findings"]:
        entry = counts.setdefault(_place(kind, finding), {"high": 0, "medium": 0, "low": 0, "rules": {}})
        entry[finding["severity"]] += 1
        entry["rules"][finding["rule_id"]] = entry["rules"].get(finding["rule_id"], 0) + 1
    if len(counts) < 2:
        return None
    return sorted(counts.items(), key=lambda item: (-item[1]["high"], -item[1]["medium"], -(item[1]["high"] + item[1]["medium"] + item[1]["low"]), item[0]))


def _summary_html(kind, summary):
    word = "repository or folder" if kind == "scan" else "place"
    rows = "".join(
        '<tr><td><button type="button" class="place" data-place="{0}">{0}</button></td><td class="num high">{1}</td><td class="num medium">{2}</td><td class="num low">{3}</td><td class="num">{4}</td><td class="mono rules">{5}</td></tr>'.format(
            escape(place, quote=True), entry["high"] or "", entry["medium"] or "", entry["low"] or "", entry["high"] + entry["medium"] + entry["low"],
            escape(", ".join("{} ({})".format(rule, count) for rule, count in sorted(entry["rules"].items(), key=lambda item: (-item[1], item[0])))))
        for place, entry in summary)
    return ('<section class="extra summary" aria-label="Findings by {word}"><h2>Where the findings are</h2>'
            '<p class="muted">{count} {word}s with findings, most severe first. Select one to list only its findings.</p>'
            '<div class="tablewrap"><table><thead><tr><th>{heading}</th><th class="num">High</th><th class="num">Medium</th><th class="num">Low</th><th class="num">Total</th><th class="rules">Rules</th></tr></thead><tbody>{rows}</tbody></table></div></section>').format(
        word=word, count=len(summary), heading="Repository or folder" if kind == "scan" else "Place", rows=rows)


def _extra_html(report):
    """Tables for what the findings list does not show, rendered here and HTML-escaped."""
    parts = []
    if report["kind"] == "inventory":
        rows = "".join("<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>".format(
            escape(source["label"]), escape(source["location"]), len(source["installed"]),
            escape(", ".join(item["name"] + (" " + item["version"] if item["version"] else "") for item in source["installed"][:12]) + (", ..." if len(source["installed"]) > 12 else "")))
            for source in report["sources"])
        parts.append('<section class="extra" aria-label="Installed"><h2>What was checked</h2><div class="tablewrap"><table><thead><tr><th>Source</th><th>Location</th><th>Count</th><th>Installed</th></tr></thead><tbody>{}</tbody></table></div></section>'.format(rows or '<tr><td colspan="4">Nothing was found in the usual places.</td></tr>'))
    if report["kind"] == "watch":
        history = "".join("<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            escape(entry["time"]), escape(entry["verdict"].upper()), entry["total"], "first check" if entry["first"] else entry["new"], entry["fixed"], entry["new_startup"])
            for entry in reversed(report["history"]))
        parts.append('<section class="extra" aria-label="History"><h2>Checks, newest first</h2><div class="tablewrap"><table><thead><tr><th>Time</th><th>Verdict</th><th>Findings</th><th>New</th><th>Fixed</th><th>New startup items</th></tr></thead><tbody>{}</tbody></table></div></section>'.format(history or '<tr><td colspan="6">No history yet.</td></tr>'))
        startup = "".join("<tr><td>{}</td><td class=\"mono\">{}</td></tr>".format(escape(label), escape(runs)) for label, runs in sorted(report["startup"].items()))
        if startup:
            parts.append('<section class="extra" aria-label="Startup items"><h2>Startup items being watched ({})</h2><div class="tablewrap"><table><thead><tr><th>Item</th><th>Runs</th></tr></thead><tbody>{}</tbody></table></div></section>'.format(len(report["startup"]), startup))
    return "".join(parts)


def render(report, report_name):
    """Render a validated report with fixed, hash-authorized assets and inert data."""
    if isinstance(report, list):  # findings of a scan report
        report = {"kind": "scan", "findings": report}
    kind = report.get("kind", "scan")
    sections = _sections() if kind == "check" else []
    summary = _summary(dict(report, kind=kind))
    findings = [dict(finding, place=_place(kind, finding)) for finding in report["findings"]] if summary else report["findings"]
    data = json.dumps({"findings": findings, "sections": sections, "places": [place for place, _entry in summary or ()]}, ensure_ascii=True).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
    policy = "default-src 'none'; script-src 'sha256-{}'; style-src 'sha256-{}'; connect-src 'none'; img-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'".format(_digest(_SCRIPT), _digest(_STYLE))
    verdict = ""
    if report.get("verdict") in _VERDICTS:
        label, text = _VERDICTS[report["verdict"]]
        source = report.get("source")
        if source:
            from aeppo.inventory import display  # paths under home as ~, as in aeppo's other reports
            source = display(source)
        verdict = '<div class="verdict {}" role="status"><strong>{}</strong><span>{}</span>{}</div>'.format(
            report["verdict"], label, escape(text), '<p class="muted mono">{}</p>'.format(escape(source)) if source else "")
    section_control = '<label>Section<select id="section"><option value="">All sections</option></select></label>' if sections else ""
    if summary:
        section_control = '<label>{}<select id="place"><option value="">{}</option></select></label>'.format(
            "Repository" if kind == "scan" else "Place", "All repositories and folders" if kind == "scan" else "All places")
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="{policy}"><meta name="viewport" content="width=device-width, initial-scale=1"><title>aeppo dashboard</title><style>{style}</style></head>
<body><main><header><div class="brand">aeppo<span>Security report / dashboard</span></div><span class="offline">Offline · read-only</span></header>
<div class="intro"><div><h1>{title}</h1><p class="muted" id="report-name">{name}</p></div><p class="muted">Saved report. No live scan.</p></div>
{verdict}<section class="stats" aria-label="Report summary"><div class="stat"><b id="total">0</b><span>total findings</span></div><div class="stat"><b class="high" id="count-high">0</b><span>high</span></div><div class="stat"><b class="medium" id="count-medium">0</b><span>medium</span></div><div class="stat"><b class="low" id="count-low">0</b><span>low</span></div><div class="stat"><b id="files">0</b><span>affected {places}</span></div></section>
{summary}<div class="filters{filters_class}"><label>Search findings<input id="search" type="search" placeholder="File, rule, message or recommendation" autocomplete="off"></label><label>Severity<select id="severity"><option value="">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label><label>Rule<select id="rule"><option value="">All rules</option></select></label>{section_control}<button id="reset" class="reset" type="button">Reset filters</button></div>
<div class="workspace"><section class="results" aria-label="Findings"><div class="list-heading"><span id="result-count" role="status" aria-live="polite">Loading report…</span><span>Severity / location</span></div><div class="list" id="list"></div><div class="pager"><button id="previous" type="button">Previous</button><span id="page-number"></span><button id="next" type="button">Next</button></div></section><section id="detail" class="detail" aria-label="Finding details"></section></div>
{extra}<noscript><p>Enable JavaScript to inspect this offline report. No network access is needed.</p></noscript>
<footer><span>Findings need context. No findings is not a guarantee of safety.</span><span>Reports may contain sensitive information. Keep this file private; report text is not redacted.</span></footer></main>
<script id="report-data" type="application/json">{data}</script><script>{script}</script></body></html>
""".format(policy=escape(policy, quote=True), style=_STYLE, title=_TITLES.get(kind, "Findings"), name=escape(report_name), verdict=verdict, places="locations" if kind in {"inventory", "watch"} else "files",
           filters_class=" wide" if sections or summary else "", section_control=section_control, summary=_summary_html(kind, summary) if summary else "", extra=_extra_html(report), data=data, script=_SCRIPT)


MAX_REPORT_BYTES = 10 * 1024 * 1024
MAX_FINDINGS = 20000
MAX_HISTORY = 2000
_TEXT_FIELDS = ('path', 'rule_id', 'severity', 'message', 'category', 'confidence', 'recommendation')
_LEVELS = ('high', 'medium', 'low')
_VERDICT_KEYS = set(_VERDICTS)


def _text(value, limit=65536):
    return isinstance(value, str) and 0 < len(value) <= limit


def _scan_findings(payload):
    if not isinstance(payload, list) or len(payload) > MAX_FINDINGS:
        raise ValueError('expected a findings array with at most 20000 entries')
    findings = []
    for index, item in enumerate(payload):
        message = 'invalid finding at entry {}'.format(index + 1)
        if not isinstance(item, dict):
            raise ValueError(message)
        kept = {}
        for field in _TEXT_FIELDS + (('section',) if 'section' in item else ()):
            value = item.get(field)
            if not _text(value):
                raise ValueError(message + ': invalid ' + field)
            kept[field] = value
        line = item.get('line')
        if type(line) is not int or not 1 <= line <= 9007199254740991:
            raise ValueError(message + ': line must be a positive, browser-safe integer')
        if kept['severity'] not in _LEVELS or kept['confidence'] not in _LEVELS:
            raise ValueError(message + ': invalid severity or confidence')
        kept['line'] = line
        findings.append(kept)
    return findings


def _place_findings(items):
    """Inventory and watch findings name a place (``where``), not a file and line."""
    from aeppo.findings import RULES
    if len(items) > MAX_FINDINGS:
        raise ValueError('expected at most 20000 findings')
    findings = []
    for index, item in enumerate(items):
        message = 'invalid finding at entry {}'.format(index + 1)
        if not isinstance(item, dict) or not all(_text(item.get(field)) for field in ('rule_id', 'severity', 'where', 'message', 'recommendation')):
            raise ValueError(message)
        if item['severity'] not in _LEVELS:
            raise ValueError(message + ': invalid severity')
        rule = RULES.get(item['rule_id'])
        findings.append({'path': item['where'], 'line': None, 'rule_id': item['rule_id'], 'severity': item['severity'], 'message': item['message'],
                         'category': rule.category if rule else 'other', 'confidence': rule.confidence if rule and rule.confidence in _LEVELS else 'medium',
                         'recommendation': item['recommendation']})
    return findings


def _verdict(value):
    if value not in _VERDICT_KEYS:
        raise ValueError('invalid verdict')
    return value


def validate(payload, history_lines=None):
    """Accept scan, check, inventory or watch JSON; keep only the fields the viewer uses.

    Returns a report: {"kind", "findings", and per kind "verdict", "source", "sources", "history", "startup"}.
    """
    if isinstance(payload, list):
        return {'kind': 'scan', 'findings': _scan_findings(payload)}
    if not isinstance(payload, dict):
        raise ValueError('expected a scan, check, inventory or watch report')
    keys = set(payload)
    if {'source', 'commit', 'verdict', 'reasons', 'findings'} <= keys:
        source = payload['source'] if _text(payload['source'], 4096) else None
        return {'kind': 'check', 'verdict': _verdict(payload['verdict']), 'source': source, 'findings': _scan_findings(payload['findings'])}
    if {'verdict', 'checked_online', 'sources', 'findings'} <= keys:
        sources = payload['sources']
        if not isinstance(sources, list) or len(sources) > 1000:
            raise ValueError('invalid inventory sources')
        kept_sources = []
        for source in sources:
            if not isinstance(source, dict) or not _text(source.get('label'), 1024) or not _text(source.get('location'), 4096) or not isinstance(source.get('installed'), list):
                raise ValueError('invalid inventory source')
            installed = [{'name': item['name'], 'version': item.get('version') if isinstance(item.get('version'), str) else ''}
                         for item in source['installed'][:MAX_FINDINGS] if isinstance(item, dict) and _text(item.get('name'), 1024)]
            kept_sources.append({'label': source['label'], 'location': source['location'], 'installed': installed})
        if not isinstance(payload['findings'], list):
            raise ValueError('invalid inventory findings')
        return {'kind': 'inventory', 'verdict': _verdict(payload['verdict']), 'sources': kept_sources, 'findings': _place_findings(payload['findings'])}
    if {'time', 'verdict', 'findings'} <= keys and isinstance(payload['findings'], dict):
        if len(payload['findings']) > MAX_FINDINGS:
            raise ValueError('expected at most 20000 findings')
        startup = payload.get('startup') if isinstance(payload.get('startup'), dict) else {}
        history = []
        for line in (history_lines or [])[-MAX_HISTORY:]:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict) and _text(entry.get('time'), 64) and entry.get('verdict') in _VERDICT_KEYS:
                history.append({'time': entry['time'], 'verdict': entry['verdict'], 'first': entry.get('first') is True,
                                **{key: entry.get(key) if type(entry.get(key)) is int and entry.get(key) >= 0 else 0 for key in ('total', 'new', 'fixed', 'new_startup')}})
        return {'kind': 'watch', 'verdict': _verdict(payload['verdict']), 'source': 'last check: {}'.format(payload['time']) if _text(payload['time'], 64) else None,
                'findings': _place_findings(list(payload['findings'].values())), 'history': history,
                'startup': {label: runs if isinstance(runs, str) else '' for label, runs in list(startup.items())[:MAX_FINDINGS] if _text(label, 1024)}}
    raise ValueError('expected scan, check, inventory or watch JSON, not another report format')


def _read_regular(path, limit):
    # Reject devices/directories/FIFOs before opening, then check again on the descriptor.
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError('report must be a regular JSON file')
    descriptor = os.open(str(path), os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(descriptor, 'rb') as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError('report must be a regular JSON file')
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError('report exceeds the 10 MiB limit')
    return data


def _load(report):
    data = _read_regular(report, MAX_REPORT_BYTES)
    try:
        payload = json.loads(data.decode('utf-8'))
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError('report is not valid UTF-8 JSON') from None
    history = None
    # The watch state keeps its history next to last.json.
    if isinstance(payload, dict) and 'time' in payload and isinstance(payload.get('findings'), dict):
        journal = report.parent / 'history.jsonl'
        if journal.is_file():
            history = _read_regular(journal, MAX_REPORT_BYTES).decode('utf-8', 'replace').splitlines()
    return validate(payload, history)


def run(report, output, watch_state=False):
    """Write a private HTML snapshot, never following paths supplied in findings."""
    if watch_state:
        from aeppo import watch
        report = watch.state_dir() / 'last.json'
        if not report.is_file():
            print('aeppo: cannot create dashboard: no watch state yet; run `aeppo watch run` first', file=sys.stderr)
            return 2
    if report is None:
        print('aeppo: cannot create dashboard: give a saved report (REPORT.json) or --watch', file=sys.stderr)
        return 2
    report, output = Path(report), Path(output)
    temporary = None
    try:
        if report.resolve() == output.resolve() or (output.exists() and report.samefile(output)):
            raise ValueError('input report and output must be different files')
        loaded = _load(report)
        html = render(loaded, report.name)
        # A private file and atomic replace avoid partial output or following output symlinks.
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=str(output.parent),
                                         prefix='.aeppo-dashboard-', suffix='.html', delete=False) as target:
            temporary = Path(target.name)
            target.write(html)
        os.replace(str(temporary), str(output))
        temporary = None
    except RuntimeError:
        print('aeppo: cannot create dashboard: input or output path contains a symlink loop', file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError) as error:
        reason = error.strerror if isinstance(error, OSError) else str(error)
        print('aeppo: cannot create dashboard: {}'.format(reason), file=sys.stderr)
        return 2
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print('aeppo: wrote {} finding(s) to {}'.format(len(loaded['findings']), output), file=sys.stderr)
    return 0
