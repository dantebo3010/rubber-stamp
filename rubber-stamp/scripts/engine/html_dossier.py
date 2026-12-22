"""Offline dark-mode HTML PR Triage & Quiz Gate Dossier renderer."""

from __future__ import annotations

import html
import json

from .models import HunkCategory, PrGateReport, SlopSeverity

CATEGORY_COLORS = {
    HunkCategory.BEHAVIORAL_CORE.value: "#58a6ff",
    HunkCategory.TEST_DELTA.value: "#3fb950",
    HunkCategory.CONFIG_OR_DEPS.value: "#d29922",
    HunkCategory.DOCS_COMMENTS.value: "#a371f7",
    HunkCategory.COSMETIC_NOISE.value: "#6e7681",
}

SEVERITY_CLASS = {
    SlopSeverity.HIGH_RISK.value: "sev-high",
    SlopSeverity.UNTESTED_CORE.value: "sev-untested",
    SlopSeverity.SLOP.value: "sev-slop",
    SlopSeverity.INFO.value: "sev-info",
}


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def render_html_dossier(report: PrGateReport) -> str:
    """Render a fully offline, XSS-safe dark-mode HTML dossier."""
    raw_churn = max(1, report.raw_churn)
    bar_segments = []
    legend_items = []
    for cat in HunkCategory:
        count = report.category_line_counts.get(cat.value, 0)
        pct = (count / raw_churn) * 100.0 if count else 0.0
        color = CATEGORY_COLORS[cat.value]
        if count > 0:
            bar_segments.append(
                f'<div class="bar-seg" style="width:{pct:.2f}%;background:{color}" '
                f'title="{_esc(cat.value)}: {count} lines ({pct:.1f}%)"></div>'
            )
        legend_items.append(
            f'<span class="leg-item"><span class="dot" style="background:{color}"></span>'
            f'{_esc(cat.value)} <strong>{count}</strong></span>'
        )

    verdict_cls = (
        "verdict-pass"
        if report.verdict == "PASSED"
        else ("verdict-warn" if report.verdict == "WARN" else "verdict-block")
    )

    # Collapsed noise summary
    noise_rows = []
    core_cards = []
    for fdiff in report.files:
        for hunk in fdiff.hunks:
            total_lines = hunk.added_lines + hunk.removed_lines
            if hunk.category in (
                HunkCategory.COSMETIC_NOISE,
                HunkCategory.DOCS_COMMENTS,
                HunkCategory.CONFIG_OR_DEPS,
            ):
                noise_rows.append(
                    f"<tr><td><code>{_esc(fdiff.path)}</code></td>"
                    f"<td><span class='cat-pill'>{_esc(hunk.category.value)}</span></td>"
                    f"<td>+{hunk.added_lines} / -{hunk.removed_lines}</td>"
                    f"<td>{_esc(', '.join(hunk.risk_reasons))}</td></tr>"
                )
            elif hunk.category == HunkCategory.BEHAVIORAL_CORE:
                risk_color = "#f85149" if hunk.risk_score >= 60 else ("#d29922" if hunk.risk_score >= 40 else "#58a6ff")
                diff_lines_html = []
                for dl in hunk.lines:
                    cls = "dl-add" if dl.kind == "add" else ("dl-del" if dl.kind == "del" else "dl-ctx")
                    prefix = "+" if dl.kind == "add" else ("-" if dl.kind == "del" else " ")
                    ln_label = dl.new_lineno if dl.kind == "add" else (dl.old_lineno if dl.kind == "del" else dl.new_lineno)
                    ln_txt = f"{ln_label:>4}" if ln_label is not None else "    "
                    diff_lines_html.append(
                        f'<div class="dl {cls}"><span class="ln">{ln_txt}</span>'
                        f'<span class="pfx">{prefix}</span><code>{_esc(dl.content)}</code></div>'
                    )
                reasons_html = "".join(f'<span class="reason-pill">{_esc(r)}</span>' for r in hunk.risk_reasons)
                core_cards.append(
                    f'<section class="hunk-card">'
                    f'<div class="hunk-head">'
                    f'<div><span class="file-name">{_esc(fdiff.path)}</span> '
                    f'<span class="hunk-meta">+{hunk.added_lines}/-{hunk.removed_lines} '
                    f'(behavioral {hunk.behavioral_added + hunk.behavioral_removed})</span></div>'
                    f'<div class="risk-meter"><span class="risk-label" style="color:{risk_color}">'
                    f'Risk {hunk.risk_score}/100</span>'
                    f'<div class="heat-track"><div class="heat-fill" style="width:{hunk.risk_score}%;background:{risk_color}"></div></div>'
                    f'</div></div>'
                    f'<div class="hunk-reasons">{reasons_html}</div>'
                    f'<div class="diff-box">{"".join(diff_lines_html)}</div>'
                    f'</section>'
                )

    collapsed_lines = max(0, report.raw_churn - report.behavioral_churn)
    noise_html = (
        f'<details class="noise-panel"><summary>'
        f'Collapsed noise & non-core churn: <strong>{collapsed_lines}</strong> line(s) '
        f'across <strong>{len(noise_rows)}</strong> hunk(s) (click to inspect)</summary>'
        f'<table class="noise-table"><thead><tr><th>File</th><th>Category</th><th>Churn</th><th>Reason</th></tr></thead>'
        f'<tbody>{"".join(noise_rows)}</tbody></table></details>'
        if noise_rows
        else '<div class="empty-note">Zero non-core noise hunks detected. Crisp diff.</div>'
    )

    if report.findings:
        findings_html = "".join(
            f'<div class="finding {SEVERITY_CLASS.get(f.severity.value, "sev-info")}">'
            f'<div class="finding-head"><span class="sev-badge">{_esc(f.severity.value)}</span>'
            f'<span class="rule-id">{_esc(f.rule_id)}</span>'
            f'<strong>{_esc(f.title)}</strong>'
            f'<code class="loc">{_esc(f.file_path)}:{f.line}</code></div>'
            f'<p>{_esc(f.message)}</p>'
            f'<div class="evidence">Evidence: <code>{_esc(f.evidence)}</code></div>'
            f'<div class="remedy">Fix: {_esc(f.remediation)}</div></div>'
            for f in report.findings
        )
    else:
        findings_html = '<div class="empty-note ok-note">No slop smells or weakened guards detected. Your reviewer can unclench.</div>'

    quiz_json_for_js = json.dumps([q.to_public_dict() for q in report.quiz_questions]).replace("</", "<\\/")
    quiz_cards_html = []
    for q in report.quiz_questions:
        opts_html = "".join(
            f'<label class="opt-row"><input type="radio" name="{_esc(q.qid)}" value="{_esc(letter)}">'
            f'<span class="opt-key">{_esc(letter)}</span><span>{_esc(text)}</span></label>'
            for letter, text in q.options.items()
        )
        quiz_cards_html.append(
            f'<div class="quiz-card" data-qid="{_esc(q.qid)}">'
            f'<div class="quiz-top"><span class="qid-pill">{_esc(q.qid)}</span>'
            f'<code class="loc">{_esc(q.file_path)}:{q.line}</code>'
            f'<span class="risk-tag">risk {q.risk_score}</span></div>'
            f'<p class="quiz-prompt">{_esc(q.prompt)}</p>'
            f'<pre class="snippet"><code>{_esc(q.code_snippet)}</code></pre>'
            f'<div class="opts">{opts_html}</div>'
            f'<input class="trace-input" type="text" placeholder="Short trace note: {_esc(q.short_trace)}">'
            f'<div class="q-status" id="status-{_esc(q.qid)}"></div></div>'
        )

    quiz_section = (
        f'<section class="panel"><h2>3-Question Comprehension Gate</h2>'
        f'<p class="muted">Answer directly from the diff. Verification runs locally using SHA-256 salted digests.</p>'
        f'{"".join(quiz_cards_html)}'
        f'<div class="quiz-actions">'
        f'<button id="verify-btn" type="button">Verify Gate Locally</button>'
        f'<button id="export-btn" type="button" class="secondary">Download answers.json</button>'
        f'<span id="overall-quiz-status"></span></div></section>'
        if report.quiz_questions
        else ""
    )

    sig_pct = report.signal_ratio * 100.0
    load_color = "#f85149" if report.cognitive_load_score >= 70 else ("#d29922" if report.cognitive_load_score >= 40 else "#3fb950")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Rubber Stamp // PR Triage &amp; Quiz Gate Dossier</title>
<style>
  :root {{
    --bg:#0d1117; --surface:#161b22; --surface2:#1c2128; --border:#30363d;
    --text:#e6edf3; --muted:#8b949e; --blue:#58a6ff; --green:#3fb950;
    --amber:#d29922; --red:#f85149; --purple:#a371f7;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
  .wrap {{ max-width:1080px; margin:0 auto; padding:28px 20px 60px; }}
  header {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px; padding-bottom:20px; border-bottom:1px solid var(--border); flex-wrap:wrap; }}
  h1 {{ margin:0; font-size:24px; letter-spacing:-0.02em; }}
  h2 {{ margin:0 0 12px; font-size:17px; }}
  .subtitle {{ margin:6px 0 0; color:var(--muted); font-size:14px; }}
  .quip {{ margin:8px 0 0; color:#c9d1d9; font-style:italic; font-size:13px; }}
  .verdict {{ padding:8px 16px; border-radius:999px; font-weight:700; font-size:13px; letter-spacing:0.06em; border:1px solid transparent; }}
  .verdict-pass {{ background:rgba(63,185,80,.15); color:var(--green); border-color:rgba(63,185,80,.4); }}
  .verdict-warn {{ background:rgba(210,153,34,.15); color:var(--amber); border-color:rgba(210,153,34,.4); }}
  .verdict-block {{ background:rgba(248,81,73,.16); color:var(--red); border-color:rgba(248,81,73,.45); }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:12px; margin:20px 0; }}
  .kpi {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }}
  .kpi .label {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0.05em; }}
  .kpi .val {{ font-size:26px; font-weight:700; margin-top:4px; font-variant-numeric:tabular-nums; }}
  .kpi .sub {{ font-size:12px; color:var(--muted); margin-top:2px; }}
  .panel {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:18px; margin:18px 0; }}
  .sig-bar {{ display:flex; height:16px; border-radius:999px; overflow:hidden; background:#21262d; margin:10px 0 12px; }}
  .bar-seg {{ height:100%; }}
  .leg-row {{ display:flex; flex-wrap:wrap; gap:14px; font-size:12px; color:var(--muted); }}
  .leg-item {{ display:inline-flex; align-items:center; gap:6px; }}
  .dot {{ width:10px; height:10px; border-radius:3px; display:inline-block; }}
  .noise-panel {{ background:var(--surface2); border:1px solid var(--border); border-radius:10px; padding:12px 16px; margin:16px 0; }}
  .noise-panel summary {{ cursor:pointer; font-size:14px; color:#c9d1d9; }}
  .noise-table {{ width:100%; border-collapse:collapse; margin-top:12px; font-size:13px; }}
  .noise-table th,.noise-table td {{ text-align:left; padding:7px 8px; border-top:1px solid var(--border); }}
  .cat-pill {{ background:#21262d; padding:2px 8px; border-radius:999px; font-size:11px; color:var(--muted); }}
  .finding {{ border-left:4px solid var(--blue); background:var(--surface2); border-radius:6px; padding:12px 14px; margin:10px 0; }}
  .sev-high {{ border-left-color:var(--red); }}
  .sev-untested {{ border-left-color:var(--purple); }}
  .sev-slop {{ border-left-color:var(--amber); }}
  .finding-head {{ display:flex; align-items:center; flex-wrap:wrap; gap:8px; font-size:14px; }}
  .sev-badge {{ font-size:10px; font-weight:700; padding:2px 7px; border-radius:999px; background:#21262d; }}
  .sev-high .sev-badge {{ color:var(--red); background:rgba(248,81,73,.15); }}
  .sev-untested .sev-badge {{ color:var(--purple); background:rgba(163,113,247,.15); }}
  .sev-slop .sev-badge {{ color:var(--amber); background:rgba(210,153,34,.15); }}
  .rule-id {{ font-family:ui-monospace,Consolas,monospace; font-size:12px; color:var(--muted); }}
  .loc {{ font-family:ui-monospace,Consolas,monospace; font-size:12px; color:var(--blue); background:rgba(88,166,255,.1); padding:1px 6px; border-radius:4px; }}
  .finding p {{ margin:6px 0; font-size:13px; color:#c9d1d9; }}
  .evidence,.remedy {{ font-size:12px; color:var(--muted); margin-top:4px; }}
  .hunk-card {{ background:var(--surface2); border:1px solid var(--border); border-radius:10px; margin:14px 0; overflow:hidden; }}
  .hunk-head {{ display:flex; justify-content:space-between; align-items:center; padding:10px 14px; background:#21262d; gap:12px; flex-wrap:wrap; }}
  .file-name {{ font-family:ui-monospace,Consolas,monospace; font-weight:700; font-size:13px; }}
  .hunk-meta {{ font-size:12px; color:var(--muted); margin-left:6px; }}
  .risk-meter {{ display:flex; align-items:center; gap:8px; }}
  .risk-label {{ font-size:12px; font-weight:700; font-variant-numeric:tabular-nums; }}
  .heat-track {{ width:96px; height:8px; border-radius:999px; background:#0d1117; overflow:hidden; }}
  .heat-fill {{ height:100%; }}
  .hunk-reasons {{ display:flex; flex-wrap:wrap; gap:6px; padding:8px 14px; border-bottom:1px solid var(--border); }}
  .reason-pill {{ font-size:11px; padding:2px 8px; border-radius:999px; background:rgba(88,166,255,.1); color:#a5d6ff; }}
  .diff-box {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; overflow-x:auto; }}
  .dl {{ display:flex; white-space:pre; padding:1px 10px; }}
  .dl-add {{ background:rgba(63,185,80,.13); color:#aff5b4; }}
  .dl-del {{ background:rgba(248,81,73,.14); color:#ffdcd7; }}
  .dl-ctx {{ color:#8b949e; }}
  .ln {{ width:42px; flex-shrink:0; color:#6e7681; user-select:none; }}
  .pfx {{ width:16px; flex-shrink:0; user-select:none; }}
  .quiz-card {{ background:var(--surface2); border:1px solid var(--border); border-radius:10px; padding:14px; margin:12px 0; }}
  .quiz-top {{ display:flex; align-items:center; gap:8px; margin-bottom:6px; }}
  .qid-pill {{ background:var(--blue); color:#0d1117; font-weight:700; font-size:11px; padding:2px 8px; border-radius:999px; }}
  .risk-tag {{ margin-left:auto; font-size:11px; color:var(--amber); }}
  .quiz-prompt {{ margin:6px 0 8px; font-weight:600; font-size:14px; }}
  .snippet {{ background:#0d1117; border:1px solid var(--border); border-radius:6px; padding:8px 10px; font-size:12px; overflow-x:auto; margin:0 0 10px; color:#ffa657; }}
  .opts {{ display:grid; gap:6px; }}
  .opt-row {{ display:flex; align-items:flex-start; gap:8px; padding:7px 10px; border:1px solid var(--border); border-radius:6px; cursor:pointer; font-size:13px; }}
  .opt-row:hover {{ border-color:var(--blue); }}
  .opt-key {{ font-weight:700; color:var(--blue); min-width:16px; }}
  .trace-input {{ width:100%; margin-top:10px; background:#0d1117; border:1px solid var(--border); border-radius:6px; padding:7px 10px; color:var(--text); font-size:12px; }}
  .q-status {{ margin-top:6px; font-size:12px; font-weight:600; }}
  .quiz-actions {{ display:flex; align-items:center; gap:10px; margin-top:14px; flex-wrap:wrap; }}
  button {{ background:#238636; color:#fff; border:1px solid rgba(255,255,255,.15); border-radius:6px; padding:8px 14px; font-weight:600; cursor:pointer; font-size:13px; }}
  button.secondary {{ background:#21262d; color:var(--text); }}
  button:hover {{ filter:brightness(1.1); }}
  .empty-note {{ color:var(--muted); font-size:13px; padding:8px 2px; }}
  .ok-note {{ color:var(--green); }}
  .muted {{ color:var(--muted); font-size:13px; margin:0 0 10px; }}
  footer {{ margin-top:26px; font-size:12px; color:var(--muted); text-align:center; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Rubber Stamp // PR Triage &amp; Quiz Gate Dossier</h1>
      <div class="subtitle">Source: <code>{_esc(report.source)}</code> | Generated: {_esc(report.generated_at)} | prgate v{_esc(report.version)}</div>
      <div class="quip">{_esc(report.quip)}</div>
    </div>
    <div class="verdict {verdict_cls}">{_esc(report.verdict)}</div>
  </header>

  <div class="kpis">
    <div class="kpi"><div class="label">Raw Diff Churn</div><div class="val">{report.raw_churn}</div><div class="sub">+{report.raw_added} / -{report.raw_removed} lines</div></div>
    <div class="kpi"><div class="label">Behavioral Signal</div><div class="val" style="color:var(--blue)">{report.behavioral_churn}</div><div class="sub">{sig_pct:.0f}% of total churn</div></div>
    <div class="kpi"><div class="label">Cognitive Load</div><div class="val" style="color:{load_color}">{report.cognitive_load_score}<span style="font-size:15px;color:var(--muted)">/100</span></div><div class="sub">Blast radius &amp; noise</div></div>
    <div class="kpi"><div class="label">Forensics Flags</div><div class="val" style="color:{'var(--red)' if report.findings else 'var(--green)'}">{len(report.findings)}</div><div class="sub">Highest: {_esc(report.highest_severity)}</div></div>
  </div>

  <section class="panel">
    <h2>Noise vs Signal Breakdown</h2>
    <div class="sig-bar">{"".join(bar_segments)}</div>
    <div class="leg-row">{"".join(legend_items)}</div>
    {noise_html}
  </section>

  <section class="panel">
    <h2>Slop &amp; Risk Forensics</h2>
    {findings_html}
  </section>

  <section class="panel">
    <h2>Expanded Behavioral Core ({len(core_cards)} hunk(s))</h2>
    {"".join(core_cards) if core_cards else '<div class="empty-note">No behavioral code hunks found in this diff.</div>'}
  </section>

  {quiz_section}

  <footer>Generated offline by Rubber Stamp (prgate v{_esc(report.version)}). Zero network calls. Zero LGTM mercy.</footer>
</div>
<script>
const QUIZ_DATA = {quiz_json_for_js};
function sha256Pure(ascii) {{
  function rr(v,a){{return(v>>>a)|(v<<(32-a));}}
  const mp=Math.pow,MW=mp(2,32); let l='length',i,j,res='';
  const w=[],abl=ascii[l]*8;
  let h=sha256Pure.h=sha256Pure.h||[],k=sha256Pure.k=sha256Pure.k||[],pc=k[l],c={{}};
  for(let cand=2;pc<64;cand++){{if(!c[cand]){{for(i=0;i<313;i+=cand)c[i]=cand;h[pc]=(mp(cand,.5)*MW)|0;k[pc++]=(mp(cand,1/3)*MW)|0;}}}}
  ascii+='\x80'; while(ascii[l]%64-56)ascii+='\x00';
  for(i=0;i<ascii[l];i++){{j=ascii.charCodeAt(i);if(j>>8)return '';w[i>>2]|=j<<((3-i)%4)*8;}}
  w[w[l]]=(abl/MW)|0; w[w[l]]=abl;
  for(j=0;j<w[l];){{const ww=w.slice(j,j+=16),oh=h;h=h.slice(0,8);
    for(i=0;i<64;i++){{const w15=ww[i-15],w2=ww[i-2],a=h[0],e=h[4];
      const t1=h[7]+(rr(e,6)^rr(e,11)^rr(e,25))+((e&h[5])^((~e)&h[6]))+k[i]+(ww[i]=(i<16)?ww[i]:(ww[i-16]+(rr(w15,7)^rr(w15,18)^(w15>>>3))+ww[i-7]+(rr(w2,17)^rr(w2,19)^(w2>>>10)))|0);
      const t2=(rr(a,2)^rr(a,13)^rr(a,22))+((a&h[1])^(a&h[2])^(h[1]&h[2]));
      h=[(t1+t2)|0].concat(h);h[4]=(h[4]+t1)|0;}}
    for(i=0;i<8;i++)h[i]=(h[i]+oh[i])|0;}}
  for(i=0;i<8;i++)for(j=3;j+1;j--){{const b=(h[i]>>(j*8))&255;res+=((b<16)?0:'')+b.toString(16);}}
  return res;
}}
function collectAnswers() {{
  const out = {{}};
  for (const q of QUIZ_DATA) {{
    const el = document.querySelector(`input[name="${{q.qid}}"]:checked`);
    out[q.qid] = el ? el.value : "";
  }}
  return out;
}}
const verifyBtn = document.getElementById("verify-btn");
if (verifyBtn) {{
  verifyBtn.addEventListener("click", () => {{
    const ans = collectAnswers();
    let passed = 0;
    for (const q of QUIZ_DATA) {{
      const choice = ans[q.qid];
      const status = document.getElementById(`status-${{q.qid}}`);
      if (!choice) {{
        status.textContent = "Pick an answer first.";
        status.style.color = "#d29922";
        continue;
      }}
      const digest = sha256Pure(`${{q.salt}}:${{q.qid}}:${{choice}}`);
      if (digest === q.answer_sha256) {{
        passed++;
        status.textContent = "Matched SHA-256 digest.";
        status.style.color = "#3fb950";
      }} else {{
        status.textContent = `Mismatch. Hint: ${{q.hint}}`;
        status.style.color = "#f85149";
      }}
    }}
    const overall = document.getElementById("overall-quiz-status");
    overall.textContent = passed === QUIZ_DATA.length
      ? `PASSED (${{passed}}/${{QUIZ_DATA.length}}) - export answers.json to stamp COMPREHENSION_RECEIPT.json`
      : `BLOCKED (${{passed}}/${{QUIZ_DATA.length}}) - re-check the highlighted diff lines.`;
    overall.style.color = passed === QUIZ_DATA.length ? "#3fb950" : "#f85149";
    overall.style.fontWeight = "700";
  }});
}}
const exportBtn = document.getElementById("export-btn");
if (exportBtn) {{
  exportBtn.addEventListener("click", () => {{
    const blob = new Blob([JSON.stringify({{answers: collectAnswers()}}, null, 2)], {{type:"application/json"}});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "answers.json";
    a.click();
    URL.revokeObjectURL(a.href);
  }});
}}
</script>
</body>
</html>
"""
