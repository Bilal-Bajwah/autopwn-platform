import os, shutil, sys, time

JS = r"""/* autopwn-ai-detail */
const AI_SELECTS = [
  ['enabled', 'AI analysis', [['1', 'On'], ['0', 'Off']]],
  ['mode', 'Mode', [['approval', 'Approval'], ['advisory', 'Advisory']]],
  ['provider', 'Provider', [['mock', 'Mock (for tests)'], ['claude', 'Claude'], ['ollama', 'Ollama (local)']]],
  ['min_severity', 'Minimum severity', [['low', 'Low'], ['medium', 'Medium'], ['high', 'High'], ['critical', 'Critical']]],
  ['approver_roles', 'Who may decide', [['admin,senior_defensive', 'Admin and senior defensive'], ['admin', 'Admin only']]]
];
const AI_INPUTS = [['model', 'Model', 'text'], ['daily_budget_usd', 'Daily budget (USD)', 'number']];
function aiText(v) { return typeof v === 'string' ? v : JSON.stringify(v); }
function aiList(v) { return Array.isArray(v) ? v.map(aiText).join(', ') : ''; }
function aiBox() {
  let box = $('socAi');
  if (!box) {
    box = document.createElement('div');
    box.id = 'socAi';
    $('socNotes').before(box);
  }
  return box;
}
async function aiShowVerdict(d) {
  const box = aiBox();
  box.replaceChildren();
  const r = await api('/api/ai/alerts/' + d.id);
  if (!r.ok || socOpenId !== d.id) return;
  const v = r.data.verdict;
  box.append(el('h3', { text: 'AI assessment' }));
  if (!v) {
    box.append(el('p', { class: 'muted small', text: r.data.ai_enabled ? 'No AI verdict for this alert yet.' : 'AI analysis is switched off.' }));
  } else {
    if (v.injection_suspected) box.append(el('p', { class: 'small', text: 'Warning: the alert text looked like a prompt-injection attempt, so the verdict was capped.' }));
    const dl = document.createElement('dl');
    dl.className = $('socList').className;
    [['Verdict', String(v.verdict).replace(/_/g, ' ')], ['Confidence', v.confidence + '%'], ['Severity', v.severity], ['Summary', v.summary], ['Explanation', v.explanation], ['Attack vector', v.attack_vector], ['MITRE ATT&CK', aiList(v.mitre)], ['Indicators', aiList(v.indicators)], ['Model', ((v.provider || '') + ' ' + (v.model || '')).trim()], ['Created', fmt(v.created_at)]].forEach(p => {
      if (p[1] == null || p[1] === '') return;
      dl.append(el('dt', { text: p[0] }), el('dd', { text: String(p[1]) }));
    });
    box.append(dl);
  }
  (Array.isArray(r.data.actions) ? r.data.actions : []).forEach(a => {
    box.append(el('p', { class: 'small', text: 'Action #' + a.id + ': ' + a.action + ' on ' + (a.target || '-') + ' (risk ' + a.risk + ') - ' + String(a.state).replace(/_/g, ' ') }));
  });
  if (r.data.can_decide) {
    box.append(btn(v ? 'Analyze again' : 'Analyze with AI', 'primary', async () => {
      const x = await api('/api/ai/analyze/' + d.id, { method: 'POST', body: { force: !!v } });
      const st = x.data && x.data.status;
      toast(x.ok ? ('AI analysis: ' + (st || 'done') + (x.data.message ? ' - ' + x.data.message : '')) : (x.data.error || 'The analysis failed.'), x.ok && st === 'ok' ? 'ok' : 'bad');
      aiShowVerdict(d);
      loadAi();
    }));
  }
}
async function aiSettings() {
  if (!isAdmin()) return;
  const r = await api('/api/ai/config');
  if (!r.ok) return;
  const s = r.data.settings || {};
  let panel = $('aiSettings');
  if (!panel) {
    panel = document.createElement('details');
    panel.id = 'aiSettings';
    panel.append(el('summary', { text: 'AI settings (administrator)' }));
    const grid = document.createElement('div');
    grid.className = 'row';
    AI_SELECTS.forEach(f => {
      const wrap = el('label', { class: 'small', text: f[1] + ' ' });
      const sel = document.createElement('select');
      sel.id = 'aiSet_' + f[0];
      f[2].forEach(o => {
        const op = document.createElement('option');
        op.value = o[0];
        op.textContent = o[1];
        sel.append(op);
      });
      wrap.append(sel);
      grid.append(wrap);
    });
    AI_INPUTS.forEach(f => {
      const wrap = el('label', { class: 'small', text: f[1] + ' ' });
      const inp = document.createElement('input');
      inp.id = 'aiSet_' + f[0];
      inp.type = f[2];
      if (f[2] === 'number') inp.step = '0.5';
      wrap.append(inp);
      grid.append(wrap);
    });
    panel.append(grid);
    panel.append(el('p', { class: 'muted small', text: 'The Claude API key is read from the server environment only. It is never stored or shown here.' }));
    panel.append(btn('Save AI settings', 'primary', aiSaveSettings));
    $('aiCard').append(panel);
  }
  AI_SELECTS.concat(AI_INPUTS).forEach(f => {
    const i = $('aiSet_' + f[0]);
    if (i && s[f[0]] != null && document.activeElement !== i) i.value = s[f[0]];
  });
}
async function aiSaveSettings() {
  const body = {};
  AI_SELECTS.concat(AI_INPUTS).forEach(f => {
    const i = $('aiSet_' + f[0]);
    if (i && i.value !== '') body[f[0]] = i.value;
  });
  const r = await api('/api/ai/config', { method: 'POST', body: body });
  toast(r.ok ? (r.data.message || 'Saved.') : (r.data.error || 'The settings were not saved.'), r.ok ? 'ok' : 'bad');
  loadAi();
}
/* end autopwn-ai-detail */
"""

VIEW = '''def alert_view(conn, principal, alert_id):
    verdict = ai_triage.get_verdict(conn, alert_id)
    actions = ai_actions.list_actions(conn, alert_id=alert_id, limit=20)
    return {"alert_id": alert_id, "verdict": verdict, "actions": actions,
            "can_decide": _can_decide(conn, principal),
            "ai_enabled": ai_config.get(conn, "enabled") == "1"}, 200


'''

ROUTE = '''@ai_bp.route("/api/ai/alerts/<int:alert_id>", methods=["GET"])
@user_access_required(*DEFENSIVE_ROLES)
def ai_alert(alert_id):
    out, status = _serve(alert_view, alert_id)
    return jsonify(out), status


'''

edits = [
    ("templates/index.html", "/* autopwn-ai-card */\nasync function aiAskSecret(o) {",
     JS + "/* autopwn-ai-card */\nasync function aiAskSecret(o) {", "AI detail script block"),
    ("templates/index.html", "  const decide = !!a.data.can_decide;\n",
     "  aiSettings();\n  const decide = !!a.data.can_decide;\n", "loadAi refreshes the settings"),
    ("templates/index.html", "  if (!$('dlgSoc').open) $('dlgSoc').showModal();\n}",
     "  aiShowVerdict(d);\n  if (!$('dlgSoc').open) $('dlgSoc').showModal();\n}", "alert dialog shows the verdict"),
    ("ai_api.py", "def verdicts_view(conn, principal, args):", VIEW + "def verdicts_view(conn, principal, args):", "alert_view"),
    ("ai_api.py", '@ai_bp.route("/api/ai/verdicts", methods=["GET"])',
     ROUTE + '@ai_bp.route("/api/ai/verdicts", methods=["GET"])', "per-alert route"),
    ("ai_api.py", "  GET   /api/ai/verdicts                   recent AI verdicts\n",
     "  GET   /api/ai/alerts/<alert_id>          AI verdict and actions for one alert\n"
     "  GET   /api/ai/verdicts                   recent AI verdicts\n", "module docstring"),
    ("test_ai_api.py", 'check("ai_api defines 11 routes", routes == 11, routes)',
     'check("ai_api defines 12 routes", routes == 12, routes)', "route count in test_ai_api"),
    ("run_tests.sh", " test_ai_ui test_remediation_kb", " test_ai_ui test_ai_detail test_remediation_kb", "register test_ai_detail"),
    ("README.md", "and JSON/CSV reports.\n",
     "and JSON/CSV reports.\n- **AI-assisted SOC (Module 10):** AI triage of alerts (mock, Claude or Ollama provider), action proposals that an authorised analyst must approve (high-risk actions need the password again, and a two-factor code when enabled), rollback, a hash-chained AI audit trail, a daily budget, and respect for the kill switch.\n",
     "README feature bullet"),
    ("README.md", "| SOC detection, alerts, playbooks, scheduler |\n",
     "| SOC detection, alerts, playbooks, scheduler |\n| `ai_*.py` | AI-assisted SOC: settings, providers, triage, approved actions, audit chain and API |\n",
     "README file table"),
    ("README.md", "SOC scan interval (allowed range 30 to 86400) |\n",
     "SOC scan interval (allowed range 30 to 86400) |\n| `AUTOPWN_ANTHROPIC_API_KEY` | (empty) | API key for the Claude provider of the AI-assisted SOC. Read from the environment only, never stored in the database |\n",
     "README environment variable"),
    ("README.md", "`GET /api/soc/report.csv` |\n",
     "`GET /api/soc/report.csv` |\n| AI | `GET /api/ai/status`, `GET /api/ai/actions`, `GET /api/ai/actions/<id>`, `POST /api/ai/actions/<id>/approve`, `POST /api/ai/actions/<id>/reject`, `POST /api/ai/actions/<id>/rollback`, `POST /api/ai/analyze/<alert_id>`, `GET /api/ai/alerts/<alert_id>`, `GET /api/ai/verdicts`, `GET /api/ai/audit`, `GET and POST /api/ai/config` |\n",
     "README API row"),
]

texts, problems, notes = {}, [], []
for path, old, new, label in edits:
    s = texts[path] if path in texts else open(path, encoding="utf-8").read()
    if new in s:
        notes.append("already done: " + label)
        continue
    if s.count(old) != 1:
        problems.append("%s: anchor for '%s' found %d times" % (path, label, s.count(old)))
        continue
    texts[path] = s.replace(old, new, 1)
    notes.append("will patch: " + label)

for n in notes:
    print(" ", n)
if problems:
    print("\nNOTHING WRITTEN. Problems:")
    for p in problems:
        print("  MANUAL:", p)
    sys.exit(1)

bdir = os.path.abspath("backups/m10g-" + time.strftime("%Y%m%d-%H%M%S"))
os.makedirs(bdir, exist_ok=True)
manifest = []
for path, text in texts.items():
    backup = os.path.join(bdir, os.path.basename(path))
    shutil.copy(path, backup)
    manifest.append("%s\t%s" % (backup, os.path.abspath(path)))
    open(path, "w", encoding="utf-8").write(text)
open("/tmp/m10g_manifest.txt", "w").write("\n".join(manifest) + "\n")
print("\nPATCHED. Backups in", bdir)
