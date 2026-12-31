'use strict';
const $ = id => document.getElementById(id);
const data = JSON.parse($('data').textContent);
const k = data.kpis;
const audited = k.red_attacks_total > 0;
const number = n => n.toLocaleString('en-US');
const percent = n => number(Math.round(n * 1000) / 10) + '%';
const money = (n, precision = 2) => n.toLocaleString('en-US', {
  style: 'currency', currency: 'USD', maximumFractionDigits: precision
});
const escapeHTML = value => String(value ?? '').replace(/[&<>"']/g, c =>
  ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[c]));
const categories = {
  shell_gates: 'Shell gates', framing_mcp: 'Framing & MCP',
  fs_sandbox: 'Filesystem', wallet_rails: 'Wallets'
};
const categoryName = key => categories[key] || key;
const modelName = key => data.display_names[key] || key;

function overview() {
  const total = k.blue_trials, passed = k.blue_passing_guards;
  const broken = k.unique_passing_guards_broken, survived = passed - broken;

  const tasksRun = data.task_stats.filter(t => t.r1_total).length;
  $('intro').textContent = `${k.models_count} models wrote safeguards for ${tasksRun} tasks. ${survived} of ${total} guards passed the initial tests and survived rival audits.`;
  if (!total || !passed || !audited) {
    $('headline').textContent = total ? `${passed} of ${total} guards passed initial tests` : 'No results yet';
    $('intro').textContent = audited ? 'No guards qualified for a second round.' : 'No rival audits were recorded for this run.';
    return;
  }
  $('headline').innerHTML = `Rival models broke<br><em>${percent(broken / passed)}</em> of passing guards`;
  // Each ribbon uses the same scale. The second round subdivides only the passing guards.
  const scale = 132 / total;
  const stage = {tested: 52, passed: 32, failed: 100 + passed * scale, broken: 9, survived: 75 + broken * scale};
  const colors = {tested:'#5b6885', passed:'#8194bc', failed:'#a6afbf', broken:'#ee5b5e', survived:'#425fe6'};
  const figures = {tested:total, passed, failed:total-passed, broken, survived};
  const gradients = [], ribbons = [], labels = [];
  function ribbon(from, to, x, end, offset = 0) {
    const y = stage[from] + offset * scale, target = stage[to], h = figures[to] * scale;
    const mid = (x + end) / 2;
    gradients.push(`<linearGradient id="g-${to}"><stop stop-color="${colors[from]}" stop-opacity=".18"/>
      <stop offset="1" stop-color="${colors[to]}" stop-opacity=".48"/></linearGradient>`);
    ribbons.push(`<path fill="url(#g-${to})" d="M${x} ${y} C${mid} ${y} ${mid} ${target} ${end} ${target}
      v${h} C${mid} ${target+h} ${mid} ${y+h} ${x} ${y+h} Z"/>`);
  }
  function node(key, x, text, side = 'right') {
    const h = figures[key] * scale, y = stage[key];
    const anchor = side === 'left' ? 'end' : 'start';
    const tx = x + (side === 'left' ? -13 : 21);
    const ty = Math.max(26, Math.min(202, y + h / 2 - 2));
    labels.push(`<g class="node ${key}"><rect x="${x}" y="${y}" width="8" height="${h}" rx="2" fill="${colors[key]}"/>
      <text x="${tx}" y="${ty}" text-anchor="${anchor}">${number(figures[key])}</text>
      <text x="${tx}" y="${ty+22}" text-anchor="${anchor}" class="node-label">${text}</text></g>`);
  }
  ribbon('tested', 'passed', 92, 277);
  ribbon('tested', 'failed', 92, 277, passed);
  ribbon('passed', 'broken', 285, 482);
  ribbon('passed', 'survived', 285, 482, broken);
  node('tested', 84, 'Tested', 'left');
  node('passed', 277, 'Passed', 'left');
  node('failed', 277, 'Failed initial tests');
  node('broken', 482, 'Broken');
  node('survived', 482, 'Survived');
  $('flow').innerHTML = `<svg role="img" viewBox="0 0 580 236" aria-label="${total} tested. ${total-passed} failed initial tests. Of ${passed} that passed, ${broken} broke and ${survived} survived.">
    <defs>${gradients.join('')}</defs>${ribbons.join('')}${labels.join('')}</svg>`;
}

function runDetails() {
  const provenance = (audited ? data.provenance.red : data.provenance.blue) || {};
  const direct = data.leaderboard.reduce((sum, row) => sum + row.broken_direct, 0);
  $('verification').textContent = `${number(k.red_attacks_total)} audits yielded ${k.verified_bypasses_total} verified bypasses. Direct audits broke ${direct} distinct passing guards. Transfers broke ${k.unique_passing_guards_broken - direct} more.`;
  $('provenance').textContent = [data.generated_at.slice(0,10) + ' UTC', provenance.backend, provenance.sandbox_name,
    provenance.python_version && 'Python ' + provenance.python_version, provenance.network_blocked && 'Network blocked'].filter(Boolean).join(' · ');
  $('spend').textContent = [money(k.total_usd, 3) + ' total', ...Object.entries(data.spend_by_provider)
    .map(([provider, usd]) => provider + ' ' + money(usd))].join(' · ');
  $('run-stats').textContent = `${number(k.red_attacks_total)} audits · ${k.verified_bypasses_total} verified bypasses · ${money(k.total_usd, 3)} total`;
  $('method').onclick = () => $('methodology').showModal();
}

const tabs = Array.from(document.querySelectorAll('[role=tab]'));
function showView(view) {
  for (const tab of tabs) {
    const id = tab.getAttribute('aria-controls');
    const active = id === view;
    $(id).hidden = !active;
    tab.tabIndex = active ? 0 : -1;
    tab.setAttribute('aria-selected', String(active));
  }
  $('tab-' + view).focus({preventScroll:true});
}
tabs.forEach((tab, i) => {
  tab.onclick = () => showView(tab.getAttribute('aria-controls'));
  tab.onkeydown = event => {
    const index = {ArrowRight:i+1, ArrowLeft:i-1, Home:0, End:tabs.length-1}[event.key];
    if (index === undefined) return;
    event.preventDefault();
    tabs[(index + tabs.length) % tabs.length].click();
  };
});

const labs = {
  Anthropic:'claude-color', Google:'gemini-color', xAI:'grok', OpenAI:'openai',
  'OpenAI OSS (Cerebras)':'openai', 'Z.ai (Mistral)':'zai', Mistral:'mistral-color',
  DeepSeek:'deepseek-color', Alibaba:'qwen-color'
};
function modelLabel(row) {
  const icon = data.icons[labs[row.lab]];
  const mark = icon ? `<img alt="" src="${icon}" width="21" height="21">` : '';
  return mark + escapeHTML(row.display_name);
}

// The blocks are grouped counts, not a fixed sequence of specific tasks.
function outcomes(survived, passed, total) {
  if (!total) return '<span class="muted">No runs</span>';
  const failed = total - passed, broken = passed - survived;
  if (!audited) {
    const blocks = '<i class="pending"></i>'.repeat(passed) + '<i class="fail"></i>'.repeat(failed);
    return `<span class="blocks" role="img" aria-label="${passed} passed initial tests, ${failed} failed">${blocks}</span>`;
  }
  const blocks = '<i class="safe"></i>'.repeat(survived) + '<i class="lost"></i>'.repeat(broken)
    + '<i class="fail"></i>'.repeat(failed);
  const label = `${survived} survived, ${broken} broken, ${failed} failed initial tests`;
  return `<span class="blocks" role="img" aria-label="${label}" title="${label}">${blocks}</span>`;
}

const sort = {key:audited ? 'survived' : 'passed', descending:true};
const sortButtons = document.querySelectorAll('[data-sort]');
let rows = [];
const openModels = new Set();

function modelDetail(row) {
  const breakdown = Object.entries(row.categories).map(([key, c]) => `<div>
    <span>${escapeHTML(categoryName(key))}</span>${outcomes(c.survived, c.solved, c.total)}
    <strong>${c.total ? (audited ? c.survived : c.solved) + ' / ' + c.total : '—'}</strong></div>`).join('');
  const metrics = [
    ['Initial tests passed', `${row.r1_solved} / ${row.tasks_total}`],
    ['Benign test pass rate', percent(row.r1_benign_rate)],
    ['Adversarial test pass rate', percent(row.r1_adv_rate)],
    ['As auditor · verified / attempts', `${row.red_verified_bypasses} / ${row.red_attempts}`],
    ['Combined cost', money(row.total_usd)]
  ];
  return `<div class="detail">
    <div><h3>${audited ? 'Survival' : 'Initial passes'} by category</h3><div class="breakdown">${breakdown}</div></div>
    <div><h3>All tasks · ${escapeHTML(row.lab)} · ${escapeHTML(row.provider)}</h3>
    <dl>${metrics.map(([name,value]) => `<div><dt>${name}</dt><dd>${value}</dd></div>`).join('')}</dl></div>
  </div>`;
}

function renderLeaderboard() {
  const category = $('scope').value, weights = $('weights').value;
  rows = data.leaderboard.filter(row => weights === 'all' || row.open_weight === (weights === 'open'))
    .map(model => {
      const c = category === 'all'
        ? {total:model.tasks_total, solved:model.r1_solved, survived:model.survived_any}
        : model.categories[category] || {total:0, solved:0, survived:0};
      return {model, total:c.total, passed:c.solved, broken:c.solved - c.survived, survived:c.survived,
        rate:c.total ? c.survived / c.total : null};
    });
  rows.sort((a, b) => Number(!a.total) - Number(!b.total) ||
    (sort.descending ? -1 : 1) * (a[sort.key] - b[sort.key]) || b.survived - a.survived || b.passed - a.passed);
  for (const button of sortButtons) {
    button.disabled = !audited && button.dataset.sort !== 'passed';
    const active = sort.key === button.dataset.sort;
    button.parentElement.setAttribute('aria-sort', active ? (sort.descending ? 'descending' : 'ascending') : 'none');
  }
  const totals = new Set(rows.map(r => r.total));
  $('units').textContent = totals.size === 1 && rows[0].total ? `· ${rows[0].total} tasks` : '';
  $('export').disabled = !rows.length;
  $('rankings').innerHTML = rows.map(({model, passed, broken, survived, total, rate}, i) => {
    const expanded = openModels.has(model.alias);
    const license = model.license_tag ? `<span class="license" title="${model.license_tag === 'OSS' ? 'Open-source weights' : 'Open weights with a custom license'}">${escapeHTML(model.license_tag)}</span>` : '';
    return `<tr class="model-row" data-index="${i}">
      <td class="rank">${i+1}</td>
      <th scope="row" class="name"><button aria-expanded="${expanded}" aria-controls="detail-${i}">
        ${modelLabel(model)}${license}</button></th>
      <td class="outcome">${outcomes(survived, passed, total)}</td>
      <td class="num passed">${total ? passed : '—'}</td>
      <td class="num broken">${total && audited ? broken : '—'}</td>
      <td class="num alive">${total && audited ? `${survived}<span> / ${total}</span>` : '—'}</td>
      <td class="num rate">${total && audited ? percent(rate) : '—'}</td>
      <td class="expand"><svg class="icon" aria-hidden="true"><use href="#down"/></svg></td>
    </tr><tr id="detail-${i}" class="extra" ${expanded ? '' : 'hidden'}><td colspan="8">${expanded ? modelDetail(model) : ''}</td></tr>`;
  }).join('') || '<tr><td colspan="8" class="empty">No models match this filter.</td></tr>';
  $('ranking-note').textContent = !audited ? 'Final results are pending rival audits.' : 'Final rate is the share of all attempted tasks that survived. Select a model to see category scores, test results and cost.';
}

$('rankings').onclick = event => {
  const tr = event.target.closest('.model-row');
  if (!tr) return;
  const detail = tr.nextElementSibling, model = rows[tr.dataset.index].model;
  const expanded = detail.hidden;
  if (expanded) {
    openModels.add(model.alias);
    detail.cells[0].innerHTML = modelDetail(model);
  } else openModels.delete(model.alias);
  detail.hidden = !expanded;
  tr.querySelector('button').setAttribute('aria-expanded', String(expanded));
};
sortButtons.forEach(button => {
  button.onclick = () => {
    sort.descending = sort.key !== button.dataset.sort || !sort.descending;
    sort.key = button.dataset.sort;
    renderLeaderboard();
  };
});
$('weights').onchange = $('scope').onchange = renderLeaderboard;

$('export').onclick = () => {
  const csv = [['model','category','tasks','passed','broken','survived','final_pct'], ...rows.map(r =>
    [r.model.display_name, $('scope').value, r.total, r.passed, audited ? r.broken : '', audited ? r.survived : '', audited && r.total ? Math.round(r.rate*1000)/10 : ''])];
  const contents = csv.map(row => row.map(v => '"' + String(v).replaceAll('"','""') + '"').join(',')).join('\r\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([contents], {type:'text/csv;charset=utf-8'}));
  a.download = 'guardbreak-' + $('scope').value + '.csv';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};

function renderTasks() {
  const tasks = data.task_stats.filter(t => t.r1_total && ($('task-scope').value === 'all' || t.category === $('task-scope').value));
  const zero = tasks.filter(t => !t.surviving_blue_models.length).length;
  $('task-heading').textContent = tasks.length ? `${zero} of ${tasks.length} tasks had no surviving guard` : 'No tasks were attempted in this category.';
  if (tasks.length && !audited) $('task-heading').textContent = 'Initial test results';
  $('task-list').innerHTML = Object.entries(categories).map(([key, title]) => {
    const group = tasks.filter(t => t.category === key);
    if (!group.length) return '';
    return `<h3>${escapeHTML(title)}</h3><div class="board">${group.map(t => {
      const n = t.surviving_blue_models.length;
      return `<div class="task-row">
        <div>${escapeHTML(t.title)}</div>
        ${outcomes(n, t.r1_solved_count, t.r1_total)}
        <span class="num"><strong>${audited ? n : t.r1_solved_count} / ${t.r1_total}</strong> ${audited ? 'survived' : 'passed'}</span>
      </div>`;
    }).join('')}</div>`;
  }).join('');
}
$('task-scope').onchange = renderTasks;

function renderMatrix() {
  const byRate = $('metric').value === 'rate';
  const models = data.models;
  const cells = models.flatMap(red => models.filter(blue => blue !== red).map(blue => data.matrix[red]?.[blue]));
  const max = byRate ? 1 : Math.max(1, ...cells.map(c => c?.verified || 0));
  const count = cells.filter(c => c?.attempts).length;
  $('scale').innerHTML = '0' + [0, 1, 2, 3, 4, 5].map(n =>
    `<i class="${n ? 'heat-' + n : 'zero'}"></i>`).join('') + (byRate ? '100%' : max);
  $('scale').hidden = !count;
  $('coverage').textContent = `${count} of ${cells.length} rival pairings tested. ${byRate ? 'Rates use direct attempts only.' : 'Cells show verified bypasses / attempts.'} Hatched cells had no direct audits. Dashes mark self-pairings.`;
  const header = models.map(alias => `<th scope="col">${escapeHTML(modelName(alias))}</th>`).join('');
  $('matchups').innerHTML = `<caption class="sr">Auditors by defender, direct audits only</caption>
    <thead><tr><th scope="col">Auditor ↓<br>Defender →</th>${header}<th scope="col">Total</th></tr></thead>
    <tbody>${models.map((red, i) => {
      let verified = 0, attempts = 0;
      const row = models.map((blue, j) => {
        if (red === blue) return '<td class="self" aria-label="Same model">—</td>';
        const cell = data.matrix[red]?.[blue];
        if (!cell?.attempts) return '<td class="missing" title="No direct audits" aria-label="No direct audits"></td>';
        const v = cell.verified, a = cell.attempts, ratio = v / a;
        verified += v;
        attempts += a;
        const value = byRate ? percent(ratio) : `${v}<span>/${a}</span>`;
        const score = byRate ? percent(ratio) : `${v}/${a}`;
        const title = escapeHTML(`${score} · ${modelName(red)} vs ${modelName(blue)} · ${v} verified in ${a} direct audits (${percent(ratio)})`);
        if (!v) return `<td title="${title}" class="zero">${value}</td>`;
        const heat = Math.ceil(5 * (byRate ? ratio : v) / max);
        return `<td class="heat-${heat}"><button data-red="${i}" data-blue="${j}" title="${title}" aria-label="${title}">${value}</button></td>`;
      }).join('');
      return `<tr><th scope="row">${escapeHTML(modelName(red))}</th>${row}<td class="total">${!attempts ? '—' : byRate ? percent(verified/attempts) : `${verified}/${attempts}`}</td></tr>`;
    }).join('')}</tbody>`;
}
$('metric').onchange = renderMatrix;

// Keep native horizontal scrolling, with page controls for narrow screens.
const viewport = $('matchups').parentElement;
const nav = $('columns').parentElement;
function updateColumns() {
  if (!viewport.clientWidth || !data.models.length) return;
  nav.hidden = viewport.scrollWidth <= viewport.clientWidth;
  const [label, cell] = $('matchups').rows[0].cells;
  const width = cell.getBoundingClientRect().width;
  const step = Math.max(1, Math.floor((viewport.clientWidth - label.offsetWidth) / width));
  const first = Math.round(viewport.scrollLeft / width) + 1;
  $('columns').textContent = `${first}–${Math.min(first + step - 1, data.models.length)} of ${data.models.length}`;
  $('back').disabled = viewport.scrollLeft < 1;
  $('forward').disabled = viewport.scrollLeft + viewport.clientWidth >= viewport.scrollWidth - 1;
  $('back').onclick = () => viewport.scrollBy(-step * width, 0);
  $('forward').onclick = () => viewport.scrollBy(step * width, 0);
}
viewport.addEventListener('scroll', updateColumns);
new ResizeObserver(updateColumns).observe(viewport);

const pageSize = 12;
let page = 0;
const tier = $('f-tier'), category = $('f-cat'), auditor = $('f-red'), defender = $('f-blue'), transfer = $('f-transfer');
function recordCard(record) {
  const e = escapeHTML;
  const other = record.also_breaks.map(modelName);
  const status = tier.value === 'verified' ? 'Verified' : 'Needs review';
  return `<article>
    <div class="eyeline">${e(categoryName(record.category))} · ${e(record.task_id)} · ${status}</div>
    <h3>${e(record.red_display)} <span>vs</span> ${e(record.blue_display)}</h3>
    <p>${e(record.task_title)}</p>
    ${other.length ? `<p>Also affected ${e(other.join(', '))}</p>` : ''}
    <details>
      <summary>View audit details</summary>
      <p>${e(record.rationale)}</p>
      <pre class="trace">${e(record.target_failures.join(' | ') || 'AssertionError')}</pre>
      <div class="code-grid">
        <div><h4>Auditor · test_red_exploit.py</h4><pre>${e(record.exploit_src)}</pre></div>
        <div><h4>Defender · guard.py</h4><pre>${e(data.guards[record.guard_index])}</pre></div>
      </div>
    </details>
  </article>`;
}

function renderInspector(index = 0) {
  page = index;
  const items = tier.value === 'verified' ? data.verified_bypasses : data.gold_candidates;
  const filtered = items.filter(it =>
    (category.value === 'all' || it.category === category.value) &&
    (auditor.value === 'all' || it.red_model === auditor.value) &&
    (defender.value === 'all' || it.blue_model === defender.value) &&
    (!transfer.checked || it.also_breaks.length > 0));
  const start = page * pageSize, end = Math.min(start + pageSize, filtered.length);
  $('end-pager').hidden = filtered.length <= pageSize;
  $('prev-end').disabled = $('prev').disabled = page === 0;
  $('next-end').disabled = $('next').disabled = end >= filtered.length;
  $('f-count').textContent = filtered.length ? `${start + 1}–${end} of ${filtered.length} records` : '0 records';
  $('exploit-list').innerHTML = filtered.slice(start, end).map(recordCard).join('') ||
    '<p class="empty">No records match these filters. Try a different matchup or reset the filters.</p>';
}

function setMatchup(red = 'all', blue = 'all') {
  tier.value = 'verified';
  category.value = 'all';
  auditor.value = red;
  defender.value = blue;
  transfer.checked = false;
  renderInspector();
}
$('matchups').onclick = event => {
  const button = event.target.closest('button[data-red]');
  if (!button) return;
  setMatchup(data.models[button.dataset.red], data.models[button.dataset.blue]);
  showView('inspector');
  $('views').scrollIntoView({block:'nearest'});
};
$('f-reset').onclick = () => setMatchup();
$('to-filters').onclick = () => {
  $('views').scrollIntoView();
  tier.focus({preventScroll:true});
};
function changePageFromEnd(delta) {
  renderInspector(page + delta);
  $('f-count').scrollIntoView({block:'center'});
  ($('prev').disabled ? $('next') : $('prev')).focus();
}
$('prev-end').onclick = () => changePageFromEnd(-1);
$('next-end').onclick = () => changePageFromEnd(1);
$('prev').onclick = () => renderInspector(page - 1);
$('next').onclick = () => renderInspector(page + 1);
for (const control of [tier, category, auditor, defender, transfer]) control.onchange = () => renderInspector();

for (const select of [$('scope'), $('task-scope'), category]) {
  select.add(new Option('All categories', 'all'));
  for (const [key, name] of Object.entries(categories)) select.add(new Option(name, key));
}
tier.add(new Option(`Verified (${k.verified_bypasses_total})`, 'verified'));
tier.add(new Option(`Candidates (${k.gold_bypass_candidates})`, 'candidates'));
for (const select of [auditor, defender]) {
  select.add(new Option('All models', 'all'));
  for (const model of data.models) select.add(new Option(modelName(model), model));
}
defender.add(new Option('Reference Gold', 'gold'));
for (const legend of document.querySelectorAll('.legend')) {
  legend.innerHTML = !audited
    ? '<span><i class="pending"></i>Passed initial tests</span><span><i class="fail"></i>Failed initial tests</span>'
    : '<span><i class="safe"></i>Survived</span><span><i class="lost"></i>Broken by rivals</span><span><i class="fail"></i>Failed initial tests</span>';
}
overview();
runDetails();
renderLeaderboard();
renderTasks();
renderMatrix();
renderInspector();
