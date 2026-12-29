// The toolbar popup. The right-click menu opens the same page in a small window, with ?id= for what to check.
import {api, el, extract, getKey, request, SERVER, siteOf} from './core.js';
import {RESULTS} from './watch.js';
import {icon, known, VERDICTS} from './verdicts.js';

const find = id => document.getElementById(id);
const [form, input, site, output] = ['form', 'value', 'site', 'output'].map(find);
const id = new URLSearchParams(location.search).get('id');

const list = (title, items) => items?.length
  ? el('section', {}, el('h3', {}, title), el('ul', {}, ...items.map(item => el('li', {}, item)))) : null;
const link = (path, text, css) => el('a', {href: SERVER + path, target: '_blank', rel: 'noopener', class: css}, text);

function showResult(result) {
  const verdict = known(result.verdict);
  const [label, advice] = VERDICTS[verdict];
  const {assessment} = result;
  const query = encodeURIComponent(result.indicator);
  const sources = result.findings.filter(finding => finding.score != null);
  const meter = el('div', {class: 'meter', 'aria-hidden': 'true'}, el('i'));
  meter.firstChild.style.width = `${result.score}%`;
  output.replaceChildren(el('article', {class: `result ${verdict}`},
    el('div', {class: 'verdict'},
      el('span', {class: 'tag'}, icon(verdict), label),
      el('p', {class: 'score'}, el('strong', {}, String(result.score)), ' /100 risk'),
      meter,
      el('h2', {}, result.indicator),
      el('p', {}, advice)),
    sources.length
      ? list('What the sources say', sources.map(f => `${f.source}: ${f.detail}`))
      : list('Why', [`${result.source}: ${result.detail}`]),
    list('Warning signs', assessment?.warnings),
    list('In its favour', assessment?.in_favour),
    result.complete ? null : el('p', {class: 'note'}, 'Some live details had not arrived yet. The activity log shows the final result.'),
    el('div', {class: 'actions'},
      link(`/log/?q=${query}`, 'View in activity log', 'button second'),
      link(`/reports/add/?indicator=${query}`, 'Report a threat', 'button second'))));
}

function showProblem(message, reconnect) {
  const connect = reconnect && el('button', {type: 'button'}, 'Connect');
  if (connect) connect.addEventListener('click', openSettings);
  output.replaceChildren(el('div', {class: 'problem', role: 'alert'}, el('p', {}, message), connect || null));
}

async function openSettings() {
  await api.runtime.openOptionsPage();
  window.close();
}

let busy = false;
async function check(value) {
  if (busy) return;
  busy = true;
  document.body.classList.add('busy');
  input.value = value;
  output.replaceChildren(el('p', {class: 'working'}, el('i', {class: 'spin'}), 'Checking. This can take up to 20 seconds.'));
  try {
    const result = await request('check', {body: {indicator: value}});
    showResult(result);
    // Reloading the window then shows this result instead of recording a second lookup.
    if (id) await api.storage.session.set({[id]: {value, result}});
  } catch (error) {
    showProblem(error.message, error.reconnect);
  } finally {
    busy = false;
    document.body.classList.remove('busy');
  }
}

form.addEventListener('submit', event => {
  event.preventDefault();
  const text = input.value.trim();
  // When nothing is recognised, the platform explains what is wrong with it.
  if (text) check(extract(text) ?? text);
});
find('settings').addEventListener('click', openSettings);
find('platform').href = SERVER;

if (!await getKey()) {
  form.hidden = true;
  showProblem('Connect the extension to your account to start checking.', true);
} else if (id) {
  const task = (await api.storage.session.get(id))[id];
  if (task?.value) input.value = task.value;
  if (task?.result) showResult(task.result);
  else if (task?.value) check(task.value);
  else if (task) showProblem(task.problem);
} else {
  // The click on the toolbar button gives access to the address of this one tab. Nothing is sent until "Check" is pressed.
  const [tab] = await api.tabs.query({active: true, currentWindow: true});
  const name = siteOf(tab?.url);
  if (name) {
    site.textContent = `Check this site: ${name}`;
    site.hidden = false;
    site.addEventListener('click', () => check(name));
  }
}

for (const [name, start] of [['automatic', true], ['results', RESULTS]]) {
  find(name).checked = (await api.storage.local.get({[name]: start}))[name];
  find(name).addEventListener('change', event => api.storage.local.set({[name]: event.target.checked}));
}
