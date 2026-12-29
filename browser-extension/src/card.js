// The small popup at the bottom right of a page.
import {api, el, SERVER} from './core.js';
import {icon, known, VERDICTS} from './verdicts.js';

const query = new URLSearchParams(location.search);
const id = query.get('id');
const card = document.getElementById('card');
const STAY = {safe: 8000, low: 8000, caution: 15000}; // Warnings stay until they are closed.
const LONGEST = 60000;

// On error pages the popup is a window of its own.
const alone = parent === window;
async function tell({close, height}) {
  if (!alone) return parent.postMessage({close, height}, '*');
  if (close) return window.close();
  const {id: own} = await api.windows.getCurrent();
  const tall = height + outerHeight - innerHeight;
  await api.windows.update(own, {width: 360, height: tall, left: Math.max(0, query.get('right') - 360), top: Math.max(0, query.get('bottom') - tall)});
}
const close = () => tell({close: true});

function draw(state) {
  const {value, result, problem, reconnect} = state;
  const shut = el('button', {type: 'button', class: 'shut', 'aria-label': 'Close'}, '×');
  shut.addEventListener('click', close);
  if (result) {
    const verdict = known(result.verdict);
    const [label, advice] = VERDICTS[verdict];
    const meter = el('div', {class: 'meter', 'aria-hidden': 'true'}, el('i'));
    meter.firstChild.style.width = `${result.score}%`;
    card.className = verdict;
    card.replaceChildren(
      el('header', {}, el('span', {class: 'tag'}, icon(verdict), label), el('p', {class: 'score'}, el('strong', {}, String(result.score)), ' /100'), shut),
      meter, el('h2', {}, result.indicator), el('p', {}, advice), el('p', {class: 'reason'}, result.reason),
      el('a', {href: `${SERVER}/log/?q=${encodeURIComponent(result.indicator)}`, target: '_blank', rel: 'noopener'}, 'View details'));
    if (STAY[verdict]) setTimeout(close, STAY[verdict]);
  } else if (problem) {
    const settings = reconnect && el('button', {type: 'button', class: 'link'}, 'Open settings');
    if (settings) settings.addEventListener('click', () => port.postMessage('settings'));
    card.className = '';
    card.replaceChildren(el('header', {}, el('b', {}, 'Not checked'), shut), el('h2', {}, value), el('p', {}, problem), settings || null);
    setTimeout(close, 12000);
  } else {
    card.replaceChildren(el('header', {}, el('span', {class: 'working'}, el('i', {class: 'spin'}), 'Checking'), shut), el('h2', {}, value));
  }
  tell({height: Math.ceil(card.getBoundingClientRect().height)});
}

let finished = false;
const update = state => {
  if (!state || finished) return;
  finished = Boolean(state.result || state.problem);
  draw(state);
};
// Inside a page, Firefox gives this frame no access to the stored results, so the background sends them.
const port = api.runtime.connect({name: id});
port.onMessage.addListener(state => state ? update(state) : close());
setTimeout(() => finished || close(), LONGEST);
