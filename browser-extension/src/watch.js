// Automatic checks: what someone types in the address bar or searches for. Links that open normally are left alone.
import {api, extract, getKey, request, SERVER, siteOf} from './core.js';

const REMEMBER = 60 * 60 * 1000; // The same thing is looked up again after an hour at the earliest.
const FOLLOW = 4000; // A site that moves people on to another page this soon after opening keeps its popup.
const ENGINES = [
  [/^(www\.)?google\.[a-z.]+$/, /^\/search$/, 'q'], [/^(www\.|cn\.)?bing\.com$/, /^\/search$/, 'q'],
  [/^(www\.|html\.)?duckduckgo\.com$/, /^\/(html\/?)?$/, 'q'], [/^search\.brave\.com$/, /^\/search$/, 'q'],
  [/(^|\.)search\.yahoo\.com$/, /^\/search/, 'p'], [/^(www\.)?ecosia\.org$/, /^\/search$/, 'q'],
  [/^(www\.)?startpage\.com$/, /^\/(sp|do)\/search$/, 'query'], [/^(www\.)?yandex\.[a-z.]+$/, /^\/search\/?$/, 'text'],
];
// Names and addresses that only exist inside an office or a home. They say nothing to a threat source.
const INTERNAL = /^[^.:]*$|\.(local|localhost|internal|intranet|lan|home|corp|home\.arpa)$|^(0|10|127)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\.|^(::1?$|f[cd]|fe[89ab])/i;

const engineOf = url => ENGINES.find(([host]) => host.test(url.hostname));

/** What was searched for, when it is one thing that can be checked and nothing else. Other searches stay private. */
export function searched(address) {
  const url = new URL(address);
  const engine = engineOf(url);
  if (!engine?.[1].test(url.pathname)) return null;
  const text = (url.searchParams.get(engine[2]) ?? '').trim();
  return text && !/\s/.test(text) && !text.includes('@') ? tidy(extract(text)) : null;
}

/** The address someone opened, or null for search engines, the platform and internal addresses. */
export function opened(address) {
  const url = new URL(address);
  return engineOf(url) || url.host === new URL(SERVER).host ? null : tidy(address);
}

/** Leave out the part after "?": it can hold private data, and automatic lookups are visible to colleagues. */
function tidy(value) {
  if (!value) return null;
  if (/^[0-9a-f]{32,64}$/i.test(value) || /^[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*$/i.test(value)) return INTERNAL.test(value) && value.includes(':') ? null : value;
  let url;
  try { url = new URL(/^https?:\/\//i.test(value) ? value : `http://${value}`); } catch { return null; }
  const host = siteOf(url.href);
  if (!host || INTERNAL.test(host)) return null;
  return url.pathname === '/' && !url.port ? host : `${url.protocol}//${url.host}${url.pathname}`;
}

/** Runs inside the page. The popup is a frame from the extension, so the page can't read what it says. */
function attach(address) {
  if (!document.documentElement || !/html/.test(document.contentType)) return false;
  document.getElementById('threat-check-popup')?.remove();
  const frame = document.createElement('iframe');
  frame.id = 'threat-check-popup';
  frame.src = address;
  frame.title = 'Threat Check';
  const style = {all: 'initial', position: 'fixed', right: '16px', bottom: '16px', width: '340px', height: '96px',
    'max-width': 'calc(100vw - 32px)', border: '0', 'border-radius': '13px', 'box-shadow': '0 12px 40px rgba(10,16,27,.55)',
    'z-index': '2147483647', 'color-scheme': 'normal'};
  for (const [name, value] of Object.entries(style)) frame.style.setProperty(name, value, 'important');
  document.documentElement.append(frame);
  addEventListener('message', event => {
    if (event.source !== frame.contentWindow) return;
    if (event.data?.close) frame.remove();
    else if (event.data?.height > 0) frame.style.setProperty('height', `${Math.min(event.data.height, 420)}px`, 'important');
  });
  return true;
}

async function show(tabId, id) {
  try {
    const [done] = await api.scripting.executeScript({target: {tabId}, func: attach, injectImmediately: true,
      args: [api.runtime.getURL(`card.html?id=${id}`)]});
    return done?.result === true;
  } catch {
    return false; // An error page, or a page where browsers don't allow extensions.
  }
}

const popups = new Map(); // Id of a check to the popup that shows it.
async function connected(port) {
  popups.set(port.name, port);
  port.onDisconnect.addListener(() => popups.get(port.name) === port && popups.delete(port.name));
  port.onMessage.addListener(message => message === 'settings' && api.runtime.openOptionsPage());
  port.postMessage((await api.storage.session.get(port.name))[port.name] ?? null);
}

const running = new Map(); // Value to answer, so that two tabs don't ask at the same time.
async function answer(value) {
  const name = `seen:${value}`;
  const seen = (await api.storage.session.get(name))[name];
  if (seen && Date.now() - seen.time < REMEMBER) return seen.result;
  if (!running.has(value)) {
    running.set(value, request('check', {body: {indicator: value}}).then(async full => {
      const {indicator, verdict, score, source, detail} = full;
      const result = {indicator, verdict, score, reason: `${source}: ${detail}`};
      await api.storage.session.set({[name]: {result, time: Date.now()}});
      return result;
    }).finally(() => running.delete(value)));
  }
  return running.get(value);
}

const WORDS = {malicious: 'Malicious', suspicious: 'Suspicious', caution: 'Caution', low: 'Low risk', safe: 'Safe'};
const tabs = new Map(); // Tab to its latest check.
const starts = new Map(); // Tab to the address before any redirect.

async function check(tabId, value) {
  const {automatic = true} = await api.storage.local.get('automatic');
  if (!automatic || !await getKey()) return;
  const id = crypto.randomUUID();
  const task = {id, value, time: Date.now()};
  tabs.set(tabId, task);
  await api.storage.session.set({[id]: {value}});
  const visible = await show(tabId, id);
  let state;
  try {
    state = {value, result: await answer(value)};
  } catch (error) {
    state = {value, problem: error.message, reconnect: error.reconnect};
  }
  await api.storage.session.set({[id]: state});
  popups.get(id)?.postMessage(state);
  if (visible || !state.result) return;
  // The page can't hold the popup, so the system shows it, on Windows also at the bottom right.
  const {result} = state;
  await api.notifications.create(`log:${result.indicator}`, {type: 'basic', iconUrl: api.runtime.getURL('icons/128.png'),
    title: `${WORDS[result.verdict] ?? 'Caution'}, risk ${result.score} of 100`, message: `${result.indicator}\n${result.reason}`});
}

function arrived({tabId, frameId, url, transitionType, transitionQualifiers = []}) {
  if (frameId !== 0) return;
  const start = starts.get(tabId) ?? url;
  starts.delete(tabId);
  if (!/^https?:/.test(url) || transitionType === 'reload' || transitionQualifiers.includes('forward_back')) return;
  const typed = ['typed', 'generated', 'keyword'].includes(transitionType) || transitionQualifiers.includes('from_address_bar');
  const last = tabs.get(tabId);
  const value = searched(url) ?? (typed ? opened(start) : null);
  if (value && (typed || value !== last?.value)) check(tabId, value);
  else if (typed) tabs.delete(tabId);
  // The page moved on by itself. Later than this it was a click, and an old popup would be misleading.
  else if (Date.now() - last?.time < FOLLOW) show(tabId, last.id);
}

function failed({tabId, frameId, url, error}) {
  if (frameId !== 0 || !/^https?:/.test(url)) return;
  // The user stopped it, it became a download, or the browser goes on with https. The number is Firefox's code.
  if (/ABORTED|BLOCKED_BY_CLIENT|2152398850/.test(error ?? '')) return;
  const start = starts.get(tabId) ?? url;
  starts.delete(tabId);
  const value = opened(start);
  if (value && value !== tabs.get(tabId)?.value) check(tabId, value);
}

export function watch() {
  api.runtime.onConnect.addListener(connected);
  api.webNavigation.onBeforeNavigate.addListener(({tabId, frameId, url}) => {
    // Going from http to https is still the same address.
    if (frameId === 0 && url.replace(/^https:/, 'http:') !== starts.get(tabId)) starts.set(tabId, url);
  });
  api.webNavigation.onCommitted.addListener(arrived);
  api.webNavigation.onHistoryStateUpdated.addListener(details => {
    // Some search engines show new results without opening a new page.
    if (details.frameId !== 0 || !/^https?:/.test(details.url)) return;
    const value = searched(details.url);
    if (value && value !== tabs.get(details.tabId)?.value) check(details.tabId, value);
  });
  api.webNavigation.onErrorOccurred.addListener(failed);
  api.tabs.onRemoved.addListener(tabId => { tabs.delete(tabId); starts.delete(tabId); });
  api.notifications.onClicked.addListener(name => {
    api.tabs.create({url: `${SERVER}/log/?q=${encodeURIComponent(name.slice(4))}`});
    api.notifications.clear(name);
  });
}
