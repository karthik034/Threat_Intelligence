// Automatic checks: what someone types in the address bar or searches for, and links that lead to another site.
import {api, extract, getKey, request, SERVER, siteOf} from './core.js';

const REMEMBER = 60 * 60 * 1000; // The same thing is looked up again after an hour at the earliest.
const FOLLOW = 4000; // A site that moves people on to another page this soon after opening keeps its popup.
export const LINKS = true; // Whether clicked links are checked, until someone chooses.
const REMEMBER_LINK = 12 * REMEMBER; // Clicks are many, and the threat sources allow only so many lookups a day.
const ENGINES = [
  [/^(www\.)?google\.[a-z.]+$/, /^\/search$/, 'q'], [/^(www\.|cn\.)?bing\.com$/, /^\/search$/, 'q'],
  [/^(www\.|html\.)?duckduckgo\.com$/, /^\/(html\/?)?$/, 'q'], [/^search\.brave\.com$/, /^\/search$/, 'q'],
  [/(^|\.)search\.yahoo\.com$/, /^\/search/, 'p'], [/^(www\.)?ecosia\.org$/, /^\/search$/, 'q'],
  [/^(www\.)?startpage\.com$/, /^\/(sp|do)\/search$/, 'query'], [/^(www\.)?yandex\.[a-z.]+$/, /^\/search\/?$/, 'text'],
];
// Names and addresses that only exist inside an office or a home. They say nothing to a threat source.
const INTERNAL = /^[^.:]*$|\.(local|localhost|internal|intranet|lan|home|corp|home\.arpa)$|^(0|10|127)\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\.|^(::1?$|f[cd]|fe[89ab])/i;

const engineOf = url => ENGINES.find(([host]) => host.test(url.hostname));

// In a longer search these are more likely the names of files and tools, such as "node.js tutorial".
const FILES = /\.(js|ts|py|sh|md|css|html?|php|json|xml|txt|pdf|docx?|xlsx?|pptx?|csv|exe|zip|rar|png|jpe?g|gif|mp[34])$/i;

/** The first thing in a search that can be checked. The other words stay private. */
export function searched(address) {
  const url = new URL(address);
  const engine = engineOf(url);
  if (!engine?.[1].test(url.pathname)) return null;
  const text = (url.searchParams.get(engine[2]) ?? '').trim();
  const words = text.split(/\s+/).filter(word => !word.includes('@'));
  const found = extract((words.length > 1 ? words.filter(word => !FILES.test(word)) : words).join(' '));
  return tidy(found);
}

/** The address someone opened, or null for search engines, the platform and internal addresses. */
export function opened(address) {
  const url = new URL(address);
  return engineOf(url) || url.host === new URL(SERVER).host ? null : tidy(address);
}

/** Cut a path before a part that looks like a key, as in links for a password reset or an invitation. */
function withoutSecrets(path) {
  const parts = path.split('/');
  const secret = parts.findIndex(part => /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(part) || part.includes('@') || /%40/.test(part)
    || part.split(/[-_.~]|%[0-9a-f]{2}/i).some(word => word.length >= 16 && /\d/.test(word) && /[a-z]/i.test(word)));
  return secret < 0 ? path : `${parts.slice(0, secret).join('/')}/`;
}

/** Leave out the part after "?": it can hold private data, and automatic lookups are visible to colleagues. */
function tidy(value) {
  if (!value) return null;
  if (/^[0-9a-f]{32,64}$/i.test(value) || /^[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*$/i.test(value)) return INTERNAL.test(value) && value.includes(':') ? null : value;
  let url;
  try { url = new URL(/^https?:\/\//i.test(value) ? value : `http://${value}`); } catch { return null; }
  const host = siteOf(url.href);
  if (!host || INTERNAL.test(host)) return null;
  const path = withoutSecrets(url.pathname);
  return path === '/' && !url.port ? host : `${url.protocol}//${url.host}${path}`;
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
  // Some pages rebuild themselves while they load and drop the popup.
  let closed = false;
  for (const wait of [500, 1500, 4000]) setTimeout(() => closed || frame.isConnected || document.getElementById(frame.id) || document.documentElement.append(frame), wait);
  addEventListener('message', event => {
    if (event.source !== frame.contentWindow) return;
    if (event.data?.close) { closed = true; frame.remove(); }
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

/** For error and warning pages, where browsers don't allow the popup: a small window at the same place. */
async function openWindow(tabId, id) {
  const tab = await api.tabs.get(tabId);
  const around = await api.windows.get(tab.windowId);
  const right = around.left + around.width - 16;
  const bottom = around.top + around.height - 16;
  // It takes the focus, because a window opened without it can end up behind the browser.
  await api.windows.create({type: 'popup', width: 360, height: 270, left: Math.max(0, right - 360), top: Math.max(0, bottom - 270),
    url: api.runtime.getURL(`card.html?id=${id}&right=${right}&bottom=${bottom}`)});
}

const running = new Map(); // Value to answer, so that two tabs don't ask at the same time.
async function answer(value, longest) {
  const name = `seen:${value}`;
  const seen = (await api.storage.session.get(name))[name];
  if (seen && Date.now() - seen.time < longest) return seen.result;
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

const tabs = new Map(); // Tab to its latest check.
const starts = new Map(); // Tab to the address before any redirect.

async function check(tabId, value, longest = REMEMBER) {
  const {automatic = true} = await api.storage.local.get('automatic');
  if (!automatic || !await getKey()) return;
  const id = crypto.randomUUID();
  const task = {id, value, time: Date.now()};
  tabs.set(tabId, task);
  await api.storage.session.set({[id]: {value}});
  if (!await show(tabId, id)) await openWindow(tabId, id).catch(() => {});
  let state;
  try {
    state = {value, result: await answer(value, longest)};
  } catch (error) {
    state = {value, problem: error.message, reconnect: error.reconnect};
  }
  await api.storage.session.set({[id]: state});
  popups.get(id)?.postMessage(state);
}

// The site that each tab shows. Kept in the browser's session storage, because the background part sleeps while someone reads.
const siteKey = tabId => `site:${tabId}`;
const siteIn = async tabId => (await api.storage.session.get(siteKey(tabId)))[siteKey(tabId)];

/** Going from one page to the next inside a site is not worth a new check: the site was checked on the way in. */
export function sameSite(a, b) {
  if (!a) return false;
  const [one, two] = [a, b].map(host => host.replace(/^www\./, ''));
  return one === two || one.endsWith(`.${two}`) || two.endsWith(`.${one}`);
}

async function arrived({tabId, frameId, url, transitionType, transitionQualifiers = []}) {
  if (frameId !== 0) return;
  const start = starts.get(tabId) ?? url;
  starts.delete(tabId);
  if (!/^https?:/.test(url)) return;
  const back = transitionType === 'reload' || transitionQualifiers.includes('forward_back');
  const typed = ['typed', 'generated', 'keyword'].includes(transitionType) || transitionQualifiers.includes('from_address_bar');
  const last = tabs.get(tabId);
  const before = await siteIn(tabId);
  const site = new URL(url).hostname;
  await api.storage.session.set({[siteKey(tabId)]: site});
  if (back) return;
  // Without a page before it, the link came from another program, such as mail.
  const clicked = transitionType === 'link' && !sameSite(before, site) && (await api.storage.local.get({links: LINKS})).links;
  const value = searched(url) ?? (typed ? opened(start) : clicked ? opened(url) : null);
  if (value && value === last?.value && Date.now() - last.time < 1500) return; // Firefox reports a failed address twice.
  if (value && (typed || value !== last?.value)) check(tabId, value, typed ? REMEMBER : REMEMBER_LINK);
  else if (typed) tabs.delete(tabId);
  // The page moved on by itself. Later than this it was a click, and an old popup would be misleading.
  else if (Date.now() - last?.time < FOLLOW) show(tabId, last.id);
}

function failed({tabId, frameId, url, error}) {
  if (frameId !== 0 || !/^https?:/.test(url)) return;
  // The user stopped it, it became a download, or the browser goes on with https. The number is Firefox's code.
  // Sites that the browser blocks as dangerous do count.
  if (/ABORTED|2152398850/.test(error ?? '')) return;
  const start = starts.get(tabId) ?? url;
  starts.delete(tabId);
  const value = opened(start);
  const last = tabs.get(tabId);
  // One attempt can fail more than once, first with https and then with http.
  if (value && (value !== last?.value || Date.now() - last.time > 3000)) check(tabId, value);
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
  api.webNavigation.onCreatedNavigationTarget.addListener(async ({sourceTabId, tabId}) => {
    const site = await siteIn(sourceTabId);
    if (site && !await siteIn(tabId)) await api.storage.session.set({[siteKey(tabId)]: site});
  });
  api.tabs.onRemoved.addListener(tabId => { tabs.delete(tabId); starts.delete(tabId); api.storage.session.remove(siteKey(tabId)); });
}
