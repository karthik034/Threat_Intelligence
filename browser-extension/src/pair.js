// Connects the extension without copying a key: the user presses "Create key" on the platform, and the new key is read from that page.
import {api, request, SERVER} from './core.js';

const PAGE = `${SERVER}/api/`;
const NAME = 'Threat Check in this browser';
const VALID = 15 * 60 * 1000;

export async function openPlatform() {
  const tab = await api.tabs.create({url: 'about:blank'});
  await api.storage.session.set({pairing: {tab: tab.id, time: Date.now()}});
  await api.tabs.update(tab.id, {url: PAGE});
}

/** Runs in the platform's page. Returns the new key, or fills in its name so that only the button is left to press. */
function readKey(name) {
  const key = document.getElementById('new-key')?.textContent.trim();
  if (key) return key;
  const field = document.querySelector('form.add input[name=name]');
  if (field && !field.value) field.value = name;
  field?.form.querySelector('button')?.focus();
  return null;
}

/** Only looks at the tab that the Connect button opened, and only on the platform's own page. */
async function loaded({tabId, frameId, url}) {
  if (frameId !== 0 || url.split(/[?#]/)[0] !== PAGE) return;
  const {pairing} = await api.storage.session.get('pairing');
  if (pairing?.tab !== tabId || Date.now() - pairing.time > VALID) return;
  const [done] = await api.scripting.executeScript({target: {tabId}, func: readKey, args: [NAME]});
  const key = done?.result;
  if (!key) return;
  await api.storage.session.remove('pairing');
  let result = 'connected';
  try {
    await request('reports', {key});
    await api.storage.local.set({key});
  } catch {
    result = 'failed';
  }
  // This also takes the key off the screen.
  await api.tabs.update(tabId, {url: api.runtime.getURL(`connect.html?${result}`)});
}

export const pair = () => api.webNavigation.onCompleted.addListener(loaded);
