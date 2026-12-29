// Shared by every part of the extension: finding what to check in a text, and talking to the platform.
import {SERVER} from './config.js';

export {SERVER};
export const api = globalThis.browser ?? globalThis.chrome;
export const ORIGINS = ['http://*/*', 'https://*/*'];
const WAIT = 45000; // The platform can take 12 seconds or more to collect live details.

const HASH = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i;
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}(?:[:/?#].*)?$/;
const IPV6 = /^(?=.*::|(?:[^:]*:){7}[^:]*$)[0-9a-f:]*[0-9a-f][0-9a-f:.]*$/i;
const NAME = /^(?:[\p{L}\p{N}_-]+\.)+(?=.*\p{L})[\p{L}\p{N}-]{2,}\.?(?:[:/?#].*)?$/u;
const EMAIL = /^[^@/\s]+@([^@/\s]+)$/;

// Mail programs and social sites wrap links in their own address. The real one is in a parameter.
const WRAPPERS = [
  [/(^|\.)safelinks\.protection\.outlook\.com$/, /^\//, ['url']],
  [/^(www\.)?google\.[a-z.]+$/, /^\/url$/, ['q', 'url']],
  [/^lm?\.(facebook|instagram)\.com$/, /^\/(l\.php)?$/, ['u']],
];

export function unwrap(address) {
  for (let round = 0; round < 3; round++) {
    let url;
    try { url = new URL(address); } catch { return address; }
    const wrapper = WRAPPERS.find(([host, path]) => host.test(url.hostname) && path.test(url.pathname));
    const inner = wrapper?.[2].map(name => url.searchParams.get(name)).find(value => /^https?:\/\//i.test(value ?? ''));
    if (!inner) return address;
    address = inner;
  }
  return address;
}

// People write hxxp://bad[.]example so that nobody opens it by accident.
const refang = text => text
  .replace(/\bh(?:xx|\*\*)p(s?)\b/gi, 'http$1')
  .replace(/\[:\/\/\]/g, '://')
  .replace(/\[:\]/g, ':')
  .replace(/\s?[[({](?:\.|dot)[\])}]\s?/gi, '.');

const trim = word => {
  word = word.replace(/^[([{'*_.,;:!?-]+/, '').replace(/[\]}'*,;:!?.]+$/, '');
  return word.includes('(') ? word : word.replace(/[).,;:!?]+$/, '');
};

/** The first thing in a text that the platform can check, or null. */
export function extract(text) {
  const words = refang(text).split(/[\s<>"“”‘’`|]+/).filter(Boolean);
  const link = words.map(word => word.match(/https?:\/\/.+/i)?.[0]).find(Boolean);
  if (link) return unwrap(trim(link));
  for (const word of words.flatMap(word => word.split(/[,;]+/)).map(trim)) {
    const value = word.match(EMAIL)?.[1] ?? word;
    if (HASH.test(value) || IPV4.test(value) || IPV6.test(value) || NAME.test(value)) return value;
  }
  return null;
}

/** What to check for a link on a page, or null when it has no web address, such as a script. */
export function fromLink(address) {
  if (/^mailto:/i.test(address)) {
    let recipients = address.slice(7).split('?')[0];
    try { recipients = decodeURIComponent(recipients); } catch { /* Use it as it is. */ }
    return extract(recipients);
  }
  return /^https?:\/\//i.test(address) ? unwrap(address) : null;
}

/** Only the name of the site. The full address of an open page can hold private data. */
export function siteOf(address) {
  try {
    const url = new URL(address);
    return /^https?:$/.test(url.protocol) ? url.hostname.replace(/^\[|\]$/g, '') : null;
  } catch { return null; }
}

export class Problem extends Error {
  constructor(message, reconnect = false) { super(message); this.reconnect = reconnect; }
}

export const getKey = async () => (await api.storage.local.get('key')).key;

export async function request(path, {key, body} = {}) {
  key ??= await getKey();
  if (!key) throw new Problem('Connect the extension to your account first.', true);
  // Firefox lets people switch this off for each extension.
  if (!await api.permissions.contains({origins: ORIGINS})) {
    throw new Problem('Your browser has not given this extension access to websites. Connect again to allow it.', true);
  }
  let response;
  try {
    response = await fetch(`${SERVER}/api/v1/${path}`, {
      method: body ? 'POST' : 'GET', credentials: 'omit', redirect: 'error', cache: 'no-store',
      headers: {Authorization: `Bearer ${key}`, ...(body && {'Content-Type': 'application/json'})},
      body: body && JSON.stringify(body), signal: AbortSignal.timeout(WAIT),
    });
  } catch (error) {
    throw new Problem(error.name === 'TimeoutError' ? 'The platform took too long to answer. Try again.'
      : 'The platform could not be reached. Check your connection and try again.');
  }
  const data = await response.json().catch(() => null);
  if (response.status === 401) throw new Problem('Your API key is no longer accepted. Create a new one and connect again.', true);
  if (response.status === 429) throw new Problem('Too many checks in one minute. Wait a moment and try again.');
  if (response.status === 400) throw new Problem(Object.values(data?.fields ?? {}).flat()[0] ?? data?.error ?? 'This cannot be checked.');
  if (!response.ok || !data) throw new Problem('The platform had a problem. Try again later.');
  return data;
}

/** Build an element. Text is always set as text, so nothing a source returns can become part of the page. */
export function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children.filter(child => child != null));
  return node;
}
