// Run with: python build.py && node --test core.test.mjs
import assert from 'node:assert/strict';
import test from 'node:test';
globalThis.chrome ??= {};
import {extract, fromLink, siteOf, unwrap} from './dist/threat-check-chromium/core.js';

const cases = {
  'example.com': 'example.com',
  'Go to example.com.': 'example.com',
  '(see evil.example.net/login?a=1)': 'evil.example.net/login?a=1',
  'https://a.com/x_(y)': 'https://a.com/x_(y)',
  '(https://a.com/x)': 'https://a.com/x',
  'invoice.pdf is at https://bad.example/p': 'https://bad.example/p',
  'hxxps://bad[.]example[.]com/a': 'https://bad.example.com/a',
  'bad(dot)com': 'bad.com',
  'one.com, two.com': 'one.com',
  '"quoted.org"': 'quoted.org',
  'mail me: joe@evil.co.uk!': 'evil.co.uk',
  '<https://b.com/a,b;c>': 'https://b.com/a,b;c',
  '8.8.8.8': '8.8.8.8',
  '1.1.1.1:8080/x': '1.1.1.1:8080/x',
  '2606:4700::1111': '2606:4700::1111',
  'MD5 44d88612fea8a8f36de82e1278abb02f': '44d88612fea8a8f36de82e1278abb02f',
  'münchen.de': 'münchen.de',
  'xn--mnchen-3ya.de': 'xn--mnchen-3ya.de',
  'example.xn--p1ai': 'example.xn--p1ai',
  'nothing to see here': null,
  'version 1.2.3 at 10:30:45': null,
  'Costs 3.50 e.g. this': null,
  '': null,
};
for (const [text, expected] of Object.entries(cases)) test(`extract: ${text}`, () => assert.equal(extract(text), expected));

test('links', () => {
  assert.equal(fromLink('https://a.com/b#c'), 'https://a.com/b#c');
  assert.equal(fromLink('mailto:joe%40evil.com?subject=x.org'), 'evil.com');
  assert.equal(fromLink('javascript:alert(1)'), null);
  assert.equal(fromLink('data:text/html,example.com'), null);
});
test('wrapped links', () => {
  const real = 'https://evil.com/a?b=1';
  const inner = encodeURIComponent(real);
  assert.equal(unwrap(`https://eur01.safelinks.protection.outlook.com/?url=${inner}&data=x`), real);
  assert.equal(unwrap(`https://www.google.com/url?q=${inner}`), real);
  assert.equal(unwrap(`https://l.facebook.com/l.php?u=${inner}`), real);
  assert.equal(unwrap(`https://evil.com/url?q=${inner}`), `https://evil.com/url?q=${inner}`);
  assert.equal(unwrap('https://www.google.com/url?q=javascript:1'), 'https://www.google.com/url?q=javascript:1');
});
test('only the site name leaves the browser', () => {
  assert.equal(siteOf('https://bank.com/account?token=secret'), 'bank.com');
  assert.equal(siteOf('chrome://settings'), null);
  assert.equal(siteOf(undefined), null);
});

const {opened, sameSite, searched} = await import('./dist/threat-check-chromium/watch.js');
test('searches', () => {
  const google = text => searched(`https://www.google.co.in/search?q=${encodeURIComponent(text)}&start=10`);
  for (const text of ['evil.example.com', '8.8.8.8', '44d88612fea8a8f36de82e1278abb02f', '2606:4700::1111']) assert.equal(google(text), text);
  assert.equal(google('https://evil.com/login?token=1'), 'https://evil.com/login');
  assert.equal(google('is evil.com safe'), 'evil.com');
  for (const text of ['weather today', 'node.js tutorial', 'mail joe@evil.com', 'joe@evil.com', 'hello', '192.168.1.1', 'server.local', '']) assert.equal(google(text), null, text);
  assert.equal(searched('https://www.bing.com/search?q=evil.com'), 'evil.com');
  assert.equal(searched('https://search.yahoo.com/search?p=evil.com'), 'evil.com');
  assert.equal(searched('https://evil.com/search?q=other.com'), null);
});
test('keys in an address stay private', () => {
  assert.equal(opened('https://shop.com/reset/a8f3K2mZ9qLw71XyTb0c/now'), 'https://shop.com/reset/');
  assert.equal(opened('https://shop.com/3f2b8c1e-aaaa-4bbb-8ccc-1234567890ab'), 'shop.com');
  assert.equal(opened('https://shop.com/u/joe@mail.com/x'), 'https://shop.com/u/');
  for (const path of ['news/top-10-best-things-to-do-in-2026-this-winter', 'files/setup.exe', 'wp-content/plugins/login.php'])
    assert.equal(opened(`https://shop.com/${path}?a=1`), `https://shop.com/${path}`);
});
test('same site', () => {
  assert.ok(sameSite('www.a.com', 'a.com') && sameSite('a.com', 'x.a.com') && sameSite('a.com', 'a.com'));
  assert.ok(!sameSite('a.github.io', 'b.github.io') && !sameSite('bada.com', 'a.com') && !sameSite(undefined, 'a.com'));
});
test('opened addresses', () => {
  assert.equal(opened('https://evil.com/'), 'evil.com');
  assert.equal(opened('https://evil.com/a/b?session=secret#x'), 'https://evil.com/a/b');
  assert.equal(opened('https://joe:pass@evil.com/a'), 'https://evil.com/a');
  assert.equal(opened('http://8.8.8.8:8080/'), 'http://8.8.8.8:8080/');
  for (const address of ['http://localhost/', 'http://10.0.0.5/x', 'http://intranet/', 'https://www.google.com/', 'http://[::1]/',
    'https://threatintelligence-production.up.railway.app/log/?q=1']) assert.equal(opened(address), null, address);
});
