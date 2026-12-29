import {api, getKey, ORIGINS, request, SERVER} from './core.js';

const find = id => document.getElementById(id);
const [form, input, message, disconnect] = ['form', 'key', 'message', 'disconnect'].map(find);
find('keys').href = `${SERVER}/api/`;

function say(text, tone = '') {
  message.textContent = text;
  message.className = tone;
}

async function refresh() {
  const connected = Boolean(await getKey());
  form.hidden = connected;
  disconnect.hidden = !connected;
  find('state').textContent = connected ? 'This browser is connected to your account.' : 'Link this browser to your account on the platform.';
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  const key = input.value.trim();
  // Browsers only allow this question directly after a click, so it comes before anything else.
  const allowed = await api.permissions.request({origins: ORIGINS});
  if (!allowed) return say('The extension needs this access to reach the platform and to show its popup.', 'bad');
  if (!/^tip_[\w-]+$/.test(key)) return say('That is not an API key. It starts with tip_.', 'bad');
  const button = form.querySelector('button');
  button.disabled = true;
  say('Connecting...');
  try {
    await request('reports', {key});
    await api.storage.local.set({key});
    input.value = '';
    say('Connected. You can close this page.', 'good');
  } catch (error) {
    say(error.reconnect ? 'The platform did not accept this key. Copy it again, or create a new one.' : error.message, 'bad');
  }
  button.disabled = false;
  refresh();
});

disconnect.addEventListener('click', async () => {
  await api.storage.local.remove('key');
  say('Disconnected. To stop the key from working anywhere, revoke it under API access on the platform.');
  refresh();
});

refresh();
