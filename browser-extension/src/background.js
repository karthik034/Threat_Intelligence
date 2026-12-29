// Starts the automatic checks, and adds the right-click menu.
import {api, extract, fromLink, siteOf} from './core.js';
import {pair} from './pair.js';
import {watch} from './watch.js';

watch();
pair();

const SITES = ['http://*/*', 'https://*/*'];
const MENU = [
  {id: 'link', title: 'Check this link', contexts: ['link']},
  {id: 'selection', title: 'Check selected text', contexts: ['selection']},
  {id: 'page', title: 'Check this site', contexts: ['page'], documentUrlPatterns: SITES},
];

function createMenu() {
  // Reading lastError tells the browser that an entry which already exists is fine.
  api.contextMenus.removeAll(() => MENU.forEach(item => api.contextMenus.create(item, () => void api.runtime.lastError)));
}

api.runtime.onStartup.addListener(createMenu);
api.runtime.onInstalled.addListener(({reason}) => {
  createMenu();
  if (reason === 'install') api.runtime.openOptionsPage();
});

const READ = {
  link: info => [fromLink(info.linkUrl), 'This link does not lead to a web address, so there is nothing to check.'],
  selection: info => [extract(info.selectionText), 'The selected text has no link, domain, IP address or file hash.'],
  page: info => [siteOf(info.pageUrl), 'This page has no web address to check.'],
};

api.contextMenus.onClicked.addListener(async info => {
  const [value, problem] = READ[info.menuItemId](info);
  const id = crypto.randomUUID();
  await api.storage.session.set({[id]: value ? {value} : {problem}});
  await api.windows.create({url: api.runtime.getURL(`popup.html?id=${id}`), type: 'popup', width: 440, height: 680});
});
