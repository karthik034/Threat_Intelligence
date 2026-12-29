// Behaviour shared by every page. Pages work without it, except for the parts that only exist here.
(() => {
  const root = document.documentElement;
  const $ = (selector, area = document) => area.querySelector(selector);
  const $$ = (selector, area = document) => [...area.querySelectorAll(selector)];
  const phone = matchMedia('(max-width: 900px)');
  const save = (key, value) => { try { localStorage.setItem(key, value); } catch { /* Not saved. */ } };
  const load = (store, key) => { try { return JSON.parse(store.getItem(key)); } catch { return null; } };

  function el(name, props = {}, ...children) {
    const node = document.createElement(name);
    for (const [key, value] of Object.entries(props)) {
      if (key in node) node[key] = value; else node.setAttribute(key, value);
    }
    node.append(...children);
    return node;
  }
  const SVG = 'http://www.w3.org/2000/svg';
  function svg(name, attributes = {}, ...children) {
    const node = document.createElementNS(SVG, name);
    for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
    node.append(...children);
    return node;
  }
  const icon = (name) => svg('svg', { class: 'icon', 'aria-hidden': 'true', focusable: 'false' }, svg('use', { href: `#i-${name}` }));
  /* Moves the marker of a set of choices behind the one that is chosen. */
  function slide(group) {
    const chosen = group && $('[aria-pressed=true]', group);
    if (!chosen) return;
    group.style.setProperty('--from', `${chosen.offsetLeft}px`);
    group.style.setProperty('--wide', `${chosen.offsetWidth}px`);
    requestAnimationFrame(() => requestAnimationFrame(() => group.classList.add('ready')));
  }
  window.ui = { $, $$, el, svg, icon, slide };

  /* Menu */
  function startMenu() {
    const button = $('.menu'), side = $('.side'), work = $('.work');
    if (!button) return;
    let veil;
    const set = (open) => {
      root.dataset.menu = open ? 'open' : '';
      button.setAttribute('aria-expanded', open);
      work.inert = open;
      veil?.remove();
      if (open) {
        veil = el('div', { className: 'veil', onclick: () => set(false) });
        document.body.append(veil);
        $('nav a', side).focus();
      }
    };
    button.addEventListener('click', () => set(true));
    side.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && root.dataset.menu) { set(false); button.focus(); }
    });
    phone.addEventListener('change', () => set(false));

    const fold = $('[data-fold]');
    const show = () => {
      const folded = root.dataset.side === 'folded';
      fold.setAttribute('aria-expanded', !folded);
      $('span', fold).textContent = folded ? 'Expand menu' : 'Collapse menu';
    };
    fold.addEventListener('click', () => {
      // The page takes its new width at once and slides into place. Resizing it step by step would lay out every table and chart on every frame.
      const work = $('#work'), from = work.getBoundingClientRect().left;
      root.dataset.side = root.dataset.side === 'folded' ? '' : 'folded';
      if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
        const css = getComputedStyle(root);
        work.animate([{ transform: `translateX(${from - work.getBoundingClientRect().left}px)` }, { transform: 'none' }],
          { duration: parseFloat(css.getPropertyValue('--t-component')), easing: css.getPropertyValue('--ease') });
      }
      save('side', root.dataset.side);
      show();
    });
    show();
  }

  /* Drop-downs close when the person goes elsewhere. */
  function startPops() {
    const close = (except) => $$('details.pop[open]').forEach((pop) => { if (pop !== except) pop.open = false; });
    document.addEventListener('click', (event) => close(event.target.closest('details.pop')));
    document.addEventListener('focusin', (event) => close(event.target.closest('details.pop')));
    document.addEventListener('keydown', (event) => {
      const pop = event.key === 'Escape' && $('details.pop[open]');
      if (pop) { pop.open = false; $('summary', pop).focus(); }
    });
  }

  /* Theme and density */
  const switches = {
    theme() {
      root.dataset.theme = root.dataset.theme === 'light' ? 'dark' : 'light';
      save('theme', root.dataset.theme);
    },
    density() {
      root.dataset.density = root.dataset.density === 'compact' ? '' : 'compact';
      save('density', root.dataset.density);
    },
  };
  function startSwitches() {
    const label = () => {
      const theme = $('[data-theme-switch] span'), density = $('[data-density-switch] span');
      if (theme) theme.textContent = root.dataset.theme === 'light' ? 'Dark theme' : 'Light theme';
      if (density) density.textContent = root.dataset.density === 'compact' ? 'Comfortable tables' : 'Compact tables';
    };
    label();
    for (const name of Object.keys(switches)) {
      const run = switches[name];
      switches[name] = () => { run(); label(); };
      $(`[data-${name}-switch]`)?.addEventListener('click', () => switches[name]());
    }
  }

  /* Names for buttons that only show an icon */
  function startHints() {
    let hint;
    const hide = () => { hint?.remove(); hint = null; };
    const show = (event) => {
      const owner = event.target.closest?.('[data-tip]');
      if (!owner || (event.type === 'focusin' && !owner.matches(':focus-visible'))) return;
      const side = owner.closest('.side');
      if (side && (root.dataset.side !== 'folded' || phone.matches)) return;
      hide();
      hint = el('div', { className: 'hint', textContent: owner.dataset.tip, 'aria-hidden': 'true' });
      (owner.closest('dialog') || document.body).append(hint);
      const box = owner.getBoundingClientRect(), own = hint.getBoundingClientRect();
      hint.style.left = side ? `${box.right + 10}px` : `${Math.max(8, Math.min(box.left + box.width / 2 - own.width / 2, innerWidth - own.width - 8))}px`;
      hint.style.top = side ? `${box.top + box.height / 2 - own.height / 2}px` : `${box.bottom + own.height + 8 > innerHeight ? box.top - own.height - 6 : box.bottom + 6}px`;
    };
    document.addEventListener('pointerover', (event) => {
      const owner = event.target.closest?.('[data-tip]');
      if (!owner) hide(); else if (event.pointerType === 'mouse') show(event);
    });
    document.addEventListener('focusin', (event) => { hide(); show(event); });
    for (const name of ['focusout', 'pointerdown', 'scroll']) document.addEventListener(name, hide, true);
    document.addEventListener('keydown', (event) => { if (event.key === 'Escape') hide(); });
  }

  /* Messages */
  function toast(text, bad) {
    const node = el('p', { className: `toast${bad ? ' error' : ''}` }, icon(bad ? 'warning' : 'check'), el('span', { textContent: text }),
      el('button', { type: 'button', className: 'tool', 'aria-label': 'Dismiss', 'data-dismiss': '' }, icon('x')));
    ($('dialog[open]') || document.body).append($('#toasts'));
    $('#toasts').append(node);
    leaveLater(node);
  }
  // Messages move into an open dialog to stay visible, and back out when it closes.
  document.addEventListener('close', () => document.body.append($('#toasts')), true);
  function dismiss(node) {
    node.classList.add('leaving');
    setTimeout(() => node.remove(), 220);
  }
  // Good news leaves by itself, unless someone is reading it. Problems stay until they are dismissed.
  function leaveLater(node) {
    if (node.classList.contains('error')) return;
    let timer;
    const start = () => { clearTimeout(timer); timer = setTimeout(dismiss, 7000, node); };
    const stop = () => clearTimeout(timer);
    node.addEventListener('pointerenter', stop);
    node.addEventListener('pointerleave', start);
    node.addEventListener('focusin', stop);
    node.addEventListener('focusout', start);
    start();
  }

  /* Copying */
  async function copy(button, text) {
    const label = $('span', button);
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      toast('The browser blocked copying. Select the text and copy it instead.', true);
      return;
    }
    const use = $('use', button), before = use.getAttribute('href'), words = label?.textContent;
    use.setAttribute('href', '#i-check');
    button.classList.add('done');
    if (label) label.textContent = 'Copied'; else toast('Copied');
    button.disabled = true;
    setTimeout(() => {
      use.setAttribute('href', before);
      button.classList.remove('done');
      button.disabled = false;
      if (label) label.textContent = words;
    }, 1600);
  }

  document.addEventListener('click', (event) => {
    const button = event.target.closest('[data-copy]');
    if (button) copy(button, document.getElementById(button.dataset.copy).textContent);
    if (event.target.closest('[data-dismiss]')) dismiss(event.target.closest('.toast'));
    if (event.target.closest('[data-close]')) event.target.closest('dialog').close();
    // A click beside a dialog closes it.
    if (event.target.matches('dialog:not(.ask)')) event.target.close();
  });

  /* Forms: ask before steps that remove or share something, show progress, and guard unsaved text. */
  function ask(question, action) {
    return new Promise((resolve) => {
      let answer = false;
      const cancel = el('button', { type: 'button', className: 'second', textContent: 'Cancel', onclick: () => dialog.close() });
      const confirm = el('button', { type: 'button', className: action === 'Share' ? '' : 'danger', textContent: action, onclick: () => { answer = true; dialog.close(); } });
      const dialog = el('dialog', { className: 'ask', 'aria-labelledby': 'question' },
        el('p', { id: 'question', textContent: question }), el('div', { className: 'actions' }, cancel, confirm));
      dialog.addEventListener('close', () => { resolve(answer); setTimeout(() => dialog.remove(), 300); });
      document.body.append(dialog);
      dialog.showModal();
    });
  }
  let unsaved = false;
  document.addEventListener('input', (event) => { if (event.target.closest('form[data-guard]')) unsaved = true; });
  addEventListener('beforeunload', (event) => { if (unsaved) event.preventDefault(); });

  document.addEventListener('submit', async (event) => {
    const form = event.target;
    if (form.dataset.confirm && !form.confirmed) {
      event.preventDefault();
      if (!await ask(form.dataset.confirm, form.dataset.confirmButton)) return;
      form.confirmed = true;
      form.requestSubmit(event.submitter);
      return;
    }
    if (event.defaultPrevented) return;
    unsaved = false;
    startProgress();
    const button = event.submitter || $('button:not([type=button])', form);
    if (form.dataset.busy && button) {
      // Wait a moment, so the browser reads the form before the button is turned off.
      setTimeout(() => {
        button.before = [...button.childNodes];
        button.replaceChildren(el('i', { className: 'spin' }), `${form.dataset.busy}…`);
        button.disabled = true;
      });
    }
  });

  let waiting;
  function startProgress() {
    clearTimeout(waiting);
    waiting = setTimeout(() => root.classList.add('busy'), 200);
  }
  document.addEventListener('click', (event) => {
    const link = event.target.closest('a[href]');
    if (!link || event.defaultPrevented || event.button || event.ctrlKey || event.metaKey || event.shiftKey || link.target
      || link.origin !== location.origin || link.pathname.endsWith('/export/') || link.hasAttribute('data-drawer') || link.hasAttribute('data-palette')
      || (link.pathname === location.pathname && link.search === location.search)) return;
    startProgress();
  });
  // Going back shows the old page again, with its button still turned off.
  addEventListener('pageshow', () => {
    clearTimeout(waiting);
    root.classList.remove('busy');
    for (const button of $$('button')) {
      if (button.before instanceof Array) { button.replaceChildren(...button.before); button.disabled = false; button.before = null; }
    }
  });

  function improveFields() {
    for (const input of $$('input[type=password]')) {
      const box = el('div', { className: 'reveal' });
      const button = el('button', { type: 'button', className: 'tool', 'aria-label': 'Show password', 'aria-pressed': 'false' }, icon('eye'));
      button.onclick = () => {
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        button.setAttribute('aria-pressed', show);
        button.replaceChildren(icon(show ? 'eye-off' : 'eye'));
      };
      const focused = document.activeElement === input;
      input.replaceWith(box);
      box.append(input, button);
      if (focused) input.focus();
    }
    $('.wrong :is(input,select,textarea)')?.focus();
    // Lists that filter as soon as something is chosen.
    for (const select of $$('select[data-send]')) select.addEventListener('change', () => select.form.requestSubmit());
  }

  /* Side panel: opens a record without leaving the list. */
  let drawer;
  async function openRecord(link) {
    if (!drawer) {
      drawer = el('dialog', { className: 'drawer', 'aria-label': 'Lookup record' });
      document.body.append(drawer);
    }
    const open = el('a', { className: 'button second small', href: link.href }, icon('external'), 'Full page');
    const close = el('button', { type: 'button', className: 'tool small', 'aria-label': 'Close', 'data-close': '' }, icon('x'));
    const area = el('div', { className: 'pane', tabIndex: -1 }, el('div', { className: 'stand-in', role: 'status', 'aria-label': 'Loading' },
      el('div', { className: 'bones' }, el('i'), el('i'), el('i')), el('div', { className: 'bones' }, el('i'), el('i'), el('i'), el('i'))));
    drawer.replaceChildren(el('div', { className: 'tools' }, open, close), area);
    if (!drawer.open) drawer.showModal();
    try {
      const response = await fetch(link.href);
      if (!response.ok || response.redirected) throw new Error('No answer');
      const record = new DOMParser().parseFromString(await response.text(), 'text/html').getElementById('record');
      // The page below may hold the same parts, so the ones in the panel get names of their own.
      for (const node of $$('[id]', record)) node.id = `panel-${node.id}`;
      for (const node of $$('[data-copy]', record)) node.dataset.copy = `panel-${node.dataset.copy}`;
      for (const node of $$('[data-graph]', record)) node.dataset.graph = `panel-${node.dataset.graph}`;
      record.className = 'arrive';
      area.replaceChildren(record);
      window.drawGraphs?.(area);
    } catch {
      area.replaceChildren(el('div', { className: 'empty page' }, icon('warning'), el('h2', { textContent: 'The record did not load' }),
        el('p', { textContent: 'Check your connection. If you were signed out, sign in again.' }),
        el('div', { className: 'actions' }, el('button', { type: 'button', textContent: 'Try again', onclick: () => openRecord(link) }))));
    }
  }
  window.openRecord = openRecord;
  document.addEventListener('click', (event) => {
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.shiftKey || event.button) return;
    let link = event.target.closest('a[data-drawer]');
    if (!link && !event.target.closest('a,button,input,label,summary') && !String(getSelection())) {
      link = event.target.closest('tr[data-open]')?.querySelector('td.value a');
      if (link && !link.hasAttribute('data-drawer')) { link.click(); return; }
    }
    if (!link) return;
    event.preventDefault();
    openRecord(link);
  });

  /* Tables: which columns show, and copying several indicators at once. */
  function startTables() {
    for (const table of $$('table[data-columns]')) {
      const key = `columns:${table.dataset.columns}`, heads = $$('thead th', table);
      const hidden = new Set(load(localStorage, key) || []);
      const apply = () => {
        for (const row of table.rows) heads.forEach((head, i) => { if (row.cells[i] && head.dataset.name) row.cells[i].hidden = hidden.has(head.dataset.name); });
      };
      const menu = $(`[data-columns-for="${table.dataset.columns}"]`);
      const list = $('.drop', menu);
      for (const head of heads.filter((node) => node.dataset.name)) {
        const name = head.dataset.name;
        const box = el('input', { type: 'checkbox', checked: !hidden.has(name), id: `show-${name}` });
        box.addEventListener('change', () => {
          if (box.checked) hidden.delete(name); else hidden.add(name);
          save(key, JSON.stringify([...hidden]));
          apply();
        });
        list.append(el('div', { className: 'field tick' }, box, el('label', { htmlFor: box.id, textContent: head.textContent.trim() })));
      }
      menu.hidden = false;
      apply();
    }
    for (const table of $$('table[data-picks]')) {
      const boxes = $$('td.pick input', table), all = $('th.pick input', table), strip = $('.picks');
      const picked = () => boxes.filter((box) => box.checked);
      const show = () => {
        const count = picked().length;
        all.checked = count === boxes.length;
        all.indeterminate = count > 0 && count < boxes.length;
        strip.hidden = !count;
        $('strong', strip).textContent = `${count} selected`;
        for (const box of boxes) box.closest('tr').classList.toggle('picked', box.checked);
      };
      all.addEventListener('change', () => { boxes.forEach((box) => { box.checked = all.checked; }); show(); });
      boxes.forEach((box) => box.addEventListener('change', show));
      $('[data-copy-picks]', strip).addEventListener('click', (event) => copy(event.currentTarget, picked().map((box) => box.value).join('\n')));
      $('[data-clear-picks]', strip).addEventListener('click', () => { boxes.forEach((box) => { box.checked = false; }); show(); all.focus(); });
      show();
    }
  }

  /* Command palette */
  function startPalette() {
    const dialog = $('#palette');
    if (!dialog) {
      // Signed out: the next person must not see what the last one opened.
      try { sessionStorage.removeItem('recent'); } catch { /* Nothing was saved. */ }
      return;
    }
    const form = $('form', dialog), input = $('input[name=indicator]', dialog), list = $('#palette-list'), status = $('#palette-status');
    if (/Mac|iPhone|iPad/.test(navigator.platform)) $$('[data-mod]').forEach((key) => { key.textContent = '⌘'; });
    const pages = $$('.side nav a').map((link) => ({ group: 'Pages', icon: $('use', link).getAttribute('href').slice(3), label: link.dataset.tip, url: link.href }));
    const actions = [...$('#palette-actions').content.children].map((node) => ({
      group: 'Actions', icon: node.dataset.icon, label: node.textContent.trim(), url: node.href, run: node.dataset.run }));
    const here = { icon: 'clock', label: document.title.split(' | ')[0], url: location.href };
    const recent = (load(sessionStorage, 'recent') || []).filter((page) => page.url !== here.url);
    try { sessionStorage.setItem('recent', JSON.stringify([...($('main .empty h1') ? [] : [here]), ...recent].slice(0, 6))); } catch { /* Not saved. */ }

    const looksLikeIndicator = (text) => /^\S+$/.test(text) && (/[^.]\.[^.]/.test(text) || /^[0-9a-f]{32,64}$/i.test(text) || (text.match(/:/g) || []).length > 1);
    let options = [], chosen = 0, asked = 0, timer;

    function choose(index, scroll) {
      chosen = (index + options.length) % options.length;
      options.forEach(({ node }, i) => node.setAttribute('aria-selected', i === chosen));
      const node = options[chosen]?.node;
      if (node) input.setAttribute('aria-activedescendant', node.id); else input.removeAttribute('aria-activedescendant');
      if (scroll) node?.scrollIntoView({ block: 'nearest' });
    }
    function draw(items) {
      list.replaceChildren();
      let group;
      options = items.map((item, i) => {
        if (item.group !== group) { group = item.group; list.append(el('h3', { textContent: group, role: 'presentation' })); }
        const node = el('div', { id: `option-${i}`, role: 'option' }, icon(item.icon), el('span', { textContent: item.label }));
        if (item.detail) node.append(el('small', { textContent: item.detail }));
        node.addEventListener('click', () => open(item));
        node.addEventListener('pointermove', () => { if (chosen !== i) choose(i); });
        list.append(node);
        return { ...item, node };
      });
      choose(0);
      status.textContent = `${options.length} result${options.length === 1 ? '' : 's'}`;
    }
    function open(item) {
      if (!item) return;
      if (item.lookup) { form.requestSubmit(); return; }
      dialog.close();
      if (item.run) switches[item.run]();
      else if (item.url) { startProgress(); location.assign(item.url); }
    }
    function update() {
      const text = input.value.trim(), low = text.toLowerCase(), mine = ++asked;
      clearTimeout(timer);
      if (!text) {
        draw([...recent.slice(0, 4).map((page) => ({ ...page, group: 'Recent' })), ...actions, ...pages]);
        return;
      }
      const words = low.split(/\s+/), fits = (item) => words.every((word) => item.label.toLowerCase().includes(word));
      const lookup = { group: 'Lookup', icon: 'search', label: `Look up ${text}`, detail: 'Enter', lookup: true };
      const first = looksLikeIndicator(text), found = [...pages, ...actions].filter(fits);
      const show = (more) => draw([...(first ? [lookup] : []), ...found, ...more, ...(first ? [] : [{ ...lookup, detail: '' }])]);
      show([]);
      if (text.length < 2) return;
      timer = setTimeout(async () => {
        try {
          const response = await fetch(`${dialog.dataset.search}?${new URLSearchParams({ q: text })}`);
          if (!response.ok || response.redirected) return;
          const { results } = await response.json();
          if (mine === asked && results.length) { const kept = chosen; show(results); if (kept && kept < found.length) choose(kept); }
        } catch { /* Pages and actions still work without a connection. */ }
      }, 180);
    }
    function start(text = '') {
      input.value = text;
      update();
      if (!dialog.open) dialog.showModal();
      input.focus();
      input.select();
    }
    window.openPalette = start;
    input.addEventListener('input', update);
    input.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown') choose(chosen + 1, true);
      else if (event.key === 'ArrowUp') choose(chosen - 1, true);
      else if (event.key === 'Enter') open(options[chosen]);
      else return;
      event.preventDefault();
    });
    document.addEventListener('keydown', (event) => {
      if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        if (dialog.open) dialog.close(); else if (!$('dialog.ask[open]')) start();
      }
    });
    $('[data-palette]').addEventListener('click', (event) => {
      if (event.ctrlKey || event.metaKey || event.shiftKey) return;
      event.preventDefault();
      start();
    });
  }

  /* Live details: fill in each part as its source answers. Finished parts are left alone. */
  async function followDetails() {
    const started = Date.now();
    let area = $('#details');
    while (area?.dataset.more && Date.now() - started < 90000) {
      await new Promise((resolve) => setTimeout(resolve, Date.now() - started < 10000 ? 1000 : 3000));
      let page;
      try {
        const response = await fetch(area.dataset.more);
        if (response.redirected || !response.ok) throw new Error('No answer');
        page = new DOMParser().parseFromString(await response.text(), 'text/html');
      } catch {
        continue;
      }
      const fresh = page.getElementById('details');
      if (!fresh) continue;
      const verdict = $('#verdict', fresh);
      verdict.remove();
      const decided = $('#d-related', fresh) && !$('#d-related', area);
      if (decided || !fresh.dataset.more) {
        // Only the parts that are new on the page move into place.
        for (const part of $$('.panel[id]', fresh)) {
          const old = $(`#${part.id}`, area);
          if (!old || old.dataset.state !== part.dataset.state) part.classList.add('arrive');
        }
        if ($('#verdict').outerHTML !== verdict.outerHTML) {
          if (decided) $('#result').classList.replace('first', 'settled');
          $('#verdict').replaceWith(verdict);
        }
        area.replaceWith(fresh);
        area = fresh;
        window.drawGraphs?.(area);
        continue;
      }
      for (const blank of $$('[data-state=pending]', area)) {
        const ready = $(`#${blank.id}`, fresh);
        if (ready && ready.dataset.state !== 'pending') { ready.classList.add('arrive'); blank.replaceWith(ready); }
      }
    }
    if (area?.dataset.more) {
      $('.live [role=status]', area).textContent = 'Some sources did not answer. Look this up again to retry.';
      for (const wait of $$('.wait', area)) { wait.textContent = 'No answer.'; wait.className = 'muted'; wait.closest('.panel').classList.add('given-up'); }
    }
  }

  /* Guide: mark the section being read. */
  function followGuide() {
    const links = $$('.toc a');
    if (!links.length) return;
    const parts = links.map((link) => $(link.hash));
    const mark = () => {
      const end = innerHeight + scrollY >= document.body.scrollHeight - 4;
      const now = end ? parts.length - 1 : Math.max(0, parts.findLastIndex((part) => part.getBoundingClientRect().top < innerHeight / 3));
      links.forEach((link, i) => { if (i === now) link.setAttribute('aria-current', 'true'); else link.removeAttribute('aria-current'); });
    };
    addEventListener('scroll', mark, { passive: true });
    mark();
  }

  startMenu();
  startPops();
  startSwitches();
  startHints();
  improveFields();
  startTables();
  startPalette();
  followGuide();
  $$('.toast').forEach(leaveLater);
  followDetails();
})();
