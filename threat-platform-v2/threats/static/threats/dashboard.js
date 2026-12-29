// Draws the dashboard from the platform's own records, and asks for fresh figures every 30 seconds.
(() => {
  const { $, $$, el, svg, icon } = window.ui;
  const VERDICTS = [
    ['malicious', 'Malicious'], ['suspicious', 'Suspicious'], ['caution', 'Caution'], ['low', 'Low risk'], ['safe', 'Safe'],
  ];
  const DETECTIONS = VERDICTS.slice(0, 2);
  const TAGS = { malicious: 'octagon', suspicious: 'warning', caution: 'diamond', low: 'info', safe: 'shield-check' };
  const SEVERITIES = { critical: 'octagon', high: 'double-up', medium: 'equal', low: 'chevron' };
  const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const EVERY = 30;
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const number = (n) => n.toLocaleString('en');
  const plural = (n, word) => `${number(n)} ${word}${n === 1 ? '' : 's'}`;
  const day = (iso) => new Date(`${iso}T00:00`).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
  const span = (column) => (column.start === column.end ? day(column.start) : `${day(column.start)} to ${day(column.end)}`);

  const box = $('#dashboard'), tip = $('#tip'), plot = $('#timeline'), sync = $('#sync');
  let data = JSON.parse($('#dashboard-data').textContent), request = 0, fetched = new Date();
  const shown = Object.fromEntries(DETECTIONS.map(([key]) => [key, true]));
  let known = new Set(data.latest.map((row) => row.id));

  // Round the top of the axis up to a number that divides into four whole steps.
  function ceiling(value) {
    if (value <= 4) return 4;
    const unit = 10 ** Math.floor(Math.log10(value));
    return [1, 1.2, 1.6, 2, 2.4, 3.2, 4, 6, 8, 10].map((n) => n * unit).find((n) => n >= value && n % 4 === 0) || Math.ceil(value / 4) * 4;
  }

  function showTip(title, rows, x, y) {
    tip.replaceChildren(el('b', { textContent: title }), ...rows.map(([label, value, key]) =>
      el('div', {}, ...(key ? [el('i', { className: `key ${key}` })] : []), label, el('strong', { textContent: number(value) }))));
    tip.hidden = false;
    const { width, height } = tip.getBoundingClientRect();
    tip.style.left = `${Math.max(8, Math.min(x + 14, innerWidth - width - 8))}px`;
    tip.style.top = `${Math.max(8, Math.min(y - height - 10, innerHeight - height - 8))}px`;
  }
  const hideTip = () => { tip.hidden = true; };
  function explain(node, title, rows) {
    node.addEventListener('pointermove', (event) => showTip(title, rows, event.clientX, event.clientY));
    node.addEventListener('pointerleave', hideTip);
    node.addEventListener('focus', () => { const r = node.getBoundingClientRect(); showTip(title, rows, r.right, r.top + Math.min(60, r.height)); });
    node.addEventListener('blur', hideTip);
  }
  const logLink = (values) => `${box.dataset.log}?${new URLSearchParams(values)}`;
  const tag = (key, label) => el('span', { className: `tag ${key}` }, icon(TAGS[key]), label);

  /* Key figures count to their new value when it changes. */
  function setFigure(node, value) {
    const before = Number(node.dataset.value ?? value);
    node.dataset.value = value;
    if (calm || before === value) { node.textContent = number(value); return; }
    const start = performance.now();
    const step = (now) => {
      if (Number(node.dataset.value) !== value) return;
      const t = Math.min(1, (now - start) / 500);
      node.textContent = number(Math.round(before + (value - before) * (1 - (1 - t) ** 3)));
      if (t < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }
  function drawFigures() {
    for (const node of $$('[data-stat]', box)) setFigure(node, data.verdicts[node.dataset.stat] ?? data[node.dataset.stat]);
    for (const node of $$('[data-change]', box)) {
      const key = node.dataset.change, before = data.previous[key], change = (data.verdicts[key] ?? data[key]) - before;
      const sign = change > 0 ? '+' : change < 0 ? '\u2212' : '';
      const words = el('b', { textContent: before ? `${sign}${Math.round(100 * Math.abs(change) / before)}%` : `${sign}${number(Math.abs(change))}` });
      if (key !== 'total' && change) words.className = change > 0 ? 'up-bad' : 'down-good';
      node.replaceChildren(words, ` vs previous ${data.days} days`);
    }
    const share = data.total ? 100 * data.verdicts.suspicious / data.total : 0;
    $('[data-share]', box).textContent = data.total ? `${share.toFixed(share && share < 10 ? 1 : 0)}% of all lookups` : 'No lookups in this period';
    const oldest = data.pending[0]?.waiting;
    $('[data-oldest]', box).textContent = data.pending_reports ? `Oldest has waited ${oldest ? plural(oldest, 'day') : 'less than a day'}` : 'Nothing is waiting';
    for (const node of $$('[data-spark]', box)) {
      const values = data.columns.map((c) => (node.dataset.spark === 'total' ? VERDICTS.reduce((sum, [key]) => sum + c[key], 0) : c[node.dataset.spark]));
      const max = Math.max(1, ...values), points = values.map((v, i) => `${100 * i / (values.length - 1)} ${34 - 28 * v / max}`).join('L');
      node.replaceChildren(svg('svg', { viewBox: '0 0 100 38', preserveAspectRatio: 'none', 'aria-hidden': 'true' },
        svg('path', { class: 'area', d: `M0 38L${points}L100 38Z` }), svg('path', { class: 'line', 'vector-effect': 'non-scaling-stroke', d: `M${points}` })));
    }
  }

  function drawTimeline(enter) {
    const width = plot.clientWidth, height = plot.clientHeight, scale = parseFloat(getComputedStyle(document.documentElement).fontSize) / 16;
    const left = 34 * scale, bottom = 26 * scale, top = 10, bars = 30 * scale;
    if (!width) return;
    const columns = data.columns, inner = height - top - bottom;
    const active = DETECTIONS.filter(([key]) => shown[key]);
    const max = ceiling(Math.max(...columns.map((c) => active.reduce((sum, [key]) => sum + c[key], 0))));
    const step = (width - left) / columns.length, bar = Math.min(bars, step * 0.62);
    const chart = svg('svg', { width, height, role: 'group', 'aria-label': 'Detections over time. The figures are also in the table below.' });
    if (enter === true) chart.classList.add('enter');
    for (let i = 0; i <= 4; i++) {
      const y = top + inner - inner * i / 4;
      const text = svg('text', { x: left - 8, y: y + 4, 'text-anchor': 'end' });
      text.textContent = number(max * i / 4);
      chart.append(svg('line', { x1: left, x2: width, y1: y, y2: y, class: i ? 'grid' : 'axis' }), text);
    }
    const every = Math.ceil(58 * scale / step);
    columns.forEach((column, i) => {
      const x = left + step * i + (step - bar) / 2;
      const link = svg('a', { href: logLink({ start: column.start, end: column.end }), class: 'column',
        'aria-label': `${span(column)}: ${VERDICTS.map(([k, l]) => `${column[k]} ${l.toLowerCase()}`).join(', ')}` });
      link.append(svg('rect', { x: left + step * i, y: top, width: step, height: inner, class: 'hit' }));
      let y = top + inner;
      const parts = active.filter(([key]) => column[key]);
      parts.forEach(([key], n) => {
        const size = inner * column[key] / max, r = n === parts.length - 1 ? Math.min(3, size, bar / 2) : 0;
        // A 2px gap below every part but the first keeps neighbours apart.
        const from = y - (n ? 2 : 0), t = Math.min(from - 1, y - size);
        const part = svg('path', { class: `fill ${key}`, d: `M${x} ${from}V${t + r}Q${x} ${t} ${x + r} ${t}H${x + bar - r}Q${x + bar} ${t} ${x + bar} ${t + r}V${from}Z` });
        part.style.animationDelay = `${Math.min(300, i * 12)}ms`;
        part.style.setProperty('--floor', `${top + inner}px`);
        link.append(part);
        y -= size;
      });
      explain(link, span(column), VERDICTS.map(([key, label]) => [label, column[key], key]));
      chart.append(link);
      if (i % every === 0 && left + step * i + step / 2 < width - 20) {
        const text = svg('text', { x: left + step * i + step / 2, y: height - 6, 'text-anchor': 'middle' });
        text.textContent = day(column.start);
        chart.append(text);
      }
    });
    plot.replaceChildren(chart);
  }

  function drawBars(id, rows, link, colour = () => '') {
    const all = Math.max(1, rows.reduce((sum, r) => sum + r.count, 0)), area = document.getElementById(id);
    const old = Object.fromEntries($$('a[data-key]', area).map((node) => [node.dataset.key, $('.bar-fill', node).style.width]));
    const nodes = rows.map((row) => {
      const key = colour(row), fill = el('span', { className: `bar-fill ${key}` });
      fill.style.width = old[row.key] || (calm ? '' : '0%');
      requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = `${100 * row.count / all}%`; }));
      const name = el('span', {}, row.label);
      if (key) name.prepend(el('i', { className: `key ${key}` }));
      return el('a', { href: link(row), 'data-key': row.key }, name,
        el('span', {}, el('b', { textContent: number(row.count) }), ` (${Math.round(100 * row.count / all)}%)`), el('span', { className: 'track' }, fill));
    });
    area.replaceChildren(...(nodes.length ? nodes : [el('p', { className: 'muted', textContent: 'No detections in this period.' })]));
  }

  /* When lookups happen: one square for each hour of the week. */
  function drawHours() {
    const size = 24, high = 22, left = 34, top = 18, cells = data.hours;
    const max = Math.max(1, ...cells.flat().map(([lookups]) => lookups));
    const chart = svg('svg', { viewBox: `0 0 ${left + 24 * size} ${top + 7 * high}`, role: 'group', 'aria-label': 'Lookups by weekday and hour' });
    for (let hour = 0; hour < 24; hour += 3) {
      const text = svg('text', { x: left + hour * size, y: 11 });
      text.textContent = `${String(hour).padStart(2, '0')}:00`;
      chart.append(text);
    }
    cells.forEach((row, d) => {
      const text = svg('text', { x: 0, y: top + d * high + 14 });
      text.textContent = DAYS[d];
      chart.append(text);
      row.forEach(([lookups, detections], hour) => {
        const cell = svg('rect', { x: left + hour * size, y: top + d * high, width: size - 2, height: high - 2, rx: 3, class: `cell h${lookups ? Math.ceil(4 * lookups / max) : 0}` });
        if (lookups) {
          const title = `${DAYS[d]}, ${String(hour).padStart(2, '0')}:00 to ${String(hour).padStart(2, '0')}:59`;
          cell.setAttribute('tabindex', '0');
          cell.setAttribute('role', 'img');
          cell.setAttribute('aria-label', `${title}: ${plural(lookups, 'lookup')}, ${plural(detections, 'detection')}`);
          explain(cell, title, [['Lookups', lookups], ['Detections', detections]]);
        }
        chart.append(cell);
      });
    });
    $('#hours').replaceChildren(chart);
    $('#hours-most').textContent = data.total ? `Busiest hour: ${plural(max, 'lookup')}` : 'No lookups in this period';
  }

  const cell = (label, content, className = '') => el('td', { 'data-label': label, className }, content);
  const score = (row, verdict) => el('span', { className: `meter ${verdict}` }, el('b', { textContent: row.score ?? '' }),
    svg('svg', { viewBox: '0 0 100 4', preserveAspectRatio: 'none', 'aria-hidden': 'true' }, svg('rect', { class: 'rail', width: 100, height: 4 }), svg('rect', { width: row.score ?? 0, height: 4 })));
  const nothing = (columns, text) => el('tr', {}, el('td', { colSpan: columns, className: 'muted', textContent: text }));

  function drawTables() {
    $('#latest').replaceChildren(...(data.latest.length ? data.latest.map((r) => {
      const row = el('tr', { 'data-open': '', className: known.has(r.id) ? '' : 'fresh' },
        el('td', { className: 'value' }, el('a', { className: 'mono', href: `${box.dataset.log}${r.id}/`, 'data-drawer': '', title: r.indicator, textContent: r.indicator })),
        cell('Type', r.type), cell('Score', score(r, 'malicious'), 'number'), cell('Source', r.source), cell('User', r.employee), cell('Time', r.date, 'date'));
      return row;
    }) : [nothing(6, 'No malicious detections in this period.')]));
    known = new Set([...known, ...data.latest.map((row) => row.id)]);
    $('#top').replaceChildren(...(data.top.length ? data.top.map((r) => el('tr', { 'data-open': '' },
      el('td', { className: 'value' }, el('a', { className: 'mono', href: logLink({ q: r.indicator, ...period() }), title: r.indicator, textContent: r.indicator })),
      cell('Verdict', tag(r.verdict, VERDICTS.find(([key]) => key === r.verdict)[1])),
      cell('Lookups', number(r.count), 'number'), cell('Users', number(r.people), 'number')))
      : [nothing(4, 'No threats were looked up in this period.')]));
    $('#pending').replaceChildren(...(data.pending.length ? data.pending.map((r) => el('li', {},
      el('div', {}, el('a', { href: `${box.dataset.report}${r.id}/`, textContent: r.title }),
        el('span', { textContent: `${r.reference}, ${r.waiting ? `waiting ${plural(r.waiting, 'day')}` : 'new today'}` })),
      el('span', { className: `severity ${r.severity}` }, icon(SEVERITIES[r.severity]), r.label)))
      : [el('li', { className: 'muted', textContent: 'No reports are waiting for review.' })]));
    $('#timeline-table').replaceChildren(el('table', {}, el('thead', {}, el('tr', {}, el('th', { scope: 'col', textContent: 'Date' }), ...VERDICTS.map(([, label]) => el('th', { scope: 'col', textContent: label })))),
      el('tbody', {}, ...data.columns.map((c) => el('tr', {}, el('td', { textContent: span(c) }), ...VERDICTS.map(([key]) => el('td', { textContent: c[key] })))))));
  }
  const period = () => ({ start: data.columns[0].start, end: data.columns.at(-1).end });

  function draw(enter) {
    drawFigures();
    drawTimeline(enter);
    drawBars('verdicts', VERDICTS.map(([key, label]) => ({ key, label, count: data.verdicts[key] })), (r) => logLink({ verdict: r.key, ...period() }), (r) => r.key);
    drawBars('types', data.types, (r) => logLink({ kind: r.key, ...period() }));
    drawBars('sources', data.sources, (r) => logLink({ source: r.key, verdict: 'malicious', ...period() }));
    drawBars('severities', data.severities, (r) => `${box.dataset.report}?severity=${r.key}`, (r) => r.key);
    drawHours();
    drawTables();
    for (const button of $$('[data-days]')) button.setAttribute('aria-pressed', Number(button.dataset.days) === data.days);
  }

  /* Say plainly when the figures were read, and when the server can't be reached. */
  function showSync(ok) {
    const time = fetched.toLocaleTimeString('en-GB');
    $('span', sync).textContent = ok ? `Updated ${time}, every ${EVERY} seconds` : `No connection. Showing figures from ${time}`;
    $('.light', sync).className = `light ${ok ? 'good' : 'bad'}`;
    if (ok) { sync.classList.remove('beat'); void sync.offsetWidth; sync.classList.add('beat'); }
  }

  async function load(days, quiet) {
    const mine = ++request;
    if (!quiet) box.classList.add('loading');
    try {
      const response = await fetch(`${box.dataset.url}?days=${days}`);
      if (!response.ok || response.redirected) throw new Error('refused');
      const fresh = await response.json();
      if (mine !== request) return;
      const changed = JSON.stringify(fresh) !== JSON.stringify(data);
      data = fresh;
      fetched = new Date();
      // Redrawing would drop the keyboard focus inside a chart.
      if (!quiet || (changed && !box.contains(document.activeElement))) draw(!quiet);
      showSync(true);
    } catch {
      if (mine === request) showSync(false);
    }
    if (mine === request) box.classList.remove('loading');
  }

  for (const button of $$('[data-days]')) button.addEventListener('click', () => load(button.dataset.days));
  for (const button of $$('[data-series]')) {
    button.addEventListener('click', () => {
      const key = button.dataset.series;
      shown[key] = !shown[key];
      button.setAttribute('aria-pressed', shown[key]);
      drawTimeline();
    });
  }
  draw(true);
  showSync(true);
  let width = plot.clientWidth;
  new ResizeObserver(() => { if (plot.clientWidth !== width) { width = plot.clientWidth; drawTimeline(); } }).observe(plot);
  setInterval(() => { if (!document.hidden) load(data.days, true); }, EVERY * 1000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden && Date.now() - fetched > EVERY * 1000) load(data.days, true); });
})();
