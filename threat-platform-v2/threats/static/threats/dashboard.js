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
  /* Moves from one set of figures to another. Used when a filter or a real change alters what is shown. */
  const SOFT = (t) => 1 - (1 - t) ** 3;
  function tween(owner, time, paint) {
    cancelAnimationFrame(owner.frame);
    if (calm || !time) { paint(1); return; }
    const start = performance.now();
    const step = (now) => {
      const t = Math.min(1, Math.max(0, (now - start) / time));
      paint(SOFT(t));
      if (t < 1) owner.frame = requestAnimationFrame(step);
    };
    paint(0);
    owner.frame = requestAnimationFrame(step);
  }
  const mix = (from, to, t) => from + (to - from) * t;

  /* A chart is one stop for the Tab key. The arrow keys move between its marks. */
  function rove(nodes, across = nodes.length) {
    nodes.forEach((node, i) => {
      node.setAttribute('tabindex', i ? '-1' : '0');
      node.addEventListener('keydown', (event) => {
        const to = { ArrowRight: i + 1, ArrowLeft: i - 1, ArrowDown: i + across, ArrowUp: i - across, Home: 0, End: nodes.length - 1 }[event.key];
        if (to === undefined) return;
        event.preventDefault();
        if (!nodes[to]) return;
        node.setAttribute('tabindex', '-1');
        nodes[to].setAttribute('tabindex', '0');
        nodes[to].focus();
      });
    });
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

  /* Both time charts share one frame: the lines, the scale, the dates and one link for each day or week. */
  function frame(area, label, kinds) {
    const room = getComputedStyle(area), width = area.clientWidth - parseFloat(room.paddingLeft) - parseFloat(room.paddingRight), height = area.clientHeight - parseFloat(room.paddingTop) - parseFloat(room.paddingBottom), scale = parseFloat(getComputedStyle(document.documentElement).fontSize) / 16;
    if (width <= 0) return null;
    const left = 36 * scale, bottom = 26 * scale, top = 10, inner = height - top - bottom, columns = data.columns, step = (width - left) / columns.length;
    const chart = svg('svg', { width, height, role: 'group', 'aria-label': label }), marks = svg('g', {}), scaleText = [];
    for (let i = 0; i <= 4; i++) {
      const y = top + inner - inner * i / 4, text = svg('text', { x: left - 8, y: y + 4, 'text-anchor': 'end' });
      scaleText.push(text);
      chart.append(svg('line', { x1: left, x2: width, y1: y, y2: y, class: i ? 'grid' : 'axis' }), text);
    }
    chart.append(marks);
    const every = Math.ceil(58 * scale / step);
    const links = columns.map((column, i) => {
      const link = svg('a', { href: logLink({ start: column.start, end: column.end }), class: 'column',
        'aria-label': `${span(column)}: ${kinds.map(([key, name]) => `${sum(column, key)} ${name.toLowerCase()}`).join(', ')}` });
      link.append(svg('rect', { x: left + step * i, y: top, width: step, height: inner, class: 'hit' }));
      explain(link, span(column), kinds.map(([key, name]) => [name, sum(column, key), key]));
      if (i % every === 0 && left + step * i + step / 2 < width - 20) {
        const text = svg('text', { x: left + step * i + step / 2, y: height - 6, 'text-anchor': 'middle' });
        text.textContent = day(column.start);
        chart.append(text);
      }
      return link;
    });
    rove(links);
    chart.append(...links);
    area.replaceChildren(chart);
    return { chart, marks, links, left, top, inner, step, scale, setScale: (max) => scaleText.forEach((text, i) => { text.textContent = number(Math.round(max * i / 4)); }) };
  }
  const sum = (column, key) => (key === 'total' ? VERDICTS.reduce((all, [verdict]) => all + column[verdict], 0) : column[key]);
  const same = (before, after) => (before?.length === after.length ? before : after);

  /* All lookups, as an area. */
  const activity = $('#activity'), before = {};
  function drawActivity(enter) {
    const f = frame(activity, 'Lookups over time. The figures are also in the table under the next chart.', [['total', 'Lookups'], ...DETECTIONS]);
    if (!f) return;
    const values = data.columns.map((c) => sum(c, 'total')), max = ceiling(Math.max(...values));
    const from = same(before.activity, values), fromMax = from === values ? max : before.activityMax;
    before.activity = values; before.activityMax = max;
    const fade = svg('linearGradient', { id: 'ember-fade', x1: 0, x2: 0, y1: 0, y2: 1 }, svg('stop', { offset: 0, class: 'fade-top' }), svg('stop', { offset: 1, class: 'fade-end' }));
    const area = svg('path', { class: 'area' }), line = svg('path', { class: 'line' }), guide = svg('line', { class: 'guide', y1: f.top, y2: f.top + f.inner }), dot = svg('circle', { class: 'dot', r: 4.5 * f.scale });
    f.marks.append(svg('defs', {}, fade), area, line, guide, dot);
    f.chart.classList.add('activity');
    if (enter === true) f.chart.classList.add('enter');
    f.setScale(max);
    const x = (i) => f.left + f.step * (i + 0.5), y = (value, top) => f.top + f.inner - f.inner * value / top;
    tween(activity, from === values ? 0 : 450, (t) => {
      const top = mix(fromMax, max, t), points = values.map((v, i) => `${x(i)} ${y(mix(from[i], v, t), top)}`).join('L');
      line.setAttribute('d', `M${points}`);
      area.setAttribute('d', `M${x(0)} ${f.top + f.inner}L${points}L${x(values.length - 1)} ${f.top + f.inner}Z`);
    });
    f.links.forEach((link, i) => {
      const on = () => {
        guide.setAttribute('x1', x(i)); guide.setAttribute('x2', x(i));
        dot.setAttribute('cx', x(i)); dot.setAttribute('cy', y(values[i], max));
        f.chart.classList.add('pointing');
      };
      const off = () => f.chart.classList.remove('pointing');
      link.addEventListener('pointerenter', on); link.addEventListener('focus', on);
      link.addEventListener('pointerleave', off); link.addEventListener('blur', off);
    });
  }

  /* Malicious and suspicious lookups, stacked. Switching one off lets the other fall into place. */
  function drawTimeline(enter) {
    const f = frame(plot, 'Detections over time. The figures are also in the table below.', VERDICTS);
    if (!f) return;
    const bar = Math.min(30 * f.scale, f.step * 0.62), columns = data.columns;
    const values = columns.flatMap((c) => DETECTIONS.map(([key]) => (shown[key] ? c[key] : 0)));
    const max = ceiling(Math.max(...columns.map((c) => DETECTIONS.reduce((all, [key]) => all + (shown[key] ? c[key] : 0), 0))));
    const from = same(before.timeline, values), fromMax = from === values ? max : before.timelineMax;
    before.timeline = values; before.timelineMax = max;
    if (enter === true) f.chart.classList.add('enter');
    f.setScale(max);
    const floor = f.top + f.inner;
    const parts = columns.map((column, i) => DETECTIONS.map(([key]) => {
      const part = svg('path', { class: `fill ${key}` });
      part.style.animationDelay = `${Math.min(300, i * 12)}ms`;
      part.style.setProperty('--floor', `${floor}px`);
      f.marks.append(part);
      return part;
    }));
    tween(plot, from === values ? 0 : 450, (t) => {
      const top = mix(fromMax, max, t);
      columns.forEach((column, i) => {
        const x = f.left + f.step * i + (f.step - bar) / 2, now = DETECTIONS.map((_, n) => mix(from[i * 2 + n], values[i * 2 + n], t));
        const last = now[1] > 0.01 ? 1 : 0;
        let y = floor;
        now.forEach((value, n) => {
          if (value <= 0.01) { parts[i][n].setAttribute('d', ''); return; }
          const size = f.inner * value / top, round = n === last ? Math.min(3, size, bar / 2) : 0;
          // A 2px gap between the two parts keeps them apart.
          const base = y - (y < floor ? 2 : 0), head = Math.min(base - 1, y - size);
          parts[i][n].setAttribute('d', `M${x} ${base}V${head + round}Q${x} ${head} ${x + round} ${head}H${x + bar - round}Q${x + bar} ${head} ${x + bar} ${head + round}V${base}Z`);
          y -= size;
        });
      });
    });
  }

  function drawBars(id, rows, link, colour = () => '', keyed = true) {
    const all = Math.max(1, rows.reduce((sum, r) => sum + r.count, 0)), area = document.getElementById(id);
    const old = Object.fromEntries($$('a[data-key]', area).map((node) => [node.dataset.key, $('.bar-fill', node).style.width]));
    const nodes = rows.map((row) => {
      const key = colour(row), fill = el('span', { className: `bar-fill ${key}` });
      fill.style.width = old[row.key] || (calm ? '' : '0%');
      requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = `${100 * row.count / all}%`; }));
      const name = el('span', {}, row.label);
      if (key && keyed) name.prepend(el('i', { className: `key ${key}` }));
      return el('a', { href: link(row), 'data-key': row.key }, name,
        el('span', {}, el('b', { textContent: number(row.count) }), ` (${Math.round(100 * row.count / all)}%)`), el('span', { className: 'track' }, fill));
    });
    area.replaceChildren(...(nodes.length ? nodes : [el('p', { className: 'muted', textContent: 'No detections in this period.' })]));
  }

  /* When lookups happen: one square for each hour of the week. */
  function drawHours() {
    const size = 24, high = 29, left = 34, top = 18, cells = data.hours;
    const max = Math.max(1, ...cells.flat().map(([lookups]) => lookups));
    const chart = svg('svg', { viewBox: `0 0 ${left + 24 * size} ${top + 7 * high}`, role: 'group', 'aria-label': 'Lookups by weekday and hour' });
    for (let hour = 0; hour < 24; hour += 3) {
      const text = svg('text', { x: left + hour * size, y: 11 });
      text.textContent = `${String(hour).padStart(2, '0')}:00`;
      chart.append(text);
    }
    const marked = [];
    cells.forEach((row, d) => {
      const text = svg('text', { x: 0, y: top + d * high + 18 });
      text.textContent = DAYS[d];
      chart.append(text);
      row.forEach(([lookups, detections], hour) => {
        const cell = svg('rect', { x: left + hour * size, y: top + d * high, width: size - 2, height: high - 2, rx: 3, class: `cell h${lookups ? Math.ceil(4 * lookups / max) : 0}` });
        if (lookups) {
          const title = `${DAYS[d]}, ${String(hour).padStart(2, '0')}:00 to ${String(hour).padStart(2, '0')}:59`;
          marked.push(cell);
          cell.setAttribute('role', 'img');
          cell.setAttribute('aria-label', `${title}: ${plural(lookups, 'lookup')}, ${plural(detections, 'detection')}`);
          explain(cell, title, [['Lookups', lookups], ['Detections', detections]]);
        }
        chart.append(cell);
      });
    });
    rove(marked);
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
    drawActivity(enter);
    drawTimeline(enter);
    drawBars('verdicts', VERDICTS.map(([key, label]) => ({ key, label, count: data.verdicts[key] })), (r) => logLink({ verdict: r.key, ...period() }), (r) => r.key);
    drawBars('types', data.types, (r) => logLink({ kind: r.key, ...period() }));
    drawBars('sources', data.sources, (r) => logLink({ source: r.key, verdict: 'malicious', ...period() }), () => 'malicious', false);
    drawBars('severities', data.severities, (r) => `${box.dataset.report}?severity=${r.key}`, (r) => r.key);
    drawHours();
    drawTables();
    for (const button of $$('[data-days]')) button.setAttribute('aria-pressed', Number(button.dataset.days) === data.days);
    window.ui.slide($('.ranges'));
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
  document.fonts?.ready.then(() => window.ui.slide($('.ranges')));
  new ResizeObserver(() => { if (plot.clientWidth !== width) { width = plot.clientWidth; drawActivity(); drawTimeline(); } }).observe(plot);
  setInterval(() => { if (!document.hidden) load(data.days, true); }, EVERY * 1000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden && Date.now() - fetched > EVERY * 1000) load(data.days, true); });
})();
