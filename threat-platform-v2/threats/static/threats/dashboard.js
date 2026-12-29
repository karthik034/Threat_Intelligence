(() => {
  const VERDICTS = [
    ['malicious', 'Malicious'], ['suspicious', 'Suspicious'], ['unverified', 'Unverified'], ['safe', 'Safe'],
  ];
  const SVG = 'http://www.w3.org/2000/svg';
  let timer;

  function el(name, props = {}, ...children) {
    const node = document.createElement(name);
    for (const [key, value] of Object.entries(props)) {
      if (key in node) node[key] = value; else node.setAttribute(key, value);
    }
    node.append(...children);
    return node;
  }
  function svg(name, attributes) {
    const node = document.createElementNS(SVG, name);
    for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
    return node;
  }
  const day = (iso) => new Date(iso + 'T00:00').toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
  const span = (column) => column.start === column.end ? day(column.start) : `${day(column.start)} to ${day(column.end)}`;

  // Round the top of the axis up to a number that divides into four whole steps.
  function ceiling(value) {
    if (value <= 4) return 4;
    const unit = 10 ** Math.floor(Math.log10(value));
    return [1, 2, 4, 6, 8, 10].map((n) => n * unit).find((n) => n >= value && n % 4 === 0) || Math.ceil(value / 4) * 4;
  }

  function startDashboard() {
    clearInterval(timer);
    const box = document.getElementById('dashboard');
    if (!box) return;
    const tip = document.getElementById('tip');
    const plot = document.getElementById('timeline');
    let data = JSON.parse(document.getElementById('dashboard-data').textContent);
    let request = 0;

    function showTip(column, x, y) {
      tip.replaceChildren(el('b', { textContent: span(column) }), ...VERDICTS.map(([key, label]) =>
        el('div', {}, el('i', { className: 'key ' + key }), el('strong', { textContent: column[key] }), ' ' + label)));
      tip.hidden = false;
      const { width, height } = tip.getBoundingClientRect();
      tip.style.left = Math.max(8, Math.min(x + 14, innerWidth - width - 8)) + 'px';
      tip.style.top = Math.max(8, Math.min(y - height - 10, innerHeight - height - 8)) + 'px';
    }
    const hideTip = () => { tip.hidden = true; };
    const logLink = (values) => box.dataset.log + '?' + new URLSearchParams(values);

    function drawTimeline() {
      const width = plot.clientWidth, height = 250, left = 36, bottom = 26, top = 10;
      if (!width) return;
      const columns = data.columns, inner = height - top - bottom;
      const totals = columns.map((c) => VERDICTS.reduce((sum, [key]) => sum + c[key], 0));
      const max = ceiling(Math.max(...totals));
      const step = (width - left) / columns.length, bar = Math.min(24, step * 0.7);
      const chart = svg('svg', { width, height, role: 'group', 'aria-label': 'Checks by result over time' });
      for (let i = 0; i <= 4; i++) {
        const y = top + inner - inner * i / 4;
        chart.append(svg('line', { x1: left, x2: width, y1: y, y2: y, class: i ? 'grid' : 'axis' }));
        const text = svg('text', { x: left - 8, y: y + 4, 'text-anchor': 'end' });
        text.textContent = max * i / 4;
        chart.append(text);
      }
      const every = Math.ceil(56 / step);
      columns.forEach((column, i) => {
        const x = left + step * i + (step - bar) / 2;
        const link = svg('a', { href: logLink({ start: column.start, end: column.end }), class: 'column' });
        link.setAttribute('aria-label', `${span(column)}: ` + VERDICTS.map(([k, l]) => `${column[k]} ${l.toLowerCase()}`).join(', '));
        link.append(svg('rect', { x: left + step * i, y: top, width: step, height: inner, class: 'hit' }));
        let y = top + inner;
        const shown = VERDICTS.filter(([key]) => column[key]);
        shown.forEach(([key], n) => {
          const size = inner * column[key] / max, r = n === shown.length - 1 ? Math.min(4, size, bar / 2) : 0;
          // A 2px gap below every part but the first keeps neighbours apart.
          const from = y - (n ? 2 : 0), t = Math.min(from - 1, y - size);
          link.append(svg('path', {
            class: 'fill ' + key,
            d: `M${x} ${from}V${t + r}Q${x} ${t} ${x + r} ${t}H${x + bar - r}Q${x + bar} ${t} ${x + bar} ${t + r}V${from}Z`,
          }));
          y -= size;
        });
        link.addEventListener('pointermove', (e) => showTip(column, e.clientX, e.clientY));
        link.addEventListener('pointerleave', hideTip);
        link.addEventListener('focus', () => { const r = link.getBoundingClientRect(); showTip(column, r.right, r.top + 60); });
        link.addEventListener('blur', hideTip);
        chart.append(link);
        if (i % every === 0 && left + step * i + step / 2 < width - 20) {
          const text = svg('text', { x: left + step * i + step / 2, y: height - 6, 'text-anchor': 'middle' });
          text.textContent = day(column.start);
          chart.append(text);
        }
      });
      plot.replaceChildren(chart);
    }

    function drawBars(id, rows, filter, empty) {
      const max = Math.max(1, ...rows.map((r) => r.count));
      const nodes = rows.map((row) => {
        const fill = el('span', { className: 'bar-fill' });
        fill.style.width = 100 * row.count / max + '%';
        return el('a', { href: logLink(filter(row)) }, el('span', { textContent: row.label }), el('span', { className: 'track' }, fill), el('strong', { textContent: row.count }));
      });
      document.getElementById(id).replaceChildren(...(nodes.length ? nodes : [el('p', { textContent: empty })]));
    }

    function list(id, rows, empty) {
      document.getElementById(id).replaceChildren(...(rows.length ? rows.map((parts) => el('li', {}, ...parts)) : [el('li', { className: 'help', textContent: empty })]));
    }

    function draw() {
      for (const node of box.querySelectorAll('[data-stat]')) {
        node.textContent = data.verdicts[node.dataset.stat] ?? data[node.dataset.stat];
      }
      const period = { start: data.columns[0].start, end: data.columns.at(-1).end };
      document.getElementById('legend').replaceChildren(...VERDICTS.map(([key, label]) => el('li', {},
        el('a', { href: logLink({ verdict: key, ...period }) }, el('i', { className: 'key ' + key }), label + ' ', el('strong', { textContent: data.verdicts[key] })))));
      drawTimeline();
      const table = el('table', {}, el('thead', {}, el('tr', {}, el('th', { textContent: 'Date' }), ...VERDICTS.map(([, label]) => el('th', { textContent: label })))),
        el('tbody', {}, ...data.columns.map((c) => el('tr', {}, el('td', { textContent: span(c) }), ...VERDICTS.map(([key]) => el('td', { textContent: c[key] }))))));
      document.getElementById('timeline-table').replaceChildren(table);
      drawBars('types', data.types, (r) => ({ kind: r.key, ...period }), '');
      drawBars('sources', data.sources, (r) => ({ source: r.key, verdict: 'malicious', ...period }), 'Nothing malicious in this period.');
      list('latest', data.latest.map((r) => [
        el('div', {}, el('strong', { textContent: r.indicator }), el('span', { textContent: `${r.source}, checked by ${r.employee}` })),
        el('small', { className: 'date', textContent: r.date })]), 'Nothing malicious in this period.');
      list('pending', data.pending.map((r) => [
        el('a', { href: `${box.dataset.report}${r.id}/`, textContent: r.title }),
        el('span', { className: 'severity ' + r.severity, textContent: r.label })]), 'You are up to date.');
      for (const node of box.querySelectorAll('[data-change]')) {
        const key = node.dataset.change, before = data.previous[key], change = (data.verdicts[key] ?? data[key]) - before;
        node.textContent = !change ? `Same as the ${data.days} days before` : `${Math.abs(change)} ${change > 0 ? 'more' : 'fewer'} than the ${data.days} days before`;
      }
      for (const button of document.querySelectorAll('[data-days]')) button.setAttribute('aria-pressed', Number(button.dataset.days) === data.days);
    }

    async function load(days, quiet) {
      const mine = ++request;
      if (!quiet) box.classList.add('loading');
      try {
        const response = await fetch(`${box.dataset.url}?days=${days}`);
        if (!response.ok || response.redirected) throw new Error('refused');
        const fresh = await response.json();
        if (mine !== request) return;
        data = fresh;
        // Redrawing would drop the keyboard focus inside the chart.
        if (!quiet || !box.contains(document.activeElement)) draw();
      } catch { /* Keep showing the last figures. */ }
      if (mine === request) box.classList.remove('loading');
    }

    for (const button of document.querySelectorAll('[data-days]')) button.addEventListener('click', () => load(button.dataset.days));
    draw();
    new ResizeObserver(drawTimeline).observe(plot);
    timer = setInterval(() => { if (!document.hidden) load(data.days, true); }, 30000);
  }
  window.startDashboard = startDashboard;
  startDashboard();
})();
