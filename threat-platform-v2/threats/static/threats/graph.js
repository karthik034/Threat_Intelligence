// Draws how an indicator is connected to addresses, threat records and the rest of its campaign.
(() => {
  const { $$, svg } = window.ui;
  const TYPES = { domain: 'globe', ip: 'server', url: 'link', hash: 'hash' };
  const COLUMNS = [['centre', 'Indicator'], ['network', 'Infrastructure'], ['threats', 'Threat records'], ['campaign', 'Same campaign']];
  const ROW = 44, HEIGHT = 34, TOP = 34;

  function draw(area) {
    const data = JSON.parse(document.getElementById(area.dataset.graph).textContent);
    const columns = COLUMNS.map(([key, title]) => ({ title, nodes: data.nodes.filter((node) => node.column === key) })).filter((column) => column.nodes.length);
    // Drawn at the width of the page, so its text has the same size as the text around it.
    const space = getComputedStyle(area), room = area.clientWidth - parseFloat(space.paddingLeft) - parseFloat(space.paddingRight);
    const scale = parseFloat(getComputedStyle(document.documentElement).fontSize) / 16;
    const tree = room > 0 && room < 620, wide = room > 0 ? Math.min(1400, room / scale) : 1080;
    const gap = Math.min(70, wide * 0.07), width = tree ? wide - 22 * (columns.length - 1) : Math.min(320, (wide - gap * (columns.length - 1)) / columns.length);
    const total = tree ? wide : columns.length * width + gap * (columns.length - 1);
    const height = tree ? columns.length * TOP + data.nodes.length * ROW : TOP + Math.max(...columns.map((column) => column.nodes.length)) * ROW;
    const chart = svg('svg', { class: 'map', viewBox: `0 0 ${total} ${height}`, role: 'group', 'aria-label': 'How this indicator is connected. The same records are listed under Related threats.' });
    chart.style.maxWidth = `${total * scale}px`;
    const wires = svg('g'), marks = svg('g'), places = {};
    chart.append(wires, marks);
    let above = 0;
    columns.forEach((column, c) => {
      // On a phone the columns stand below each other, each one step further in.
      const x = c * (tree ? 22 : width + gap), start = tree ? above + TOP : TOP + (height - TOP - column.nodes.length * ROW) / 2;
      const title = svg('text', { x, y: above + 18, class: 'title' });
      if (tree) above += TOP + column.nodes.length * ROW;
      title.textContent = column.title;
      marks.append(title);
      column.nodes.forEach((node, i) => {
        const y = start + i * ROW + (ROW - HEIGHT) / 2, letters = Math.floor((width - 44) / 7.4);
        const link = node.url || (node.look && `${area.dataset.check}?${new URLSearchParams({ indicator: node.look })}`);
        const box = svg(link ? 'a' : 'g', { class: `node${node.id === 'centre' ? ' centre' : ''}${node.detail ? ' plain' : ''}` });
        if (link) box.setAttribute('href', link);
        const tip = svg('title');
        tip.textContent = node.detail ? `${node.label} (${node.detail})` : node.label;
        const text = svg('text', { x: x + 36, y: y + HEIGHT / 2 + 4 });
        text.textContent = node.label.length > letters ? `${node.label.slice(0, letters - 1)}…` : node.label;
        box.append(tip, svg('rect', { x: x + 0.75, y, width: width - 1.5, height: HEIGHT, rx: 7 }),
          svg('use', { href: `#i-${TYPES[node.icon] || node.icon}`, x: x + 11, y: y + HEIGHT / 2 - 8, width: 16, height: 16 }), text);
        if (node.look) {
          // Ask first: looking something up is visible to everyone.
          box.addEventListener('click', (event) => {
            if (event.ctrlKey || event.metaKey || event.shiftKey) return;
            event.preventDefault();
            area.closest('dialog')?.close();
            window.openPalette(node.look);
          });
        }
        places[node.id] = { x, y: y + HEIGHT / 2, box, wires: [] };
        marks.append(box);
      });
    });
    for (const [from, to] of data.lines) {
      const a = places[from], b = places[to];
      if (!a || !b) continue;
      const start = a.x + width, middle = (start + b.x) / 2;
      const wire = svg('path', { class: 'wire', pathLength: 1, d: tree
        ? `M${a.x + 10} ${a.y + HEIGHT / 2}V${b.y - 8}Q${a.x + 10} ${b.y} ${a.x + 18} ${b.y}H${b.x}`
        : `M${start} ${a.y}C${middle} ${a.y} ${middle} ${b.y} ${b.x} ${b.y}` });
      wires.append(wire);
      a.wires.push([wire, b]);
      b.wires.push([wire, a]);
    }
    for (const place of Object.values(places)) {
      const trace = (on) => {
        area.classList.toggle('tracing', on);
        place.box.classList.toggle('on', on);
        for (const [wire, other] of place.wires) { wire.classList.toggle('on', on); other.box.classList.toggle('on', on); }
      };
      place.box.addEventListener('pointerenter', () => trace(true));
      place.box.addEventListener('pointerleave', () => trace(false));
      place.box.addEventListener('focus', () => trace(true));
      place.box.addEventListener('blur', () => trace(false));
    }
    area.replaceChildren(chart);
    area.classList.add('drawn');
  }
  window.drawGraphs = (within) => $$('[data-graph]', within).forEach(draw);
  window.drawGraphs(document);
  let wait, last = innerWidth;
  addEventListener('resize', () => {
    clearTimeout(wait);
    wait = setTimeout(() => { if (innerWidth !== last) { last = innerWidth; window.drawGraphs(document); } }, 200);
  });
})();
