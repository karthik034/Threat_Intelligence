# Design system: Midnight Graphite and Ember Orange

Every colour, size, shadow and duration is set once, in `threats/static/threats/tokens.css`. The other files only use the names below. A test (`DesignTests`) fails if a colour is written anywhere else, or if text and background fall under the contrast that WCAG 2.2 AA asks for.

There is no build step and no library. The styles are plain CSS, the charts are SVG drawn by `dashboard.js`, and the relationship graph is SVG drawn by `graph.js`.

## Colour

Graphite carries the page. Orange marks what you can press, what is selected, and the main series in a chart. Red, orange, amber, blue and green always come with an icon and a word.

| Layer | Name | Dark | Used for |
|---|---|---|---|
| Canvas | `--canvas` | `#101827` | Behind everything |
| Menu | `--side` | `#192230` | Sidebar, in both themes |
| Page | `--bg` | `#202735` | Main area and top bar |
| Card | `--surface` | `#343d4d` | Panels and dialogs |
| Raised | `--surface-2` | `#3b4556` | Menus, tooltips, card footers, rows under the pointer |
| Hover | `--surface-3` | `#414d60` | Hovered menu items, the chosen period |
| Inset | `--inset` | `#141c2a` | Fields, table headings, chart and code areas |
| Border | `--line` | `#465163` | Edges and dividers |

| Ember | Name | Value |
|---|---|---|
| Main | `--ember`, `--button`, `--chart` | `#ff801c` |
| Hover | `--ember-hover` | `#ff963d` |
| Pressed | `--ember-pressed` | `#e66a0d` |
| Soft, for links on cards | `--ember-soft` | `#ffb36b` |
| Gradient | `--ember-gradient` | `#ff851b` to `#db212c` |

| Meaning | Mark | Text on a card |
|---|---|---|
| Critical, malicious | `#ef4444` | `#ffb0b0` |
| High, suspicious | `#f97316` | `#ffbd86` |
| Medium, caution | `#f5b942` | `#fbd07c` |
| Low | `#397ed1` | `#a5cbf7` |
| Safe, approved | `#1bc79a` | `#74e6c6` |
| Information | `#60a5fa` | |
| Support | `#9333ea`, drawn as `#b07cf5` | |

### Where the palette was adjusted to stay readable

- Text on orange buttons is dark (`#1a0f05`, 7.5 to 1). White on this orange reaches only 2.5 to 1.
- The gradient is never behind text, because no text colour is readable on both ends of it.
- Quiet text `#a1aab9` is kept on the page. On cards it becomes `#bcc5d2`, and links become `#ffb36b`.
- The muted grey `#778396` is used for field borders and marks. Muted words use `#8f9bae`.
- In charts, suspicious is `#fda053`. `#f97316` next to `#ef4444` is too close, also for people with full colour vision.

The light theme uses the same names with light values. The menu, the code blocks and the left side of the sign-in page stay graphite.

## Type, space and shape

- Inter for text. JetBrains Mono for indicators, hashes, dates in tables, keys and code.
- Sizes: 12, 13, 14, 16, 20, 24 and 32 px, in `rem`, so they follow the browser setting.
- Space in steps of 4 px: `--s1` to `--s8`. The gap between cards is 20 px.
- Corners: 6 px for badges, 9 px for controls, 13 px for cards.
- Depth: `--sheen` for cards, `--lift` for cards under the pointer, `--sunk` for inset areas, `--shadow` for things that float.
- Layout changes at 480, 700, 900, 1000, 1100, 1260 and 1280 px. From 2200 and 3200 px everything grows together, for wall screens.

## Components

| Part | Where |
|---|---|
| Buttons (main, `second`, `quiet`, `danger`, `tool`), fields, switches, boxes, badges, meters | `base.css` |
| Menu, top bar, pop-downs, dialogs, side panel, command palette, messages, sign-in, empty states | `shell.css` |
| Cards, forms, tabs, tables, lookup result, skeletons, graph, timeline, code, guide | `components.css` |
| Key figures, time charts, bars, heat map, chart tooltip | `dashboard.css`, `dashboard.js` |

Every control has a normal, hover, focus, pressed and disabled look. A button that sends a form shows a spinner and its `data-busy` words. A field with an error has a red edge and the reason under it.

A chart is one stop for the Tab key. The arrow keys, Home and End move between its days or hours, and the figures are also in a table.

## Motion

| Name | Time | For |
|---|---|---|
| `--t-instant` | 100 ms | Press, tick |
| `--t-hover` | 150 ms | Hover and focus colours |
| `--t-component` | 220 ms | Switches, tabs, sections that fold, menus |
| `--t-overlay` | 260 ms | Dialogs, side panel, messages |
| `--t-page` | 300 ms | A new page |
| `--t-chart` | 600 ms | Charts |

| Easing | Curve | For |
|---|---|---|
| `--ease` | `cubic-bezier(.2,0,0,1)` | Something changes in place |
| `--ease-out` | `cubic-bezier(.16,1,.3,1)` | Something arrives |
| `--ease-in` | `cubic-bezier(.4,0,1,1)` | Something leaves |

- Pages fade in and rise 6 px, while the menu and top bar stay still. The orange marker in the menu, and the line under the tabs, slide to their new place. Browsers without view transitions simply show the new page.
- Charts draw once when the dashboard opens or the period changes. Switching a series off, or fresh figures from the server, moves the chart from the old values to the new ones. A refresh that changes nothing moves nothing.
- Only progress repeats: the spinner, the loading line and the skeletons.
- Movement uses `transform` and `opacity`. The exceptions are short: the menu folding, sections folding open, and bar widths.
- With "reduce motion" switched on in the system, everything changes at once and the charts are drawn at their final values.
