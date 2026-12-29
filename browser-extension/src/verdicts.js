// The verdicts, in the same words and shapes as on the platform.
export const VERDICTS = {
  malicious: ['Malicious', 'Known threat. Do not open, download or reply to it.'],
  suspicious: ['Suspicious', 'Warning signs found. Treat as unsafe until it has been reviewed.'],
  caution: ['Caution', 'Not a known threat, but not confirmed either. Do not trust it yet.'],
  low: ['Low risk', 'No known threats and no serious warning signs. This does not guarantee that it is safe.'],
  safe: ['Safe', 'No known threats. This does not guarantee that it is safe.'],
};
const SHAPES = {
  malicious: 'M8 3h8l5 5v8l-5 5H8l-5-5V8ZM9 9l6 6M15 9l-6 6',
  suspicious: 'M12 4 2.5 20h19ZM12 10v4.5M12 17.2v.01',
  caution: 'M12 2.5 21.5 12 12 21.5 2.5 12ZM12 8v4.5M12 15.7v.01',
  low: 'M21 12a9 9 0 1 1-18 0a9 9 0 0 1 18 0ZM12 11v5M12 8v.01',
  safe: 'M12 2.5 20 5.5v6c0 5-3.3 8.3-8 10-4.7-1.7-8-5-8-10v-6ZM8.5 12l2.5 2.5 4.5-5',
};
export const known = verdict => VERDICTS[verdict] ? verdict : 'caution';

export function icon(verdict) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(svg.namespaceURI, 'path');
  path.setAttribute('d', SHAPES[verdict]);
  svg.append(path);
  return svg;
}
