// A waterfall chart of one measured run, as a standalone SVG file.
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

export function waterfallSvg(title, phases) {
  const width = 900, left = 230, right = 110, rowH = 46, top = 70;
  const height = top + phases.length * rowH + 60;
  const total = phases.reduce((s, [, v]) => s + v, 0);
  const scale = (width - left - right) / total;
  const colors = ['#888888', '#FFFFFF', '#FFC83B', '#4FC3F7', '#9CCC65'];
  let x = left;
  const rows = phases.map(([name, v], i) => {
    const w = Math.max(2, v * scale);
    const y = top + i * rowH;
    const row = `<text x="${left - 14}" y="${y + 26}" text-anchor="end" font-size="15" fill="#FFFFFF">${esc(name)}</text>
<rect x="${x.toFixed(1)}" y="${y + 8}" width="${w.toFixed(1)}" height="26" rx="4" fill="${colors[i % colors.length]}"/>
<text x="${(x + w + 8).toFixed(1)}" y="${y + 26}" font-size="14" fill="#BBBBBB">${v.toFixed(1)} ms</text>`;
    x += v * scale;
    return row;
  });
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" font-family="Arial, Helvetica, sans-serif" role="img" aria-label="Waterfall of one measured request to ${esc(title)}">
<rect width="${width}" height="${height}" fill="#0F0F0F"/>
<text x="${width / 2}" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="#FFC83B">${esc(title)}: one fresh request, measured</text>
${rows.join('\n')}
<text x="${width / 2}" y="${height - 22}" text-anchor="middle" font-size="14" fill="#888888">Total ${total.toFixed(1)} ms. DNS here starts from a root server with no cache; a browser usually gets it from a resolver cache.</text>
</svg>
`;
}
