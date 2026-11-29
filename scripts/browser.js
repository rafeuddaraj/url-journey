// Load a page in a real Chromium and print what the browser itself measured,
// using the Navigation Timing, Paint Timing and Largest Contentful Paint APIs.
import { chromium } from 'playwright';

const target = process.argv[2];
if (!target) { console.error('usage: npm run browser -- <url>'); process.exit(1); }
const url = /^[a-z]+:\/\//i.test(target) ? target : `https://${target}`;

// Use the installed Google Chrome if there is one, otherwise Playwright's Chromium
// (install it once with: npx playwright install chromium).
let browser;
try { browser = await chromium.launch({ channel: 'chrome' }); }
catch { browser = await chromium.launch(); }
const page = await browser.newPage();
await page.goto(url, { waitUntil: 'load' });
await page.waitForTimeout(1500); // let LCP settle

const m = await page.evaluate(() => new Promise((resolve) => {
  const n = performance.getEntriesByType('navigation')[0];
  const fcp = performance.getEntriesByName('first-contentful-paint')[0];
  new PerformanceObserver((list) => {
    const lcp = list.getEntries().at(-1);
    resolve({
      url: n.name,
      protocol: n.nextHopProtocol,
      redirect: n.redirectEnd - n.redirectStart,
      redirectCount: n.redirectCount,
      dns: n.domainLookupEnd - n.domainLookupStart,
      tcp: (n.secureConnectionStart || n.connectEnd) - n.connectStart,
      tls: n.secureConnectionStart ? n.connectEnd - n.secureConnectionStart : 0,
      request: n.responseStart - n.requestStart,
      ttfb: n.responseStart,
      download: n.responseEnd - n.responseStart,
      domInteractive: n.domInteractive,
      domContentLoaded: n.domContentLoadedEventEnd,
      load: n.loadEventEnd,
      fcp: fcp ? fcp.startTime : null,
      lcp: lcp ? lcp.startTime : null,
      lcpElement: lcp?.element ? lcp.element.tagName.toLowerCase() + (lcp.element.id ? `#${lcp.element.id}` : '') : null,
      resources: performance.getEntriesByType('resource').length,
      transferKB: Math.round(performance.getEntriesByType('resource').reduce((s, r) => s + (r.transferSize || 0), n.transferSize || 0) / 1024),
    });
  }).observe({ type: 'largest-contentful-paint', buffered: true });
}));
await browser.close();

const f = (v) => (v == null ? 'n/a' : `${v.toFixed(1)} ms`);
console.log(`Chromium navigation to ${m.url} over ${m.protocol}`);
console.log('');
console.log('Network (from navigation start)');
console.log(`  redirects            ${m.redirectCount} (${f(m.redirect)})`);
console.log(`  DNS lookup           ${f(m.dns)}`);
console.log(`  TCP connect          ${f(m.tcp)}`);
console.log(`  TLS handshake        ${f(m.tls)}`);
console.log(`  request to response  ${f(m.request)}`);
console.log(`  time to first byte   ${f(m.ttfb)}`);
console.log(`  HTML download        ${f(m.download)}`);
console.log('');
console.log('Rendering (from navigation start)');
console.log(`  DOM interactive      ${f(m.domInteractive)}`);
console.log(`  first contentful paint ${f(m.fcp)}`);
console.log(`  DOMContentLoaded     ${f(m.domContentLoaded)}`);
console.log(`  largest contentful paint ${f(m.lcp)} (${m.lcpElement ?? 'unknown element'})`);
console.log(`  load event           ${f(m.load)}`);
console.log('');
console.log(`${m.resources} more resources, about ${m.transferKB} KB transferred in total`);
