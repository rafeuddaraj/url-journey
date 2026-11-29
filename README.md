# url-journey

What happens between pressing Enter and seeing a page? `url-journey` follows one URL through every network step and times each one on your own connection:

1. **DNS from scratch.** It does not ask your resolver. It asks a root server, follows the referral to the top-level domain's servers, then to the domain's own servers, and prints how long each hop took. It also reads the site's **HTTPS record** (RFC 9460), which can announce HTTP/3 support and Encrypted Client Hello keys before any connection is made.
2. **TCP.** One timed handshake, plus three more to estimate the round-trip time to the server.
3. **TLS.** Protocol version, cipher, the ALPN protocol the server picked, the key exchange group (for example the post-quantum hybrid `X25519MLKEM768`), and the certificate chain your machine verified.
4. **HTTP/2.** One `GET`, with time to first byte, download time and the response headers that explain what happened (CDN location, cache status, HSTS, `Alt-Svc`).
5. **HTTP/3.** The same request over QUIC, using `curl` if your build supports it.
6. **A timeline** of the whole thing, in the terminal and optionally as an SVG waterfall.

A second script, `npm run browser`, loads the page in a real Chrome and prints what the browser measured itself: DNS, connection, TLS, time to first byte, first contentful paint and largest contentful paint.

This tool accompanies the article [What Really Happens When You Type a URL and Press Enter](https://www.rafeuddaraj.me/blog/what-happens-when-you-type-a-url).

## Quick start

You need Node.js 20 or newer.

```bash
git clone https://github.com/rafeuddaraj/url-journey.git
cd url-journey
npm install
npm run journey -- example.com
```

Optional extras, used when present:

- **HTTP/3:** a `curl` built with HTTP/3. On macOS, `brew install curl` provides one at `/opt/homebrew/opt/curl/bin/curl`.
- **Key exchange group:** OpenSSL 3.5 or newer (`brew install openssl`). Node can negotiate post-quantum key exchange but cannot report which group was used, so the tool asks `openssl s_client`.
- **Browser timings:** Google Chrome, or Playwright's Chromium (`npx playwright install chromium`).

Save the timeline as an SVG and the full result as JSON:

```bash
npm run journey -- www.rafeuddaraj.me --svg waterfall.svg --json result.json
```

## Sample output

Measured from Dhaka, Bangladesh, on 29 November 2026:

```console
$ npm run journey -- www.rafeuddaraj.me
url-journey https://www.rafeuddaraj.me/

1. URL
   scheme https, host www.rafeuddaraj.me, port 443, path /

2. DNS, resolved from a root server with no cache
   b.root-servers.net             .                    57.8 ms    referral to me. (5 name servers)
   a0.nic.me.                     me.                  54.7 ms    referral to rafeuddaraj.me. (2 name servers)
                                                       +145.0 ms  looked up jaziel.ns.cloudflare.com. first (no glue record)
   jaziel.ns.cloudflare.com.      rafeuddaraj.me.      53.8 ms    answer
   A      172.67.149.160, 104.21.95.236   TTL 300 s
   HTTPS  alpn h3,h2
          ipv4hint 104.21.95.236 172.67.149.160
          ech 71 bytes of ECH configuration
          ipv6hint 2606:4700:3034::6815:5fec 2606:4700:3034::ac43:95a0
   For comparison, your system resolver answered in 10.7 ms (it can use its cache).

3. TCP to 172.67.149.160:443
   handshake 8.6 ms. Three more handshakes took 9.8, 10.3, 10.6 ms, so one round trip is about 10.3 ms.

4. TLS
   TLSv1.3, TLS_AES_256_GCM_SHA384, ALPN h2, key exchange X25519MLKEM768
   handshake 42.0 ms, certificate trusted
   certificate for rafeuddaraj.me, issued by Google Trust Services, WE1
   valid for 90 days (88 left), covers 3 name(s)
   chain: rafeuddaraj.me -> WE1 -> GTS Root R4 -> GlobalSign Root CA

5. HTTP/2 GET /
   status 200, first byte after 36.9 ms, 164678 bytes downloaded in 45.1 ms
   server                     cloudflare
   cf-ray                     a6216c46ceafbd2c-DAC
   cf-cache-status            HIT
   alt-svc                    h3=":443"; ma=86400
   strict-transport-security  max-age=63072000; includeSubDomains; preload
   cache-control              no-cache
   content-type               text/html

6. HTTP/3 over QUIC (through curl)
   connection and TLS together 15.2 ms, first byte after 64.9 ms, total 87.9 ms (HTTP/3)

7. Timeline of this fresh connection
   DNS from the root            ############################             312.9 ms
   TCP handshake                                            #            8.6 ms
   TLS handshake                                             ####        42.0 ms
   Waiting for the first byte                                    ###     36.9 ms
   Download                                                         #### 45.1 ms
   Total                                                                 445.5 ms

Waterfall written to docs/waterfall.svg
Result written to docs/result.json
```

![Waterfall of the measured request](docs/waterfall.svg)

And the same page loaded in Chrome:

```console
$ npm run browser -- www.rafeuddaraj.me
Chromium navigation to https://www.rafeuddaraj.me/ over h3

Network (from navigation start)
  redirects            0 (0.0 ms)
  DNS lookup           5.1 ms
  TCP connect          0.2 ms
  TLS handshake        20.1 ms
  request to response  36.5 ms
  time to first byte   62.9 ms
  HTML download        2.2 ms

Rendering (from navigation start)
  DOM interactive      82.8 ms
  first contentful paint 192.0 ms
  DOMContentLoaded     164.7 ms
  largest contentful paint 192.0 ms (img)
  load event           165.4 ms

12 more resources, about 107 KB transferred in total
```

## Reading the output

- **DNS from the root is slow on purpose.** A browser rarely walks the tree itself; your resolver has most answers cached. The tool skips the cache so you can see the work a resolver does on a miss. The line comparing it with your system resolver shows the difference.
- **"no glue record"** means the domain's name servers live under another top-level domain, so their addresses need a lookup of their own before the walk can continue.
- **TCP handshake time is about one round trip.** It is a good estimate of the network distance to the server.
- **QUIC merges the steps.** Over HTTP/3, the connection and the TLS handshake happen together, so curl reports almost the same time for both.
- **A 301 or 302** means the browser will start the journey again for the new address. The tool prints where the redirect points.

## Limits

- IPv4 only, and DNS over UDP port 53; networks that block outgoing DNS to the root servers will stop step 2.
- It follows one URL and does not follow redirects automatically.
- Timings vary with your network and the time of day. Run it a few times before drawing conclusions.

## Project layout

```text
bin/url-journey.js   the command line tool
src/dns.js           a minimal DNS client (RFC 1035 wire format) and iterative resolver
src/connect.js       TCP, TLS and HTTP/2 timing with Node's built-in modules; curl and openssl helpers
src/svg.js           the waterfall chart
scripts/browser.js   Navigation Timing, Paint Timing and LCP from a real browser
```

## License

[MIT](LICENSE)
