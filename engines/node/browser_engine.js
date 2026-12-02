import path from "node:path";
import process from "node:process";
import {fileURLToPath} from "node:url";

function now() {
  return new Date().toISOString();
}

export function isWafOrErrorPage(html, statusCode) {
  if (statusCode >= 400 || statusCode === 202) {
    const lower = String(html || "").toLowerCase();
    if (
      statusCode >= 400 ||
      lower.includes("attention required! | cloudflare") ||
      lower.includes("cf-turnstile") ||
      lower.includes("awswaf") ||
      lower.includes("verify you are human") ||
      lower.includes("verify that you're not a robot")
    ) {
      return true;
    }
  }
  const lower = String(html || "").toLowerCase();
  return (
    lower.includes("attention required! | cloudflare") ||
    lower.includes("just a moment...") && lower.includes("cf-")
  );
}

export function detectLoginSignals(html, url) {
  const htmlStr = String(html || "");
  // Require an actual password input element or a <form> whose action explicitly targets login/signin.
  // Never match bare "/login" or "/signin" substrings in page links (nav bars/footers have those on every site).
  if (/<\s*input[^>]+type\s*=\s*["']?password["']?/i.test(htmlStr)) {
    return true;
  }
  return /<\s*form[^>]+action\s*=\s*["'][^"']*(?:\/login|\/signin|\/auth\/login)[^"']*["']/i.test(htmlStr);
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Resource-blocking patterns for crawl-only mode.
 * Images, fonts, and media are blocked to cut page load time
 * substantially on media-heavy sites.
 */
const BLOCKED_RESOURCE_TYPES = [
  "**/*.{png,jpg,jpeg,gif,svg,webp,ico,bmp,tiff}",
  "**/*.{woff,woff2,ttf,eot,otf}",
  "**/*.{mp4,webm,ogg,mp3,wav,flac}",
  "**/*.{avi,mov,wmv,flv}",
];

/**
 * Default navigation timeout (ms). Uses 'domcontentloaded' instead of
 * 'networkidle' as the wait condition for non-screenshot crawling —
 * networkidle can hang indefinitely on sites with persistent
 * WebSocket/polling connections.
 */
const PAGE_TIMEOUT_MS = 10000;
const WAIT_UNTIL = "domcontentloaded";

export function resolveTargetUrls(request) {
  const effective = String(request.effective_url || request.url || "").trim();
  const rawTarget = String(request.target || "").trim();
  const port = Number(request.port || 0);
  if (effective.startsWith("http://") || effective.startsWith("https://")) {
    return {primary: effective, fallback: null};
  }
  if (rawTarget.startsWith("http://") || rawTarget.startsWith("https://")) {
    return {primary: rawTarget, fallback: null};
  }
  const hostPart = port > 0 && port !== 80 && port !== 443 && !rawTarget.includes(":")
    ? `${rawTarget}:${port}`
    : rawTarget;
  const primaryScheme = port === 80 ? "http" : "https";
  const primary = `${primaryScheme}://${hostPart}`;
  const fallback = primaryScheme === "https" ? `http://${hostPart}` : null;
  return {primary, fallback};
}

async function main() {
  const started = now();
  const request = JSON.parse(await readStdin());
  const observations = [];
  const findings = [];
  const warnings = [];
  const screenshotMode = request.screenshot || false;
  const {primary: initialUrl, fallback: fallbackUrl} = resolveTargetUrls(request);

  // Try Playwright first for full browser rendering
  let usedPlaywright = false;
  try {
    const { chromium } = await import("playwright");

    const dynamicTimeoutMs = Math.min(20000, Math.max(5000, Number(request.timeout_seconds || 10) * 1000));
    const launchOpts = {
      headless: true,
      args: ["--no-sandbox", "--disable-gpu"],
    };
    if (request.proxy) {
      launchOpts.proxy = {server: String(request.proxy)};
    }

    // Launch ONE browser instance per scan (not one per page).
    // Browser launch is expensive (300-800ms); contexts are cheap.
    const browser = await chromium.launch(launchOpts);

    try {
      const contextOpts = {
        userAgent: "PhantomScan/2.4 authorized-security-assessment",
        ignoreHTTPSErrors: true,
      };
      if (request.headers && typeof request.headers === "object") {
        contextOpts.extraHTTPHeaders = Object.fromEntries(
          Object.entries(request.headers).map(([k, v]) => [String(k), String(v)])
        );
      }
      // Reuse a single browser context across crawled pages
      const context = await browser.newContext(contextOpts);

      const page = await context.newPage();
      const observedApiRequests = new Set();

      page.on("request", (req) => {
        const rType = req.resourceType();
        if (rType === "xhr" || rType === "fetch") {
          observedApiRequests.add(req.url());
        }
      });

      // Block images/fonts/media during crawl-only passes
      // Screenshot mode still loads everything for visual fidelity
      if (!screenshotMode) {
        await page.route("**/*", (route) => {
          const url = route.request().url().toLowerCase();
          const isBlocked = BLOCKED_RESOURCE_TYPES.some((pattern) => {
            const ext = url.split("?")[0].split(".").pop();
            return pattern.includes(ext);
          });
          if (isBlocked) {
            route.abort();
          } else {
            route.continue();
          }
        });
      }

      let targetUrl = initialUrl;
      let navResponse = null;
      try {
        navResponse = await page.goto(targetUrl, {
          timeout: dynamicTimeoutMs || PAGE_TIMEOUT_MS,
          waitUntil: WAIT_UNTIL,
        });
      } catch (navErr) {
        if (fallbackUrl) {
          targetUrl = fallbackUrl;
          navResponse = await page.goto(targetUrl, {
            timeout: dynamicTimeoutMs || PAGE_TIMEOUT_MS,
            waitUntil: WAIT_UNTIL,
          });
        } else {
          throw navErr;
        }
      }

      await page.waitForTimeout(800);

      const html = await page.content();
      const currentUrl = page.url() || targetUrl;
      const statusCode = navResponse ? navResponse.status() : 200;
      const blockedOrError = isWafOrErrorPage(html, statusCode);
      const isLoginDetected = !blockedOrError && detectLoginSignals(html, currentUrl);

      const domIntel = await page.evaluate((skipSensitive) => {
        const origin = window.location.origin;
        const links = new Set();
        for (const el of document.querySelectorAll("a[href], [data-href], [routerlink], area[href]")) {
          const href = el.getAttribute("href") || el.getAttribute("data-href") || el.getAttribute("routerlink") || "";
          if (!href || href.startsWith("javascript:") || href.startsWith("mailto:") || href === "#") continue;
          try {
            const u = new URL(href, window.location.href);
            if (u.origin === origin) links.add(u.href);
          } catch {}
        }
        const forms = [];
        if (!skipSensitive) {
          for (const form of document.querySelectorAll("form")) {
            const actionAttr = form.getAttribute("action") || window.location.pathname;
            let resolvedAction = window.location.href;
            try { resolvedAction = new URL(actionAttr, window.location.href).href; } catch {}
            const fields = [];
            for (const inp of form.querySelectorAll("input, textarea, select")) {
              const name = inp.getAttribute("name") || inp.getAttribute("id") || "";
              if (!name) continue;
              fields.push({
                name,
                type: (inp.getAttribute("type") || inp.tagName.toLowerCase() || "text").toLowerCase(),
                value: inp.getAttribute("value") || "",
              });
            }
            forms.push({
              action: resolvedAction,
              method: (form.getAttribute("method") || "GET").toUpperCase(),
              fields,
            });
          }
        }
        const scripts = [];
        for (const sc of document.querySelectorAll("script[src]")) {
          const src = sc.getAttribute("src");
          if (!src) continue;
          try { scripts.push(new URL(src, window.location.href).href); } catch {}
        }
        const storageSignals = [];
        if (!skipSensitive) {
          const benignKeyRe = /(csrf|xsrf|captcha|recaptcha|turnstile|consent|visitor|anonymous|theme|private_mode|show_password|has_password|debug|locale|lang)/i;
          const trivialValRe = /^(|null|undefined|true|false|0|1|none|disabled|enabled)$/i;
          const calcEntropy = (s) => {
            const counts = {};
            for (const ch of s) counts[ch] = (counts[ch] || 0) + 1;
            let ent = 0;
            for (const c of Object.values(counts)) {
              const p = c / s.length;
              ent -= p * Math.log2(p);
            }
            return ent;
          };
          for (const [storeName, store] of [["localStorage", window.localStorage], ["sessionStorage", window.sessionStorage]]) {
            try {
              for (let i = 0; i < Math.min(store.length, 40); i++) {
                const k = store.key(i);
                const v = k ? String(store.getItem(k) || "").trim() : "";
                if (!k || benignKeyRe.test(k) || trivialValRe.test(v)) continue;
                const isJwt = /^eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\./.test(v);
                const looksLikeSecret = v.length >= 16 && !/\s/.test(v) && calcEntropy(v) >= 3.2 && /(secret|apikey|api_key|private_key|auth_token|access_token|refresh_token|bearer|jwt|password)/i.test(k);
                if (isJwt || looksLikeSecret) {
                  storageSignals.push({storage: storeName, key: k, is_jwt: isJwt});
                }
              }
            } catch {}
          }
        }
        return {
          links: Array.from(links).slice(0, 100),
          forms: forms.slice(0, 25),
          scripts: scripts.slice(0, 50),
          storageSignals: storageSignals.slice(0, 20),
        };
      }, blockedOrError);

      observations.push({
        name: "browser_status",
        value: statusCode,
        source: "node-browser",
      });
      observations.push({
        name: "login_page_detected",
        value: isLoginDetected,
        source: "node-browser",
      });
      if (domIntel.links.length > 0) {
        observations.push({name: "browser_discovered_urls", value: domIntel.links, source: "node-browser"});
      }
      if (domIntel.forms.length > 0) {
        observations.push({name: "discovered_forms", value: domIntel.forms, source: "node-browser"});
      }
      if (domIntel.scripts.length > 0) {
        observations.push({name: "browser_js_bundles", value: domIntel.scripts, source: "node-browser"});
      }
      if (observedApiRequests.size > 0) {
        observations.push({
          name: "discovered_api_routes",
          value: Array.from(observedApiRequests).slice(0, 50),
          source: "node-browser",
        });
      }
      if (domIntel.storageSignals.length > 0) {
        observations.push({name: "browser_storage_signals", value: domIntel.storageSignals, source: "node-browser"});
        findings.push({
          id: "BROWSER-SENSITIVE-WEBSTORAGE",
          title: "Sensitive Authentication / Secret Keys Stored in Browser WebStorage",
          severity: "medium",
          confidence: "high",
          category: "client-security",
          target: currentUrl,
          evidence: `Headless browser detected sensitive entries in WebStorage: ${domIntel.storageSignals.map((s) => `${s.storage}:${s.key}`).join(", ")}`,
          recommendation: "Prefer HttpOnly, Secure, SameSite cookies instead of localStorage/sessionStorage for session JWTs and sensitive tokens to reduce XSS exfiltration impact. CWE-922.",
          references: ["https://cwe.mitre.org/data/definitions/922.html"],
        });
      }

      if (isLoginDetected) {
        findings.push({
          id: "BROWSER-LOGIN-INTERFACE-EXPOSED",
          title: "Authentication / Login Interface Detected via Headless Browser",
          severity: "info",
          confidence: "high",
          category: "recon",
          target: currentUrl,
          evidence: `A login or authentication interface with credential inputs or login endpoints was rendered and confirmed by the headless browser engine at ${currentUrl}.`,
          recommendation: "Ensure authentication endpoints enforce rate limiting (brute force protection), TLS/HTTPS only, and multi-factor authentication (MFA).",
          references: [
            "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"
          ]
        });
      }

      // Capture automated visual rendering screenshot
      try {
        const screenshotBuf = await page.screenshot({ type: "jpeg", quality: 80 });
        const screenshotBase64 = screenshotBuf.toString("base64");
        const dataUri = `data:image/jpeg;base64,${screenshotBase64}`;
        observations.push({
          name: "screenshot",
          value: {
            url: currentUrl,
            data_uri: dataUri,
            image_base64: screenshotBase64,
            title: `Visual Render: ${request.target || currentUrl}`,
            description: `Automated headless browser rendering of ${currentUrl}`,
            timestamp: now(),
            status: String(statusCode),
            related_finding_id: isLoginDetected ? "BROWSER-LOGIN-INTERFACE-EXPOSED" : ""
          },
          source: "node-browser",
        });
      } catch (screenshotErr) {
        // Screenshot capture failed or not required
      }

      await context.close();
      usedPlaywright = true;
    } finally {
      await browser.close();
    }
  } catch (playwrightError) {
    // Playwright not available — fall back to fetch
    warnings.push(
      `Playwright unavailable, using fetch fallback: ${playwrightError.message || playwrightError}`
    );
  }

  // Fallback: basic fetch (no JS rendering)
  if (!usedPlaywright) {
    try {
      let fetchUrl = initialUrl;
      let response;
      try {
        response = await fetch(fetchUrl, {
          method: "GET",
          headers: {"User-Agent": "PhantomScan/2.4 authorized-security-assessment"},
          signal: AbortSignal.timeout((request.timeout_seconds || 5) * 1000)
        });
      } catch (fetchErr) {
        if (fallbackUrl) {
          fetchUrl = fallbackUrl;
          response = await fetch(fetchUrl, {
            method: "GET",
            headers: {"User-Agent": "PhantomScan/2.4 authorized-security-assessment"},
            signal: AbortSignal.timeout((request.timeout_seconds || 5) * 1000)
          });
        } else {
          throw fetchErr;
        }
      }
      const html = await response.text();
      const currentUrl = response.url || fetchUrl;
      const blockedOrError = isWafOrErrorPage(html, response.status);
      const isLoginDetected = !blockedOrError && detectLoginSignals(html, currentUrl);

      observations.push({name: "browser_status", value: response.status, source: "node-browser"});
      observations.push({name: "login_page_detected", value: isLoginDetected, source: "node-browser"});

      if (isLoginDetected) {
        findings.push({
          id: "BROWSER-LOGIN-INTERFACE-EXPOSED",
          title: "Authentication / Login Interface Detected",
          severity: "info",
          confidence: "medium",
          category: "recon",
          target: currentUrl,
          evidence: `Login or authentication pathways detected at ${currentUrl}.`,
          recommendation: "Ensure authentication endpoints enforce rate limiting (brute force protection) and multi-factor authentication (MFA).",
          references: [
            "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"
          ]
        });
      }
    } catch (error) {
      warnings.push(String(error.message || error));
    }
  }

  const output = {
    schema: "phantomscan.engine.v1",
    engine: "node-browser",
    status: "ok",
    target: request.target,
    started_at: started,
    finished_at: now(),
    findings,
    observations,
    warnings
  };
  process.stdout.write(`${JSON.stringify(output)}\n`);
}

function isMainEntrypoint() {
  if (!process.argv[1]) return false;
  const selfPath = path.resolve(fileURLToPath(import.meta.url));
  const argPath = path.resolve(process.argv[1]);
  return process.platform === "win32"
    ? selfPath.toLowerCase() === argPath.toLowerCase()
    : selfPath === argPath;
}

if (isMainEntrypoint()) {
  main().catch((error) => {
    process.stderr.write(`${error.stack || error}\n`);
    process.exit(1);
  });
}
