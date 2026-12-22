function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Renders a minimal, zero-dependency "Waking your enclave..." interstitial for
 * scale-to-zero Starter/Trial enclaves following Nano's Geist + Geist Mono 1px
 * monochrome aesthetic. Auto-polls `/t/<slug>/health?wake=1` until the container
 * is listening, then reloads the original path cleanly.
 */
export function renderWakingEnclaveHtml(
  slug: string,
  retryAfterSecs = 2,
  isFirstBoot = false,
): string {
  const safeSlug = escapeHtml(slug);
  const safeSlugJson = JSON.stringify(slug);
  const pollMs = Math.max(1000, retryAfterSecs * 1000);
  const pageTitle = isFirstBoot ? `Initializing ${safeSlug} — nano` : `Waking ${safeSlug} — nano`;
  const heading = isFirstBoot ? "Initializing your enclave..." : "Waking your enclave...";
  const bodyCopy = isFirstBoot
    ? "First-time setup is running database migrations and starting your isolated SIEM container. This runs once on signup (typically 2–3 minutes), then your enclave stays live for 8 hours."
    : "Your isolated SIEM container was scaled to zero while idle. Durable edge ingest kept accepting logs with zero loss while sleeping.";
  const initialStatus = isFirstBoot ? "initializing database &amp; container" : "starting container";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${pageTitle}</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0a0a0c;
      --panel: #111114;
      --border: #242429;
      --fg: #f4f4f5;
      --muted: #9ca3af;
      --accent: #e4e4e7;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      height: 100%;
      background: var(--bg);
      color: var(--fg);
      font-family: "Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-size: 13px;
      line-height: 1.5;
    }
    .shell {
      min-height: 100%;
      display: grid;
      place-items: center;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 440px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 4px;
      padding: 20px;
    }
    .breadcrumb {
      font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 10.5px;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
      margin-bottom: 8px;
    }
    h1 {
      margin: 0 0 6px;
      font-size: 15px;
      font-weight: 600;
      letter-spacing: -0.01em;
    }
    p {
      margin: 0 0 14px;
      color: var(--muted);
      font-size: 12px;
    }
    .meta {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 8px 10px;
      border: 1px solid var(--border);
      border-radius: 3px;
      font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11px;
    }
    .dot {
      display: inline-block;
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--accent);
      margin-right: 8px;
      animation: pulse 1.4s ease-in-out infinite;
    }
    @keyframes pulse {
      0%, 100% { opacity: 0.25; }
      50% { opacity: 1; }
    }
  </style>
</head>
<body>
  <main class="shell">
    <section class="card" role="status" aria-live="polite">
      <div class="breadcrumb">nano hosted / enclave / ${safeSlug}</div>
      <h1>${heading}</h1>
      <p>${bodyCopy}</p>
      <div class="meta">
        <span><span class="dot"></span><span id="status-text">${initialStatus}</span></span>
        <span id="elapsed">0.0s</span>
      </div>
    </section>
  </main>
  <script>
    (function () {
      var slug = ${safeSlugJson};
      var startedAt = Date.now();
      var statusEl = document.getElementById("status-text");
      var elapsedEl = document.getElementById("elapsed");
      var timer = setInterval(function () {
        if (elapsedEl) {
          elapsedEl.textContent = ((Date.now() - startedAt) / 1000).toFixed(1) + "s";
        }
      }, 100);
      function poll() {
        fetch("/t/" + encodeURIComponent(slug) + "/health?wake=1", {
          headers: { "Accept": "application/json" },
          credentials: "same-origin"
        })
          .then(function (resp) {
            if (resp.ok) {
              clearInterval(timer);
              if (statusEl) statusEl.textContent = "ready — loading console";
              window.location.reload();
              return;
            }
            setTimeout(poll, ${pollMs});
          })
          .catch(function () {
            setTimeout(poll, ${pollMs});
          });
      }
      setTimeout(poll, 400);
    })();
  </script>
</body>
</html>`;
}
