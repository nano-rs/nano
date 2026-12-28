import path from 'path';
import { createHash } from 'node:crypto';
import { readFileSync } from 'fs';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
/// <reference types="vitest/config" />
import { defineConfig, loadEnv, Plugin } from 'vite';
import { configDefaults } from 'vitest/config';
import { applyCsp, assertInlineScriptsAllowed, isSentryReplayBuildEnabled, sentryConnectOrigin } from './csp';
import { nodeTestFiles } from './scripts/node-test-files.mjs';

// Stamp the package.json version into the bundle as `__APP_VERSION__` so
// pre-auth surfaces (Login terminal banner) can display a real release
// without an extra fetch. Single source of truth: `nanosiem-web/package.json`.
const pkgVersion = JSON.parse(
  readFileSync(path.resolve(__dirname, 'package.json'), 'utf-8'),
).version as string;

// Edition flag for the open-core split. `@/enterprise` resolves to the real
// implementations under `src/enterprise/` by default (matches existing prod
// + dev expectations); `VITE_EDITION=open` opts into the no-op stubs under
// `src/enterprise-stubs/` for open-core releases.
// See ~/.claude/plans/buzzing-brewing-crown.md.
function resolveEdition(env: Record<string, string>): 'open' | 'enterprise' | 'mssp' {
  return env.VITE_EDITION === 'enterprise' ? 'enterprise' : 'open';
}

// CSP for index.html. Production hashes are derived from the inline scripts at
// build time (see csp.ts); the build re-checks the emitted HTML and fails if an
// inline script is not covered, so the policy can't drift from the script.
function cspPlugin(connectExtra: string[], allowBlobWorker: boolean): Plugin {
  return {
    name: 'csp',
    transformIndexHtml: {
      order: 'pre',
      handler(html, ctx) {
        return applyCsp(html, !!ctx.server, connectExtra, allowBlobWorker);
      },
    },
  };
}

// Compile out the lazy Sentry and Sentry Replay chunks in builds that do not
// opt into them so customer images emit 0 bytes of Sentry/rrweb and Sentry-only
// builds emit 0 bytes of rrweb. Applied to `build` only so Vitest tests load
// the real modules.
const VIRTUAL_SENTRY_STUB = '\0nano-sentry-disabled';
const VIRTUAL_SENTRY_REPLAY_STUB = '\0nano-sentry-replay-disabled';

function sentryBuildStubPlugin(sentryEnabled: boolean, replayEnabled: boolean): Plugin {
  const errorTrackingPrefix = path.resolve(__dirname, 'src/lib/error-tracking') + path.sep;
  return {
    name: 'nano-sentry-build-stub',
    apply: 'build',
    enforce: 'pre',
    resolveId(source, importer) {
      if (!importer || !importer.startsWith(errorTrackingPrefix)) return null;
      if (!sentryEnabled && (source === './sentry' || source === './sentry.ts')) {
        return VIRTUAL_SENTRY_STUB;
      }
      if (!replayEnabled && (source === './sentry-replay' || source === './sentry-replay.ts')) {
        return VIRTUAL_SENTRY_REPLAY_STUB;
      }
      return null;
    },
    load(id) {
      if (id === VIRTUAL_SENTRY_STUB) {
        return 'export function initSentry() {}\n';
      }
      if (id === VIRTUAL_SENTRY_REPLAY_STUB) {
        return 'export function attachReplayIntegration() {}\n';
      }
      return null;
    },
  };
}

function cspVerifyPlugin(): Plugin {
  return {
    name: 'csp-verify',
    apply: 'build',
    enforce: 'post',
    writeBundle(_options, bundle) {
      for (const asset of Object.values(bundle)) {
        if (asset.type !== 'asset' || !asset.fileName.endsWith('.html')) continue;
        const html = typeof asset.source === 'string'
          ? asset.source
          : new TextDecoder().decode(asset.source);
        assertInlineScriptsAllowed(html);
      }
    },
  };
}

const VENDOR_CHUNKS: Record<string, string[]> = {
  // clsx is here because Recharts uses it too: in the Recharts chunk it pulled
  // all of Recharts into the first load of every page (NAN-6183).
  'vendor-react': ['react', 'react-dom', 'react-router-dom', 'clsx'],
  'vendor-query': ['@tanstack/react-query'],
  'vendor-recharts': ['recharts'],
  'vendor-codemirror': [
    '@codemirror/autocomplete',
    '@codemirror/commands',
    '@codemirror/lang-javascript',
    '@codemirror/language',
    '@codemirror/lint',
    '@codemirror/state',
    '@codemirror/view',
    '@lezer/highlight',
    'codemirror',
  ],
  'vendor-radix': [
    '@radix-ui/react-accordion',
    '@radix-ui/react-alert-dialog',
    '@radix-ui/react-avatar',
    '@radix-ui/react-checkbox',
    '@radix-ui/react-collapsible',
    '@radix-ui/react-context-menu',
    '@radix-ui/react-dialog',
    '@radix-ui/react-dropdown-menu',
    '@radix-ui/react-hover-card',
    '@radix-ui/react-label',
    '@radix-ui/react-menubar',
    '@radix-ui/react-navigation-menu',
    '@radix-ui/react-popover',
    '@radix-ui/react-progress',
    '@radix-ui/react-radio-group',
    '@radix-ui/react-scroll-area',
    '@radix-ui/react-select',
    '@radix-ui/react-separator',
    '@radix-ui/react-slider',
    '@radix-ui/react-slot',
    '@radix-ui/react-switch',
    '@radix-ui/react-tabs',
    '@radix-ui/react-toast',
    '@radix-ui/react-toggle',
    '@radix-ui/react-toggle-group',
    '@radix-ui/react-tooltip',
  ],
  'vendor-date': ['date-fns', 'date-fns-tz'],
  'vendor-icons': ['lucide-react'],
};

/** Big libraries only some pages use. They must never join the first load. */
const LAZY_VENDOR_CHUNKS = ['vendor-recharts', 'vendor-codemirror'];

function vendorGroup(name: string) {
  const packages = VENDOR_CHUNKS[name].map((pkg) => `/node_modules/${pkg}/`);
  return { name, test: (id: string) => packages.some((pkg) => id.includes(pkg)) };
}

/**
 * How the build is split into files. The first matching group wins.
 *
 * `$initial` marks code every page needs before it can start. It goes into two
 * files instead of dozens of small ones: the app's own code, which changes every
 * release, and its libraries, which stay cached across releases. The lazy
 * libraries come last so that code they share with the shell stays in the shell.
 * scripts/check-bundle-budget.mjs fails the build if that stops working.
 */
const CHUNK_GROUPS = [
  ...Object.keys(VENDOR_CHUNKS).filter((name) => !LAZY_VENDOR_CHUNKS.includes(name)).map(vendorGroup),
  { name: 'vendor-shell', tags: ['$initial' as const], test: /[\\/]node_modules[\\/]/ },
  { name: 'app-shell', tags: ['$initial' as const] },
  ...LAZY_VENDOR_CHUNKS.map(vendorGroup),
];

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const edition = resolveEdition(env);
  const enterpriseTarget = path.resolve(
    __dirname,
    edition === 'open' ? './src/enterprise-stubs' : './src/enterprise',
  );
  // Strict MSSP edition gating: open & enterprise builds bind `@/app-entry`
  // directly to `src/App.tsx` so zero bytes of `src/mssp/*` enter their bundle.
  const appEntryTarget = path.resolve(
    __dirname,
    './src/App.tsx',
  );
  const msspApiTarget = (env.VITE_MSSP_API_URL ?? '').trim() || 'http://127.0.0.1:8443';

  // NAN-5798: opt-in Sentry (local/e2e builds). The DSN's origin joins
  // connect-src; NANO_SENTRY_SOURCEMAPS=1 emits HIDDEN source maps (no
  // sourceMappingURL) that scripts/sentry-sourcemaps.sh uploads and then
  // removes from the output, so .map files are never served.
  const sentryEnabled = Boolean((env.VITE_NANO_SENTRY_DSN ?? '').trim());
  const replayEnabled = isSentryReplayBuildEnabled(env);
  const sentryOrigins = [
    ...new Set([
      ...sentryConnectOrigin(env.VITE_NANO_SENTRY_DSN),
      ...sentryConnectOrigin(env.VITE_SENTRY_DSN),
    ]),
  ];
  const hiddenSourcemaps = env.NANO_SENTRY_SOURCEMAPS === '1';

  return {
  base: (env.VITE_BASE_PATH ?? '').trim() || '/',
  plugins: [
    sentryBuildStubPlugin(sentryEnabled, replayEnabled),
    cspPlugin(sentryOrigins, replayEnabled),
    tailwindcss(),
    react(),
    {
    name: 'build-id',
    apply: 'build',
    transformIndexHtml: {
      order: 'post',
      handler(html) {
        // Final HTML includes content-hashed entry/preload URLs, unlike package version.
        const id = createHash('sha256').update(html).digest('hex');
        return [{ tag: 'meta', attrs: { name: 'nano-build-id', content: id }, injectTo: 'head' }];
      },
    },
  }, cspVerifyPlugin()],
  define: {
    __APP_VERSION__: JSON.stringify(pkgVersion),
    __EDITION__: JSON.stringify(edition),
  },
  resolve: {
    // Order matters: '@/enterprise' must come before '@' so the more
    // specific prefix wins.
    alias: [
      { find: /^@\/app-entry$/, replacement: appEntryTarget },
      { find: /^@\/enterprise(\/|$)/, replacement: `${enterpriseTarget}$1` },
      { find: '@', replacement: path.resolve(__dirname, './src') },
    ],
  },
  optimizeDeps: {
    exclude: ['lucide-react'],
  },
  test: {
    // `node:test` files run under `npm run test:node`, not vitest. Without this
    // exclude vitest collects them and reports each as "No test suite found"
    // (NAN-4980). The list is discovered, so it cannot drift; the walk only runs
    // under vitest, never on `vite build` / `vite dev`.
    exclude: [...configDefaults.exclude, ...(process.env.VITEST ? nodeTestFiles() : [])],
  },
  server: {
    allowedHosts: true, // Allow all hosts (nginx handles external access)
    proxy: {
      // Mirrors nginx routing: search-specific paths → search service (3002),
      // everything else → main API (3000). This makes all requests same-origin
      // so cookie auth (Set-Cookie from login) works for Swagger UI etc.
      '/api/mssp': msspApiTarget,
      '/.well-known/mssp-jwks.json': msspApiTarget,
      '/api/search/history': 'http://localhost:3000',
      '/api/search/share': 'http://localhost:3000',
      '/api/search/shared': 'http://localhost:3000',
      '/api/search/explanation': 'http://localhost:3000',
      '/api/search': 'http://localhost:3002',
      '/api/agentlane': 'http://localhost:3002',
      '/api': 'http://localhost:3000',
      '/swagger-ui': 'http://localhost:3000',
      '/api-docs': 'http://localhost:3000',
      '/health': 'http://localhost:3000',
    },
  },
  build: {
    sourcemap: hiddenSourcemaps ? 'hidden' : false,
    rollupOptions: {
      output: {
        codeSplitting: { groups: CHUNK_GROUPS },
      },
    },
  },
  };
});
