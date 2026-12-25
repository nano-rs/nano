// SPDX-License-Identifier: AGPL-3.0-or-later

// Self-hosted Geist (sans) + Roboto Mono (mono) fonts (air-gap: no Google Fonts CDN).
// Family names 'Geist' / 'Roboto Mono' match --font-sans / --font-mono in index.css.
import '@fontsource/geist/400.css';
import '@fontsource/geist/500.css';
import '@fontsource/geist/600.css';
import '@fontsource/geist/700.css';
import '@fontsource/roboto-mono/400.css';
import '@fontsource/roboto-mono/500.css';
import '@fontsource/roboto-mono/600.css';
import '@fontsource/roboto-mono/700.css';

import { Component, type ErrorInfo, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import AppEntry from '@/app-entry';
import './index.css';
import { toast } from 'sonner';
import { watchForNewBuild } from './lib/build-update';
import { installSupportCapture } from './lib/support-diagnostics';
import { startErrorTracking } from './lib/error-tracking';
import { captureFrontendException, initSentry } from './lib/sentry';

// NAN-5253: remember the last failed API calls and console errors (in memory,
// this tab only) for Help > Report a bug. Nothing is sent anywhere.
installSupportCapture();

const IS_MSSP_EDITION = import.meta.env.VITE_EDITION === 'mssp';

// Standard SIEM Sentry clients only run outside the dedicated MSSP Command
// Plane build (`src/mssp/entry.tsx` initializes the PII-scrubbed MSSP Sentry
// client so the same DSN never gets duplicate error reports).
if (!IS_MSSP_EDITION) {
  // NAN-5798: opt-in Sentry for local/e2e builds; a no-op unless the build set
  // VITE_NANO_SENTRY_DSN (release builds never do).
  startErrorTracking();

  // NAN-6097: zero-dependency opt-in Sentry Envelope v7 telemetry; a strict
  // no-op unless VITE_SENTRY_DSN is set.
  initSentry();
}

interface RootBoundaryState {
  hasError: boolean;
}

class RootErrorBoundary extends Component<{ children: ReactNode }, RootBoundaryState> {
  state: RootBoundaryState = { hasError: false };

  static getDerivedStateFromError(): RootBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    if (!IS_MSSP_EDITION) {
      captureFrontendException(error, {
        mechanism: 'react.error_boundary',
        boundary: 'root',
        componentStack: info.componentStack ?? '',
      });
    }
  }

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div role="alert" className="p-6 text-[13px] text-foreground">
          <h1 className="font-medium">Application failed to render</h1>
          <p className="mt-1 text-muted-foreground">Reload the page to recover.</p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="mt-3 h-7 rounded border border-border px-3 text-[12px]"
          >
            Reload
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

if (import.meta.env.PROD) {
  watchForNewBuild(() => {
    toast('A new version of nano is available.', {
      id: 'build-update',
      duration: Infinity,
      description: 'Save your work, then reload to update.',
      action: { label: 'Reload', onClick: () => window.location.reload() },
    });
  });
}

createRoot(document.getElementById('root')!).render(
  <RootErrorBoundary>
    <AppEntry />
  </RootErrorBoundary>
);
