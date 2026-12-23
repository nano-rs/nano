// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Source Onboarding Tracker API client (`nano/spool` + OCSF 1.10).
 *
 * Wire contract aligned 1:1 with `nanosiem-api/src/handlers/source_onboarding.rs`
 * and `nanosiem-core/src/source_onboarding/mod.rs` (`camelCase` JSON):
 * - `GET  /api/source-onboarding`               (`log_sources:view`)
 * - `PATCH /api/source-onboarding/{source_key}` (`log_sources:edit`)
 * - `POST /api/source-onboarding/export.csv`    (`log_sources:view`)
 */

export type OnboardingStatus =
  | 'planned'
  | 'in_progress'
  | 'connected'
  | 'verified'
  | 'blocked'
  | 'completed';

export type TelemetryFlowState =
  | 'flowing'
  | 'receiving_unparsed'
  | 'stale'
  | 'missing';

export interface SourceLiveTelemetry {
  state: TelemetryFlowState;
  eps: number | null;
  eventsLast24h: number | null;
  lastEventAt: string | null;
  parseSuccessPct: number | null;
  parseFallbacks24h: number | null;
  parseErrors24h: number | null;
  backend: string;
}

export interface SourceOnboardingProgress {
  /** C1: A live log source is configured/linked. */
  c1: boolean;
  /** C2: Live events arrived within the freshness window. */
  c2: boolean;
  /** C3: Parse telemetry is known and >= 99.0% cleanly parsed to OCSF 1.10. */
  c3: boolean;
  /** C4: At least one live or migrated detection rule references this source. */
  c4: boolean;
  /** C5: All gates C1-C4 satisfied and telemetry state is `flowing`. */
  c5: boolean;
  issue: boolean;
  ready: boolean;
  stage: string;
  late: boolean;
  parsingKnown: boolean;
}

export interface SourceOnboardingItem {
  sourceKey: string;
  displayName: string;
  vendor: string;
  category: string;
  status: OnboardingStatus;
  owner: string;
  targetDate: string | null;
  priority: number;
  wave: string;
  notes: string;
  requiredOcsfClasses: number[];
  linkedLogSourceId: string | null;
  linkedLogSourceName: string | null;
  telemetry: SourceLiveTelemetry;
  liveRuleCount: number;
  migratedRuleCount: number;
  progress: SourceOnboardingProgress;
  updatedAt: string;
}

export interface SourceOnboardingSummary {
  total: number;
  flowing: number;
  receivingUnparsed: number;
  stale: number;
  missing: number;
  completed: number;
  ready: number;
  withDetections: number;
  totalMigratedRules: number;
}

export interface SourceOnboardingOverview {
  backend: string;
  generatedAt: string;
  summary: SourceOnboardingSummary;
  items: SourceOnboardingItem[];
}

export interface UpdateSourceOnboardingInput {
  displayName?: string;
  vendor?: string;
  category?: string;
  status?: OnboardingStatus;
  owner?: string;
  /** Pass `YYYY-MM-DD` to set, `null` to clear, or omit to leave unchanged. */
  targetDate?: string | null;
  priority?: number;
  wave?: string;
  notes?: string;
  requiredOcsfClasses?: number[];
  linkedLogSourceId?: string | null;
}

export const SOURCE_ONBOARDING_QUERY_KEY = ['source-onboarding'] as const;

function sanitizeFilename(raw: string, fallback: string): string {
  const base = raw.split(/[\\/]/).pop()?.trim() ?? '';
  return base || fallback;
}

function filenameFromDisposition(response: Response, fallback: string): string {
  const disposition = response.headers?.get?.('content-disposition');
  const encoded = disposition?.match(/filename\*=UTF-8''([^;]+)/i)?.[1];
  if (encoded) {
    try {
      return sanitizeFilename(decodeURIComponent(encoded), fallback);
    } catch {
      return fallback;
    }
  }
  const plain = disposition?.match(/filename="([^"]+)"/i)?.[1];
  return plain ? sanitizeFilename(plain, fallback) : fallback;
}

export class SourceOnboardingApi {
  constructor(
    private request: <T>(endpoint: string, options?: RequestInit) => Promise<T>,
    private requestRaw: (endpoint: string, options?: RequestInit) => Promise<Response>,
  ) {}

  async list(): Promise<SourceOnboardingOverview> {
    return this.request<SourceOnboardingOverview>('/api/source-onboarding');
  }

  async update(
    sourceKey: string,
    patch: UpdateSourceOnboardingInput,
  ): Promise<SourceOnboardingItem> {
    return this.request<SourceOnboardingItem>(
      `/api/source-onboarding/${encodeURIComponent(sourceKey)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(patch),
      },
    );
  }

  async exportCsv(): Promise<{ blob: Blob; filename: string }> {
    const response = await this.requestRaw('/api/source-onboarding/export.csv', {
      method: 'POST',
    });
    return {
      blob: await response.blob(),
      filename: filenameFromDisposition(response, 'source-onboarding.csv'),
    };
  }
}
