// SPDX-License-Identifier: AGPL-3.0-or-later

import { BrowserRouter, Routes, Route, useLocation, Navigate, useParams, Link } from 'react-router-dom';
import { PivtSessionGuard } from '@/enterprise/components/pivt/PivtSessionGuard';
import { SessionQueryCacheGuard } from '@/components/session/SessionQueryCacheGuard';
import { useCapabilities, type Capabilities } from '@/hooks/use-capabilities';
import { useTier, TierProvider } from '@/hooks/use-tier';
import { useEffect, Suspense } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '@/components/theme-provider';
import { sourceOnboardingPermission } from '@/lib/add-data-sources';
import { lazyWithRetry, lazyWithRetryNamed } from '@/lib/lazyWithRetry';
import { preloadPage, registerPages } from '@/lib/route-preload';
import { inboxPathForLegacyCases } from '@/lib/inbox-links';
import { QueryPreservingRedirect } from '@/components/routing/QueryPreservingRedirect';
import { SetupRedirect } from '@/components/routing/SetupRedirect';
import { getEnclaveBasePath, registerEnclaveQueryClient } from '@/lib/enclave-isolation';

/**
 * NAN-4922 (main's NAN-4847): the old Add Feed wizard address. A deep link
 * that names a source (`?source=`, `?sources=`, `?convert=`) opens Add source
 * on it; anything else lands on Log Sources.
 */
function LegacyAddDataRedirect() {
  const { search } = useLocation();
  const params = new URLSearchParams(search);
  const target = params.has('source') || params.has('sources') || params.has('convert') || params.has('source_id') || params.has('clone')
    ? '/ingestion/log-sources/new'
    : '/ingestion/log-sources';
  return <Navigate replace to={target + search} />;
}

// Create a QueryClient instance for React Query
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 1000 * 60, // 1 minute
      retry: 1,
    },
  },
});

registerEnclaveQueryClient(() => {
  queryClient.clear();
});

// Context providers and core components - keep eager
import { AuthProvider, useAuth } from '@/contexts/AuthContext';
import { UserPreferencesProvider, useUserPreferences } from '@/contexts/UserPreferencesContext';
import { useOnboardingProgress } from '@/hooks/use-api';
import { INSTANCE_SETUP_PERMISSION, shouldRedirectToSetup } from '@/lib/onboarding-access';
import { CapabilityRoute } from '@/components/CapabilityRoute';
import { SsoRouteGate } from '@/pages/Settings/SsoRouteGate';
import { useRegisterSchemaHighlightFields } from '@/hooks/useRegisterSchemaHighlightFields';
import { NotebookProvider } from '@/enterprise/contexts/NotebookContext';
import { useAutomationNav } from '@/enterprise/pages/Automation/automation-nav';
import { LayoutProvider } from '@/contexts/LayoutContext';
import { CapabilitiesProvider } from '@/contexts/CapabilitiesProvider';
import { ProtectedRoute } from '@/components/auth/ProtectedRoute';
import { AppLayout } from '@/components/layout/AppLayout';
import { RouteErrorBoundary } from '@/components/layout/RouteErrorBoundary';
import { SENTRY_TEST_PATH, SENTRY_TEST_TRIGGER, SentryTestThrow } from '@/lib/error-tracking';
import { PageContextProvider } from '@/contexts/PageContext';
import { Toaster } from '@/components/ui/sonner';
import { TooltipProvider } from '@/components/ui/tooltip';
import { SupportDialogHost } from '@/components/support/SupportDialog';
import { LoadingIconScope } from '@/components/icons/LoadingIcon';
// Loading fallbacks
import {
  PageLoadingFallback,
  EditorLoadingFallback,
  ChartPageLoadingFallback,
  ListPageLoadingFallback,
  SettingsLoadingFallback,
  DetailPageLoadingFallback,
  WizardLoadingFallback,
} from '@/components/lazy/LoadingFallbacks';

// ============================================================================
// EAGER IMPORTS - Essential for initial load (public routes + core pages)
// ============================================================================
import { Login } from '@/pages/Login';
import { AcceptInvite } from '@/pages/AcceptInvite';
import { MfaSetup } from '@/pages/MfaSetup';
import { Demo } from '@/enterprise/pages/Demo';
import { DemoClaim } from '@/enterprise/pages/DemoClaim';
import { Setup } from '@/pages/Setup';
import { AuthCallback } from '@/enterprise/pages/AuthCallback';
import Denied from '@/pages/Denied';

// Dashboard and Search are lazy-loaded — they pull in heavy visualization deps
// (recharts, @xyflow/react, react-markdown) that would bloat the main bundle
const Dashboard = lazyWithRetryNamed(() => import('@/pages/Dashboard'), 'Dashboard');
const Search = lazyWithRetryNamed(() => import('@/pages/Search'), 'Search');
const TracePage = lazyWithRetryNamed(() => import('@/pages/TracePage'), 'TracePage');
// NAN-1536: the standalone Traces/Metrics explorer pages are subsumed by the
// tabbed Observability console; the log->trace pivot still routes to TracePage.
const ObservabilityConsole = lazyWithRetryNamed(() => import('@/pages/observability/ObservabilityConsole'), 'ObservabilityConsole');

// ============================================================================
// LAZY IMPORTS - Tier 1: CodeMirror pages (highest impact ~500KB)
// ============================================================================
// NAN-484 — `/rules/editor/:id` is the redesigned editor. The pre-redesign
// `RuleEditor` is retired here alongside its docked RuleTesterInline,
// RulesListPanel, etc. Legacy `/rules/editor-legacy/*` routes are gone.
const RuleEditorRedesign = lazyWithRetryNamed(() => import('@/pages/RuleEditorRedesign'), 'RuleEditorRedesign');
const CustomEnrichmentWizard = lazyWithRetryNamed(() => import('@/enterprise/pages/CustomEnrichmentWizard'), 'CustomEnrichmentWizard');
const CustomIntegrationWizard = lazyWithRetryNamed(() => import('@/enterprise/pages/CustomIntegrationWizard'), 'CustomIntegrationWizard');

// ============================================================================
// LAZY IMPORTS - Tier 2: Large pages (1000+ lines)
// ============================================================================
const AddFeed = lazyWithRetryNamed(() => import('@/pages/AddFeed'), 'AddFeed');
// On-demand threat-intel Enrich flyout; listens for Enrich actions app-wide (enterprise, NAN-4931).
const EnrichSheetHost = lazyWithRetryNamed(() => import('@/enterprise/components/threat-intel/EnrichSheet'), 'EnrichSheetHost');
const LogSourceDetail = lazyWithRetryNamed(() => import('@/pages/LogSourceDetail'), 'LogSourceDetail');
const CaseDetail = lazyWithRetryNamed(() => import('@/enterprise/pages/CaseDetail'), 'CaseDetail');
// NAN-437: /inbox route renders the workspace shell without a selected case.
const CaseInvestigate = lazyWithRetryNamed(() => import('@/enterprise/pages/CaseInvestigate'), 'CaseInvestigate');
const AlertDetail = lazyWithRetryNamed(() => import('@/pages/AlertDetail'), 'AlertDetail');
// NAN-746: open-core triage list page
const Alerts = lazyWithRetryNamed(() => import('@/pages/Alerts'), 'Alerts');
const NotebookDetail = lazyWithRetryNamed(() => import('@/enterprise/pages/NotebookDetail'), 'NotebookDetail');

// ============================================================================
// LAZY IMPORTS - Tier 3: Chart/visualization pages (Recharts ~400KB)
// ============================================================================
// NAN-482: new Rules dashboard replaces pre-redesign Detections list. The old
// page is kept importable for the sunset PR; /rules renders Rules.
// NAN-483: redesigned per-rule Matches page replaces pre-redesign DetectionMatches.
const Rules = lazyWithRetryNamed(() => import('@/pages/Rules'), 'Rules');
const Matches = lazyWithRetryNamed(() => import('@/pages/Matches'), 'Matches');
// NAN-1791: auto retro-hunt rules (new + config/run-history).
const RetroHunt = lazyWithRetryNamed(() => import('@/pages/RetroHunt'), 'RetroHunt');
const LogSources = lazyWithRetryNamed(() => import('@/pages/LogSources'), 'LogSources');
const Pipelines = lazyWithRetryNamed(() => import('@/pages/Pipelines'), 'Pipelines');
const SiemMigrationHub = lazyWithRetryNamed(() => import('@/pages/SiemMigrationHub'), 'SiemMigrationHub');
const IngestCredentials = lazyWithRetryNamed(() => import('@/pages/IngestCredentials'), 'IngestCredentials');
const CloudPull = lazyWithRetryNamed(() => import('@/pages/CloudPull'), 'CloudPull');
const Risk = lazyWithRetryNamed(() => import('@/enterprise/pages/Risk'), 'Risk');
// Code-free IOC lists (enterprise; NAN-4902 lane G). Open builds render the stub.
const IocLists = lazyWithRetryNamed(() => import('@/enterprise/pages/IocLists'), 'IocLists');
// NAN-4540 / NAN-4925: Automation workspace (enterprise); each route gates itself.
const AutomationRunsRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Automation'), 'AutomationRunsRoute');
const AutomationFlowsRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Automation'), 'AutomationFlowsRoute');
const AutomationFlowRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Automation'), 'AutomationFlowRoute');
const AutomationApprovalsRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Automation'), 'AutomationApprovalsRoute');
const AutomationCapabilitiesRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Automation'), 'AutomationCapabilitiesRoute');
const SoarSettings = lazyWithRetryNamed(() => import('@/enterprise/pages/Settings/SoarSettings'), 'SoarSettings');
// NAN-5545: Hunts workspace (enterprise); open builds resolve to the placeholder stub.
const HuntsListRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntsListRoute');
const HuntDetailRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntDetailRoute');
const HuntLeadsRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntLeadsRoute');
const HuntLeadDetailRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntLeadDetailRoute');
const HuntRuleIdeasRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntRuleIdeasRoute');
const HuntKnowledgeRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntKnowledgeRoute');
const HuntProfileRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntProfileRoute');
const HuntActorsRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntActorsRoute');
const HuntActorReviewRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntActorReviewRoute');
const HuntActorDetailRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntActorDetailRoute');
// NAN-5850: Rulings became the Decisions tab of Findings; runners, install
// settings and the default charter moved to Settings > Hunting.
const HuntDecisionsRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntDecisionsRoute');
const HuntSettingsRunnersRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntSettingsRunnersRoute');
const HuntSettingsCharterRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntSettingsCharterRoute');
const HuntSettingsActorsRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntSettingsActorsRoute');
const HuntEscalationsRoute = lazyWithRetryNamed(() => import('@/enterprise/pages/Hunts'), 'HuntEscalationsRoute');
const RiskWatchlists = lazyWithRetryNamed(() => import('@/enterprise/pages/RiskWatchlists'), 'RiskWatchlists');
const Baselines = lazyWithRetryNamed(() => import('@/pages/Baselines'), 'Baselines');
const Dashboards = lazyWithRetryNamed(() => import('@/pages/Dashboards'), 'Dashboards');
const DashboardView = lazyWithRetryNamed(() => import('@/pages/DashboardView'), 'DashboardView');
// NAN-1793: scheduled reports (saved search / dashboard → CSV/HTML artifacts).
const Reports = lazyWithRetryNamed(() => import('@/pages/Reports'), 'Reports');
const TuningDashboard = lazyWithRetryNamed(() => import('@/enterprise/pages/TuningDashboard'), 'TuningDashboard');
const TuningDetail = lazyWithRetryNamed(() => import('@/enterprise/pages/TuningDetail'), 'TuningDetail');
const MitreCoverage = lazyWithRetryNamed(() => import('@/pages/MitreCoverage'), 'MitreCoverage');
const RuleRepositories = lazyWithRetryNamed(() => import('@/pages/RuleRepositories'), 'RuleRepositories');
const ParserRepositories = lazyWithRetryNamed(() => import('@/pages/ParserRepositories'), 'ParserRepositories');

// ============================================================================
// LAZY IMPORTS - Tier 4: All other pages
// ============================================================================
const OnboardingWizard = lazyWithRetryNamed(() => import('@/pages/OnboardingWizard'), 'OnboardingWizard');
// NAN-1450: the legacy /entities/:type/:value EntityPage was retired — entity
// drilldowns now run `<field>="<value>" | asset` on the Search page.
// NAN-1070: Cases.tsx is no longer routed — /cases redirects to /inbox.
// The module is kept in the tree so we can revive if needed.
// NAN-1071: Case search — cross-cutting query surface under the Cases nav.
// `CaseSearch.tsx` ships only a default export, so use the plain
// `lazyWithRetry` here. (NAN-1071 originally used the named variant.)
const CaseSearch = lazyWithRetry(() => import('@/enterprise/pages/CaseSearch'));
const Marketplace = lazyWithRetryNamed(() => import('@/pages/Marketplace'), 'Marketplace');
// NAN-1111: AgentEnrichmentDetail (and the only provider it dispatched,
// VirusTotal) sunset to the marketplace path; the route is now handled by
// LegacyAgentEnrichmentRedirect below. The lazy import is intentionally
// removed alongside the deletion of the file.
// NAN-4941: the retired ingestion pages redirect into Log Sources.
const LegacyCredentialRedirect = lazyWithRetryNamed(() => import('@/pages/LegacyIngestionRedirects'), 'LegacyCredentialRedirect');
const LegacySourceConfigRedirect = lazyWithRetryNamed(() => import('@/pages/LegacyIngestionRedirects'), 'LegacySourceConfigRedirect');
const LegacyCredentialNewRedirect = lazyWithRetryNamed(() => import('@/pages/LegacyIngestionRedirects'), 'LegacyCredentialNewRedirect');
const LegacyPullFeedsRedirect = lazyWithRetryNamed(() => import('@/pages/LegacyIngestionRedirects'), 'LegacyPullFeedsRedirect');
const ConnectorFeeds = lazyWithRetryNamed(() => import('@/pages/ConnectorFeeds'), 'ConnectorFeeds');
const ConnectSource = lazyWithRetryNamed(() => import('@/pages/ConnectSource'), 'ConnectSource');
// NAN-998: Upload.tsx is a default export — must use lazyWithRetry, not the
// Named variant. Previously crashed with React error #306 on /upload because
// module['Upload'] was undefined.
const Upload = lazyWithRetry(() => import('@/pages/Upload'));
const LookupTables = lazyWithRetryNamed(() => import('@/pages/LookupTables'), 'LookupTables');
const LookupTableCreate = lazyWithRetryNamed(() => import('@/pages/LookupTableCreate'), 'LookupTableCreate');
const LookupTableView = lazyWithRetryNamed(() => import('@/pages/LookupTableView'), 'LookupTableView');
const Notebooks = lazyWithRetryNamed(() => import('@/enterprise/pages/Notebooks'), 'Notebooks');
// Placeholder lazy-loader removed with NAN-1008 (/help now redirects to /docs).
const SiemHealth = lazyWithRetryNamed(() => import('@/pages/SiemHealth'), 'SiemHealth');
const SourceConfigurationDetail = lazyWithRetry(() => import('@/pages/SourceConfigurationDetail'));

// ============================================================================
// LAZY IMPORTS - Settings pages
// ============================================================================
const SettingsLandingPage = lazyWithRetryNamed(() => import('@/pages/Settings/SettingsLanding'), 'SettingsLanding');
const MelodSettings = lazyWithRetryNamed(() => import('@/enterprise/pages/Settings/MelodSettings'), 'MelodSettings');
const RetentionSettings = lazyWithRetryNamed(() => import('@/pages/Settings/RetentionSettings'), 'RetentionSettings');
const RiskSettings = lazyWithRetryNamed(() => import('@/enterprise/pages/Settings/RiskSettings'), 'RiskSettings');
const AgentLaneSettings = lazyWithRetryNamed(() => import('@/enterprise/pages/Settings/AgentLaneSettings'), 'AgentLaneSettings');
const OidcProvidersPage = lazyWithRetryNamed(() => import('@/enterprise/pages/Settings/OidcProviders'), 'OidcProvidersPage');
const AuditLogPage = lazyWithRetryNamed(() => import('@/pages/Settings/AuditLog'), 'AuditLogPage');
const AccessControlPage = lazyWithRetryNamed(() => import('@/pages/Settings/AccessControl'), 'AccessControlPage');
const PrevalenceSettings = lazyWithRetryNamed(() => import('@/pages/Settings/PrevalenceSettings'), 'PrevalenceSettings');
const CaseSettings = lazyWithRetryNamed(() => import('@/enterprise/pages/Settings/CaseSettings'), 'CaseSettings');
const QueueSettings = lazyWithRetryNamed(() => import('@/enterprise/pages/Settings/QueueSettings'), 'QueueSettings');
const UserSettings = lazyWithRetryNamed(() => import('@/pages/Settings/UserSettings'), 'UserSettings');
const BrandingSettings = lazyWithRetryNamed(() => import('@/pages/Settings/BrandingSettings'), 'BrandingSettings');
const NotificationSettings = lazyWithRetryNamed(() => import('@/pages/Settings/NotificationSettings'), 'NotificationSettings');
const SearchSettings = lazyWithRetryNamed(() => import('@/pages/Settings/SearchSettings'), 'SearchSettings');
const EtchSettings = lazyWithRetryNamed(() => import('@/pages/Settings/EtchSettings'), 'EtchSettings');
const GitIntegrationSettings = lazyWithRetryNamed(() => import('@/pages/Settings/GitIntegrationSettings'), 'GitIntegrationSettings');
const SourceScopes = lazyWithRetryNamed(() => import('@/pages/Settings/SourceScopes'), 'SourceScopes');
const LookupUrls = lazyWithRetryNamed(() => import('@/pages/Settings/LookupUrls'), 'LookupUrls');
const GdprAnonymization = lazyWithRetryNamed(() => import('@/pages/Settings/GdprAnonymization'), 'GdprAnonymizationPage');
const LicenseSettings = lazyWithRetryNamed(() => import('@/enterprise/pages/Settings/License'), 'LicenseSettings');
const SystemUpdates = lazyWithRetryNamed(() => import('@/enterprise/pages/Settings/SystemUpdates'), 'SystemUpdates');
const EvidencePack = lazyWithRetryNamed(() => import('@/enterprise/pages/EvidencePack'), 'EvidencePack');

// Pages worth fetching before the click: the rails' links and what they lead to.
// Nothing here grants access; a path missing here only loads on click.
registerPages({
  '/': Dashboard,
  '/getting-started': OnboardingWizard,
  '/search': Search,
  '/dashboards': Dashboards,
  '/dashboards/:id': DashboardView,
  '/reports': Reports,
  '/alerts': Alerts,
  '/alerts/:id': AlertDetail,
  '/observability': ObservabilityConsole,
  '/observability/:tab': ObservabilityConsole,
  '/inbox': CaseInvestigate,
  '/cases/search': CaseSearch,
  '/cases/:id': CaseDetail,
  '/notebooks': Notebooks,
  '/notebooks/:id': NotebookDetail,
  '/risk': Risk,
  '/baselines': Baselines,
  '/prevalence': Baselines,
  '/platform/health': SiemHealth,
  '/rules': Rules,
  '/rules/editor': RuleEditorRedesign,
  '/rules/editor/:id': RuleEditorRedesign,
  '/rules/:id/matches': Matches,
  '/rules/repositories': RuleRepositories,
  '/rules/lookup-tables': LookupTables,
  '/rules/ioc-lists': IocLists,
  '/rules/coverage': MitreCoverage,
  '/rules/tuning': TuningDashboard,
  '/rules/ideas': HuntRuleIdeasRoute,
  '/hunts': HuntsListRoute,
  '/hunts/leads': HuntLeadsRoute,
  '/hunts/escalations': HuntEscalationsRoute,
  '/hunts/actors': HuntActorsRoute,
  '/hunts/knowledge': HuntKnowledgeRoute,
  '/automation/runs': AutomationRunsRoute,
  '/automation/flows': AutomationFlowsRoute,
  '/automation/approvals': AutomationApprovalsRoute,
  '/automation/capabilities': AutomationCapabilitiesRoute,
  '/marketplace': Marketplace,
  '/ingestion/log-sources': LogSources,
  '/ingestion/log-sources/connect': ConnectSource,
  '/ingestion/log-sources/:id': LogSourceDetail,
  '/ingestion/pipelines': Pipelines,
  '/ingestion/migration': SiemMigrationHub,
  '/settings': SettingsLandingPage,
  '/settings/ai': MelodSettings,
  '/settings/storage': RetentionSettings,
  '/settings/access-control': AccessControlPage,
  '/settings/notifications': NotificationSettings,
});

// Helper component to wrap routes with permission checks
function PermissionRoute({
  element,
  permission,
  anyPermission,
  capability,
  openWhenLicensePaused = false,
}: {
  element: React.ReactNode;
  permission?: string;
  anyPermission?: string[];
  capability?: keyof Capabilities;
  /** See {@link CapabilityRoute}. */
  openWhenLicensePaused?: boolean;
}) {
  const guarded = capability ? (
    <CapabilityRoute capability={capability} openWhenLicensePaused={openWhenLicensePaused}>{element}</CapabilityRoute>
  ) : element;
  return (
    <ProtectedRoute permission={permission} anyPermission={anyPermission}>
      {guarded}
    </ProtectedRoute>
  );
}



function NotFoundPage() {
  const location = useLocation();
  return (
    // NAN-1934: stable hook for the E2E 404 crawler. The SPA returns HTTP 200
    // for dead routes (React decides 404 client-side), so tests/e2e/crawl-404.mjs
    // keys off this marker rather than brittle copy or HTTP status.
    <div data-testid="not-found-404" className="flex flex-col items-center justify-center h-full text-center px-6">
      <h1 className="text-[20px] font-semibold leading-tight text-foreground">Nothing here, detective</h1>
      <p className="mt-2 text-[12px] text-muted-foreground">
        The page you're looking for doesn't exist or has been moved.
      </p>
      <code className="mt-1 font-mono text-[11.5px] text-muted-foreground">{location.pathname}</code>
      <Link
        to="/"
        className="mt-4 inline-flex h-8 items-center rounded-md bg-primary px-3 text-[12px] font-medium text-primary-foreground transition-colors hover:bg-primary/90"
      >
        Back to Home
      </Link>
    </div>
  );
}

// Redirect /rules/:id to /rules/editor/:id — or, for a read-only analyst
// without detections:edit (the editor would show Access Denied), to the
// rule's matches page.
function RuleRedirect() {
  const { id } = useParams();
  const { hasPermission } = useAuth();
  const target = hasPermission('detections:edit') ? `/rules/editor/${id}` : `/rules/${id}/matches`;
  return <Navigate to={target} replace />;
}

// NAN-1070: /cases → /inbox, keeping the intent of old deep links:
// `?filter=my` opens the Mine tab, `?status=…` the Active tab.
function CasesRedirect() {
  const location = useLocation();
  return <Navigate to={inboxPathForLegacyCases(location.search)} replace />;
}

// Legacy form route → right-side flyout on the SSO list (NAN-557).
function ApiKeyEditRedirect() {
  const { id } = useParams();
  return <Navigate to={`/settings/access-control?tab=api-keys&key=${encodeURIComponent(id ?? '')}`} replace />;
}

function SsoEditRedirect() {
  const { id } = useParams();
  return <Navigate to={`/settings/oidc?provider=${encodeURIComponent(id ?? '')}`} replace />;
}

// Webhook deep links to /reports/:id → open /reports with that report expanded.
function ReportDetailRedirect() {
  const { id } = useParams();
  const target = id ? `/reports?report=${encodeURIComponent(id)}` : '/reports';
  return <Navigate to={target} replace />;
}

// Resolve `/automation` to the first Automation surface this user can open so
// partial-permission users or deployments with SOAR switched off don't hit
// Access Denied or a disabled gate.
function AutomationIndexRedirect() {
  const { capabilities } = useCapabilities();
  const { hasPermission, isDemoUser } = useAuth();
  const { soarEnabled, soarLoading } = useAutomationNav();

  if (capabilities.soar && hasPermission('soar:view') && soarLoading) {
    return <ListPageLoadingFallback />;
  }
  if (capabilities.soar && hasPermission('soar:view') && soarEnabled) {
    return <Navigate to="/automation/runs" replace />;
  }
  if (!isDemoUser && capabilities.soar && (hasPermission('settings:system') || hasPermission('soar:view'))) {
    return <Navigate to="/settings/soar" replace />;
  }
  return <Navigate to="/automation/runs" replace />;
}

// NAN-1111: the legacy /enrichments/:id deep-link used to render
// pre-marketplace per-provider Settings UIs. ThreatFox + Tor moved to the
// marketplace; NAN-2343 retired the IPinfo Lite page. NAN-4959: IPinfo Lite
// comes only from nano's signed platform feed bundle, so no native provider
// page is left and every legacy id redirects to the marketplace (to the
// matching entry when there is one).
const LEGACY_ENRICHMENT_TO_MARKETPLACE: Record<string, string> = {
  threatfox: 'threatfox',
  tor: 'tor-exit-nodes',
  tor_exit_nodes: 'tor-exit-nodes',
  ipinfo_lite: 'ipinfo_lite',
};

function LegacyEnrichmentRoute() {
  // Pure redirect: do NOT gate behind enrichments:view. A user with
  // marketplace permission but no legacy enrichments permission still
  // deserves to follow an old bookmark; the marketplace route enforces its
  // own permission downstream.
  const { id } = useParams();
  const slug = id ? LEGACY_ENRICHMENT_TO_MARKETPLACE[id] : undefined;
  return <Navigate to={slug ? `/marketplace?slug=${encodeURIComponent(slug)}` : '/marketplace'} replace />;
}

// NAN-1111: the agent-enrichment deep-link only ever dispatched
// VirusTotal, which is now a marketplace agent enrichment. Map and
// redirect; the AgentEnrichmentDetail component itself was deleted.
const LEGACY_AGENT_ENRICHMENT_TO_MARKETPLACE: Record<string, string> = {
  virustotal: 'virustotal',
};

function LegacyAgentEnrichmentRoute() {
  const { id } = useParams();
  const slug = id ? LEGACY_AGENT_ENRICHMENT_TO_MARKETPLACE[id] : undefined;
  // Unknown IDs fall back to the catalog grid rather than 404. This
  // wrapper is pure `<Navigate>` — no stateful child — which is why it
  // doesn't take `key={resetKey}` like LegacyEnrichmentRoute does. The
  // route below intentionally omits PermissionRoute for the same reason
  // as LegacyEnrichmentRoute's redirect branch: don't gate a redirect.
  return (
    <Navigate
      to={slug ? `/marketplace?slug=${encodeURIComponent(slug)}` : '/marketplace'}
      replace
    />
  );
}

// Redirect to user's preferred landing page (or onboarding for first-time users)
function ExternalRedirect({ url }: { url: string }) {
  useEffect(() => { window.location.href = url; }, [url]);
  return null;
}

const LANDING_PATHS: Record<string, string> = {
  search: '/search',
  cases: '/inbox',
  dashboards: '/dashboards',
  rules: '/rules',
};

function LandingPageRedirect() {
  const { landingPage } = useUserPreferences();
  const { isDemoUser, hasPermission } = useAuth();
  const { data: onboardingProgress, loading: onboardingLoading } = useOnboardingProgress();

  const target = LANDING_PATHS[landingPage] ?? '/';
  useEffect(() => {
    void preloadPage(target);
  }, [target]);

  // While loading onboarding state, show nothing to avoid flash
  if (onboardingLoading && !isDemoUser) return null;

  // Skip onboarding wizard for demo users — they get demo-specific hints instead.
  // Only redirect on first visit (no progress record yet) and only once per session.
  // sessionStorage flag prevents redirect loops when the user navigates back from
  // getting-started without taking any action (which would leave progress null).
  // NAN-5309: only roles that can run instance setup are sent there.
  if (shouldRedirectToSetup({
    isDemoUser,
    canRunSetup: hasPermission(INSTANCE_SETUP_PERMISSION),
    hasProgress: !!onboardingProgress,
    progressLoading: onboardingLoading,
    seenThisSession: !!sessionStorage.getItem('onboarding_seen'),
  })) {
    sessionStorage.setItem('onboarding_seen', '1');
    return <Navigate to="/getting-started" replace />;
  }

  if (target !== '/') return <Navigate to={target} replace />;
  return (
    <LoadingIconScope variant="stripes">
      <Suspense fallback={<ChartPageLoadingFallback />}><Dashboard /></Suspense>
    </LoadingIconScope>
  );
}

// Protected app routes with layout - uses useAuth so must be inside AuthProvider
// NAN-5729: the signed-in app is one user's. Keyed by user id, an in-place
// user swap (refreshAuth) unmounts every protected view and provider (notebook
// context, pages, streams) and mounts fresh ones for the new user, so no
// previous-user component state or in-flight handler survives into it.
function UserScopedProtectedAppRoutes() {
  const { user } = useAuth();
  return <ProtectedAppRoutes key={user?.id ?? 'anonymous'} />;
}

function ProtectedAppRoutes() {
  const location = useLocation();
  const resetKey = (location.state as { resetKey?: number } | null)?.resetKey;
  const tierResult = useTier();

  // Seed the editor tokenizers with the active schema's field names so OCSF
  // promoted columns get syntax highlighting everywhere (NAN-1241). Runs only
  // when authenticated (this subtree is inside ProtectedRoute); no-op under UDM.
  useRegisterSchemaHighlightFields();

  return (
    <TierProvider value={tierResult}>
    <NotebookProvider>
      <LayoutProvider>
      <PageContextProvider>
      <AppLayout>
        {/* NAN-5273: a failed page keeps the shell; resets on navigation. */}
        <RouteErrorBoundary resetKey={location.pathname}>
        <Routes>
          {/* Landing page - redirects based on user preference (default: home) */}
          <Route path="/" element={
            <PermissionRoute anyPermission={['dashboards:view', 'search:view']} element={<LandingPageRedirect />} />
          } />

          {/* Onboarding Wizard */}
          <Route path="/getting-started" element={
            <LoadingIconScope variant="nano">
              <Suspense fallback={<WizardLoadingFallback />}>
                <OnboardingWizard />
              </Suspense>
            </LoadingIconScope>
          } />

          {/* Dashboards */}
          <Route path="/dashboards" element={
            <PermissionRoute permission="dashboards:view" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <Dashboards key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/dashboards/:id" element={
            <PermissionRoute permission="dashboards:view" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<ChartPageLoadingFallback />}>
                  <DashboardView key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Scheduled reports (NAN-1793) */}
          <Route path="/reports" element={
            <PermissionRoute permission="search:view" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <Reports key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/reports/:id" element={<ReportDetailRedirect />} />

          {/* Search */}
          <Route path="/search" element={
            <PermissionRoute permission="search:view" element={
              <LoadingIconScope variant="tail">
                <Suspense fallback={<PageLoadingFallback />}>
                  <Search key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* OpenTelemetry distributed trace (NAN-1528) */}
          <Route path="/trace/:traceId" element={
            <PermissionRoute permission="search:execute" element={
              <LoadingIconScope variant="tail">
                <Suspense fallback={<PageLoadingFallback />}>
                  <TracePage key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Observability console (NAN-1536) — tabbed surface that subsumes the
              standalone NAN-1534 traces/metrics explorers. The optional :tab
              segment (services|traces|metrics|alerts|slos) drives tab + drill-in
              state; bare /observability lands on Services. */}
          <Route path="/observability" element={
            <PermissionRoute permission="search:execute" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <ObservabilityConsole key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/observability/:tab" element={
            <PermissionRoute permission="search:execute" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <ObservabilityConsole key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Rules */}
          <Route path="/rules" element={
            <PermissionRoute permission="detections:view" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <Rules key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/rules/editor" element={
            <PermissionRoute permission="detections:create" element={
              <LoadingIconScope variant="tail">
                <Suspense fallback={<EditorLoadingFallback />}>
                  <RuleEditorRedesign key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/rules/editor/new" element={
            <PermissionRoute permission="detections:create" element={
              <LoadingIconScope variant="tail">
                <Suspense fallback={<EditorLoadingFallback />}>
                  <RuleEditorRedesign key={`new-${resetKey ?? ''}`} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/rules/editor/:id" element={
            <PermissionRoute permission="detections:edit" element={
              <LoadingIconScope variant="tail">
                <Suspense fallback={<EditorLoadingFallback />}>
                  <RuleEditorRedesign key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/rules/:id/matches" element={
            <PermissionRoute permission="detections:view" element={
              <LoadingIconScope variant="tail">
                <Suspense fallback={<ChartPageLoadingFallback />}>
                  <Matches key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* NAN-1791: auto retro-hunt rules. Static "retro-hunt" segment outranks
              the `/rules/:id` dynamic route in React Router's specificity order. */}
          <Route path="/rules/retro-hunt/new" element={
            <PermissionRoute permission="detections:create" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<EditorLoadingFallback />}>
                  <RetroHunt key={`new-${resetKey ?? ''}`} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/rules/retro-hunt/:id" element={
            <PermissionRoute permission="detections:view" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<EditorLoadingFallback />}>
                  <RetroHunt key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* Redirect /rules/:id to /rules/editor/:id */}
          <Route path="/rules/:id" element={<RuleRedirect />} />

          {/* MITRE ATT&CK Coverage */}
          <Route path="/rules/coverage" element={
            <PermissionRoute permission="detections:view" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<ChartPageLoadingFallback />}>
                  <MitreCoverage />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Rule Repositories. NAN-5709: gated on the permission the
              page's own API (`GET /api/rule-repositories`) checks. */}
          <Route path="/rules/repositories" element={
            <PermissionRoute permission="rule_repositories:view" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <RuleRepositories />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* NAN-958: shareable-link alias — `/rules/marketplace` used to
              fall through to the rule-editor "Rule not found" empty state. */}
          <Route path="/rules/marketplace" element={
            <Navigate to="/rules/repositories" replace />
          } />

          {/* Parser Repositories */}
          <Route path="/ingestion/log-sources/repositories" element={
            <PermissionRoute permission="parsers:view" element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <ParserRepositories />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* AI Detection Tuning */}
          <Route path="/rules/tuning" element={
            <PermissionRoute permission="detections:view" capability="aiTuning" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<ChartPageLoadingFallback />}>
                  <TuningDashboard key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/rules/tuning/:id" element={
            <PermissionRoute permission="detections:view" capability="aiTuning" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<DetailPageLoadingFallback />}>
                  <TuningDetail key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* NAN-5850: Rule ideas live under Detections, next to AI Tuning
              (enterprise; the hunts capability gates it, open builds render
              the paid-plan stub). */}
          <Route path="/rules/ideas" element={
            <PermissionRoute permission="hunts:view" capability="hunts" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <HuntRuleIdeasRoute key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Risk */}
          <Route path="/risk" element={
            <PermissionRoute permission="risk:view" capability="risk" element={
              <LoadingIconScope variant="join">
                <Suspense fallback={<ChartPageLoadingFallback />}>
                  <Risk key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* Hunts (enterprise, NAN-5545 / NAN-5547 / NAN-5850): library,
              findings (Inbox and Decisions tabs), escalations, actors (NAN-5859),
              knowledge, profile. Static paths sort ahead of /hunts/:id and
              /hunts/leads/:id in react-router's ranking. */}
          {([
            ['/hunts', HuntsListRoute],
            ['/hunts/leads', HuntLeadsRoute],
            ['/hunts/leads/decisions', HuntDecisionsRoute],
            ['/hunts/leads/:id', HuntLeadDetailRoute],
            ['/hunts/knowledge', HuntKnowledgeRoute],
            ['/hunts/actors', HuntActorsRoute],
            ['/hunts/actors/review', HuntActorReviewRoute],
            ['/hunts/actors/:id', HuntActorDetailRoute],
            ['/hunts/escalations', HuntEscalationsRoute],
            ['/hunts/profile', HuntProfileRoute],
            ['/hunts/:id', HuntDetailRoute],
          ] as const).map(([path, Page]) => (
            <Route key={path} path={path} element={
              <PermissionRoute permission="hunts:view" capability="hunts" element={
                <LoadingIconScope variant="sweep">
                  <Suspense fallback={<ListPageLoadingFallback />}>
                    <Page key={resetKey} />
                  </Suspense>
                </LoadingIconScope>
              } />
            } />
          ))}
          {/* NAN-5850: Settings > Workspace > Hunting (enterprise). */}
          {([
            ['/settings/hunts', HuntSettingsRunnersRoute],
            ['/settings/hunts/charter', HuntSettingsCharterRoute],
            ['/settings/hunts/actors', HuntSettingsActorsRoute],
          ] as const).map(([path, Page]) => (
            <Route key={path} path={path} element={
              <PermissionRoute permission="hunts:view" capability="hunts" element={
                <LoadingIconScope variant="sweep">
                  <Suspense fallback={<SettingsLoadingFallback />}>
                    <Page key={resetKey} />
                  </Suspense>
                </LoadingIconScope>
              } />
            } />
          ))}
          {/* NAN-5850: the old hunt settings routes stay registered forever and
              land on their new homes in one hop, query string kept (Runners
              drops it). The target route carries the permission gate. Kept
              in step with LEGACY_HUNT_REDIRECTS (components/routing/redirects.ts)
              by redirects.test.tsx; /hunts/profile turns into a redirect in
              its own page (PR C). They sit after the tuple-mapped routes so the
              e2e gate parser (nano_e2e/rbac_matrix.py) reads each as a redirect. */}
          <Route path="/hunts/memory" element={<QueryPreservingRedirect to="/hunts/knowledge" />} />
          <Route path="/hunts/suppressions" element={<QueryPreservingRedirect to="/hunts/knowledge?tab=suppressions" />} />
          <Route path="/hunts/rulings" element={<QueryPreservingRedirect to="/hunts/leads/decisions" />} />
          <Route path="/hunts/runners" element={<QueryPreservingRedirect to="/settings/hunts" query="drop" />} />
          <Route path="/hunts/rule-ideas" element={<QueryPreservingRedirect to="/rules/ideas" />} />
          {/* NAN-5859: Campaigns became Actors; the API paths stay. */}
          <Route path="/hunts/campaigns" element={<QueryPreservingRedirect to="/hunts/actors" />} />
          <Route path="/hunts/campaigns/candidates" element={<QueryPreservingRedirect to="/hunts/actors/review?kind=unassigned" />} />
          <Route path="/hunts/campaigns/:id" element={<QueryPreservingRedirect to="/hunts/actors/:id" />} />
          {/* Automation (enterprise, NAN-4911 / NAN-4925): runs, flows,
              approvals, capabilities. Each route renders an "off" state
              itself; open builds render the paid-plan stub. */}
          <Route path="/automation" element={<AutomationIndexRedirect />} />
          {([
            ['/automation/runs', AutomationRunsRoute],
            ['/automation/runs/:id', AutomationRunsRoute],
            ['/automation/flows', AutomationFlowsRoute],
            ['/automation/flows/:id', AutomationFlowRoute],
            ['/automation/approvals', AutomationApprovalsRoute],
            ['/automation/approvals/:id', AutomationApprovalsRoute],
            ['/automation/capabilities', AutomationCapabilitiesRoute],
          ] as const).map(([path, Page]) => (
            <Route key={path} path={path} element={
              <PermissionRoute permission="soar:view" capability="soar" element={
                <LoadingIconScope variant="join">
                  <Suspense fallback={<ListPageLoadingFallback />}>
                    <Page key={resetKey} />
                  </Suspense>
                </LoadingIconScope>
              } />
            } />
          ))}
          {/* Settings > Workspace > Automation (SOAR + AI Case Triage). */}
          <Route path="/settings/soar" element={
            <PermissionRoute anyPermission={['settings:system', 'soar:view']} capability="soar" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <SoarSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* Legacy path redirected into Settings > Automation while preserving RBAC / edition gating. */}
          <Route path="/automation/settings" element={
            <PermissionRoute anyPermission={['settings:system', 'soar:view']} capability="soar" element={
              <QueryPreservingRedirect to="/settings/soar" />
            } />
          } />
          {/* NAN-3228: risk watchlists */}
          <Route path="/risk/watchlists" element={
            <PermissionRoute permission="risk:watchlists" capability="risk" element={
              <LoadingIconScope variant="join">
                <Suspense fallback={<ChartPageLoadingFallback />}>
                  <RiskWatchlists key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/risk" element={
            <PermissionRoute permission="risk:configure" capability="risk" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <RiskSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* NAN-5360: Agent Lane switch and agentlane tokens (enterprise).
              NAN-5880: at the license hard stop the page shows its Paused
              state, where revoke and switch-off stay available. */}
          <Route path="/settings/agentlane" element={
            <PermissionRoute permission="agentlane:manage" capability="agentLane" openWhenLicensePaused element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <AgentLaneSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* SIEM Health — settings:system matches every /api/siem-health
              handler; settings:view would land the user on an empty page
              standing in for a 403 (NAN-2357). */}
          <Route path="/platform/health" element={
            <PermissionRoute permission="settings:system" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <SiemHealth key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Unified Baselines & Rarity workspace (2.7.3-rc.1 WS-E).
              /prevalence opens the same unified page directly on the Rarity tab
              so existing links, bookmarks, and e2e tests keep working. */}
          <Route path="/baselines" element={
            <PermissionRoute permission="prevalence:view" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<ChartPageLoadingFallback />}>
                  <Baselines key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/prevalence" element={
            <PermissionRoute permission="prevalence:view" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<ChartPageLoadingFallback />}>
                  <Baselines key={resetKey} defaultTab="rarity" />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/prevalence" element={
            <PermissionRoute permission="prevalence:configure" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <PrevalenceSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Alerts — NAN-746 Phase 5 Stream B: open-core triage list. */}
          <Route path="/alerts" element={
            <PermissionRoute permission="alerts:view" element={
              <LoadingIconScope variant="join">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <Alerts key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/alerts/:id" element={
            <PermissionRoute permission="alerts:view" element={
              <LoadingIconScope variant="join">
                <Suspense fallback={<DetailPageLoadingFallback />}>
                  <AlertDetail key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Cases */}
          {/* NAN-437: /inbox lands on the investigation workspace with
              SignalInbox visible + an empty Thread pane. /cases stays as
              the table/kanban surface, reachable via the Browse-all link. */}
          <Route path="/inbox" element={
            <PermissionRoute permission="cases:view" capability="cases" element={
              <LoadingIconScope variant="join">
                <Suspense fallback={<DetailPageLoadingFallback />}>
                  <CaseInvestigate />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* NAN-1071: Case search — cross-cutting query surface. Must
              come before the /cases redirect so /cases/search matches first. */}
          <Route path="/cases/search" element={
            <PermissionRoute permission="cases:view" capability="cases" element={
              <LoadingIconScope variant="join">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <CaseSearch key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* NAN-1070: /cases is redundant with the inbox — the All tab on
              SignalInbox covers full case browsing now. Redirect rather
              than route to <Cases /> so deep-linked references migrate
              automatically. Cases.tsx stays in the tree for the moment so
              we can revive if something turns out to need it. */}
          <Route path="/cases" element={<CasesRedirect />} />
          {/* NAN-6156: legacy Playbooks retired into SOAR Automation Flows; keep redirects for bookmarks. */}
          <Route path="/playbooks" element={<Navigate to="/automation/flows" replace />} />
          <Route path="/automation/playbooks" element={<Navigate to="/automation/flows" replace />} />
          <Route path="/playbooks/new" element={<Navigate to="/automation/flows" replace />} />
          <Route path="/playbooks/repositories" element={<Navigate to="/automation/flows" replace />} />

          <Route path="/settings/cases" element={
            <PermissionRoute permission="settings:system" capability="cases" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <CaseSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/cases/queues" element={
            <PermissionRoute permission="settings:system" capability="cases" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <QueueSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/cases/:id" element={
            <PermissionRoute permission="cases:view" capability="cases" element={
              <LoadingIconScope variant="join">
                <Suspense fallback={<DetailPageLoadingFallback />}>
                  <CaseDetail key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Notebooks */}
          <Route path="/notebooks" element={
            <PermissionRoute permission="notebooks:view" capability="notebooks" element={
              <LoadingIconScope variant="join">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <Notebooks key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/notebooks/:id" element={
            <PermissionRoute permission="notebooks:view" capability="notebooks" element={
              <LoadingIconScope variant="join">
                <Suspense fallback={<DetailPageLoadingFallback />}>
                  <NotebookDetail key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />


          {/* Marketplace (top-level) */}
          <Route path="/marketplace" element={
            <PermissionRoute permission="enrichments:view" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <Marketplace key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* Legacy /enrichments → /marketplace. Deep-link routes
              (/enrichments/:id, /enrichments/agent/:id, /enrichments/custom/*)
              preserved below as redirects so old bookmarks still land
              somewhere useful (NAN-1111). Every pre-marketplace provider UI is
              now retired, IPinfo Lite included (NAN-2343). */}
          <Route path="/enrichments" element={<Navigate to="/marketplace" replace />} />
          {/* LegacyEnrichmentRoute is a pure redirect (see the wrapper). */}
          <Route path="/enrichments/:id" element={<LegacyEnrichmentRoute key={resetKey} />} />

          {/* Agent Enrichments — VirusTotal redirects to marketplace (NAN-1111).
              Pure redirect; no permission gate (marketplace enforces its own). */}
          <Route path="/enrichments/agent/:id" element={<LegacyAgentEnrichmentRoute />} />

          {/* Custom Enrichments */}
          <Route path="/enrichments/custom/new" element={
            <PermissionRoute permission="enrichments:custom:create" capability="customEnrichment" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<EditorLoadingFallback />}>
                  <CustomEnrichmentWizard key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/enrichments/custom/:id" element={
            <PermissionRoute permission="enrichments:view" capability="customEnrichment" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<EditorLoadingFallback />}>
                  <CustomEnrichmentWizard key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Custom scheduled API integrations */}
          <Route path="/integrations/custom/new" element={
            <PermissionRoute permission="log_sources:create" capability="customEnrichment" element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<EditorLoadingFallback />}>
                  <CustomIntegrationWizard key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/integrations/custom/:id" element={
            <PermissionRoute permission="log_sources:view" capability="customEnrichment" element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<EditorLoadingFallback />}>
                  <CustomIntegrationWizard key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Log Sources */}
          {/* NAN-5329: the Ingestion rail group has no page of its own. */}
          <Route path="/ingestion" element={<Navigate to="/ingestion/log-sources" replace />} />
          <Route path="/ingestion/log-sources" element={
            <PermissionRoute anyPermission={['log_sources:view', 'parsers:view']} element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <LogSources key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* Nano Pipe (NAN-4919): every edition and deployment. */}
          <Route path="/ingestion/pipelines" element={
            <PermissionRoute permission="log_sources:view" element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <Pipelines key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/ingestion/pipelines/:id" element={
            <PermissionRoute permission="log_sources:view" element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<DetailPageLoadingFallback />}>
                  <Pipelines key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* SIEM Migration Hub & Source Onboarding Tracker */}
          <Route path="/ingestion/migration" element={
            <PermissionRoute anyPermission={['log_sources:view', 'detections:view']} element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <SiemMigrationHub key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* NAN-4922: Log Sources → Credentials replaced the Ingest tokens page. */}
          <Route path="/ingestion/ingest-tokens" element={<Navigate to="/ingestion/log-sources/credentials" replace />} />
          <Route path="/ingestion/log-sources/onboarding" element={<QueryPreservingRedirect to="/ingestion/migration?tab=onboarding" />} />
          {/* NAN-6188: Unified Connect a source flow (around untouched AddFeed wizard). */}
          <Route path="/ingestion/log-sources/connect" element={
            <PermissionRoute anyPermission={['log_sources:create', 'source_configs:create']} element={
              <Suspense fallback={<WizardLoadingFallback />}>
                <ConnectSource key={resetKey} />
              </Suspense>
            } />
          } />
          <Route path="/log-sources/connect" element={
            <QueryPreservingRedirect to="/ingestion/log-sources/connect" />
          } />
          {/* NAN-4922 (main's NAN-4847): one "Add source" flow; the old Add Feed wizard route redirects into it. */}
          <Route path="/ingestion/log-sources/new" element={
            <PermissionRoute permission={sourceOnboardingPermission(location.search)} element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<WizardLoadingFallback />}>
                  <AddFeed key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/ingestion/log-sources/wizard" element={<LegacyAddDataRedirect />} />
          <Route path="/ingestion/log-sources/credentials" element={
            <PermissionRoute anyPermission={['log_sources:view', 'credentials:view']} element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <IngestCredentials key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/ingestion/log-sources/cloud-pull" element={
            <PermissionRoute anyPermission={['source_configs:view', 'credentials:view']} element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <CloudPull key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* NAN-4941: Pull feeds and source configuration detail live under Log Sources. */}
          <Route path="/ingestion/log-sources/pull-feeds" element={
            <PermissionRoute anyPermission={['log_sources:view', 'credentials:view']} element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <ConnectorFeeds key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/ingestion/log-sources/inputs/:id" element={
            <PermissionRoute permission="source_configs:view" element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<DetailPageLoadingFallback />}>
                  <SourceConfigurationDetail key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/ingestion/log-sources/:id" element={
            <PermissionRoute permission="log_sources:view" element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<DetailPageLoadingFallback />}>
                  <LogSourceDetail key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* NAN-4941: retired Credentials / Pull feeds pages → Log Sources tabs, keeping the item. */}
          <Route path="/ingestion/credentials" element={<Suspense fallback={<ListPageLoadingFallback />}><LegacyCredentialRedirect /></Suspense>} />
          <Route path="/ingestion/credentials/new" element={<Suspense fallback={<ListPageLoadingFallback />}><LegacyCredentialNewRedirect /></Suspense>} />
          <Route path="/ingestion/credentials/:id" element={<Suspense fallback={<ListPageLoadingFallback />}><LegacyCredentialRedirect /></Suspense>} />
          <Route path="/ingestion/pull-feeds" element={<Suspense fallback={<ListPageLoadingFallback />}><LegacyPullFeedsRedirect /></Suspense>} />
          <Route path="/ingestion/connector-feeds" element={<Suspense fallback={<ListPageLoadingFallback />}><LegacyPullFeedsRedirect /></Suspense>} />

          {/* Upload & Lookup */}
          <Route path="/upload" element={
            <PermissionRoute permission="lookup:view" element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<PageLoadingFallback />}>
                  <Upload key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/rules/ioc-lists" element={
            <PermissionRoute permission="enrichments:view" capability="iocLists" element={
              <LoadingIconScope variant="sweep">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <IocLists key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/rules/lookup-tables" element={
            <PermissionRoute permission="lookup:view" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <LookupTables key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/rules/lookup-tables/new" element={
            <PermissionRoute permission="lookup:create" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <LookupTableCreate key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/rules/lookup-tables/:name" element={
            <PermissionRoute permission="lookup:view" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<DetailPageLoadingFallback />}>
                  <LookupTableView key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Settings — landing page for the dedicated /settings shell (NAN-537).
              Visible to anyone with at least one settings:* permission. */}
          {/* The landing's gate. Kept equal to SETTINGS_LANDING_PERMISSIONS
              (settings/sections.ts) by hunting-section.test.ts; a role that
              holds none of these (e.g. hunts:view only, NAN-5850) enters the
              Settings shell at its first visible section instead. */}
          <Route path="/settings" element={
            <PermissionRoute anyPermission={['settings:view', 'settings:system', 'settings:ai', 'settings:ai_providers', 'settings:agent_models', 'settings:retention', 'settings:webhooks', 'users:view', 'groups:view', 'roles:view', 'apikeys:view', 'audit:view']} element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <SettingsLandingPage key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* Notification channels — unified Slack/Teams/PagerDuty/generic surface (NAN-1790). */}
          <Route path="/settings/notifications" element={
            <PermissionRoute permission="settings:webhooks" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <NotificationSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/search" element={
            <PermissionRoute permission="settings:system" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <SearchSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/branding" element={
            <PermissionRoute permission="settings:system" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <BrandingSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/etch" element={
            <PermissionRoute anyPermission={['settings:view', 'settings:system', 'parsers:view']} element={
              <LoadingIconScope variant="parse">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <EtchSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/git" element={
            <PermissionRoute permission="settings:system" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <GitIntegrationSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* Per-source RBAC scoping — source-visibility registry + grants (NAN-1802). */}
          <Route path="/settings/source-scopes" element={
            <PermissionRoute permission="source_scopes:view" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <SourceScopes key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/storage" element={
            <PermissionRoute permission="settings:retention" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <RetentionSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/ai" element={
            <PermissionRoute anyPermission={['settings:ai', 'settings:ai_providers', 'settings:agent_models']} capability="melod" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <MelodSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* Webhooks were absorbed into the unified Notifications surface
              (channels). Keep the old path as a redirect for existing
              deep links / bookmarks so nobody lands on the retired page. */}
          <Route path="/settings/webhooks" element={
            <Navigate to="/settings/notifications" replace />
          } />
          {/* NAN-5443: lookup URL allowlist (open core). */}
          <Route path="/settings/lookup-urls" element={
            <PermissionRoute anyPermission={['settings:view', 'settings:system']} element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <LookupUrls key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/gdpr" element={
            <PermissionRoute permission="gdpr:anonymize" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <GdprAnonymization key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* Air-gapped Import stub retired in favor of direct imports on Marketplace & License (UI-009). */}
          <Route path="/settings/airgap-import" element={
            <Navigate to="/marketplace" replace />
          } />
          {/* NAN-5382: Evidence Pack (licensed `complianceExport`); the open
              build stubs the page and hides its Settings entry. */}
          <Route path="/settings/compliance/evidence-pack" element={
            <PermissionRoute permission="compliance:export" capability="complianceExport" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <EvidencePack key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/license" element={
            <PermissionRoute permission="settings:system" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <LicenseSettings key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          <Route path="/settings/updates" element={
            <PermissionRoute permission="settings:system" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<SettingsLoadingFallback />}>
                  <SystemUpdates key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* Access Control - requires user management permissions */}
          <Route path="/settings/access-control" element={
            <PermissionRoute anyPermission={['users:view', 'groups:view', 'roles:view', 'apikeys:view', 'sessions:admin']} element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <AccessControlPage key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />

          {/* NAN-1005: bare list-view aliases — shareable links shaped like
              `/settings/access-control/groups` redirect to the canonical
              `?tab=groups` form. The `/new` and `/:id` sub-paths below are
              real routes (form pages), unchanged. */}
          <Route path="/settings/access-control/groups" element={
            <Navigate to="/settings/access-control?tab=groups" replace />
          } />
          <Route path="/settings/access-control/roles" element={
            <Navigate to="/settings/access-control?tab=roles" replace />
          } />
          <Route path="/settings/access-control/api-keys" element={
            <Navigate to="/settings/access-control?tab=api-keys" replace />
          } />
          <Route path="/settings/access-control/sso" element={
            <Navigate to="/settings/oidc" replace />
          } />
          <Route path="/settings/access-control/sessions" element={
            <Navigate to="/settings/access-control?tab=sessions" replace />
          } />

          {/* NAN-1192: the legacy GroupForm/RoleForm pages were retired — the
              dense GroupsView/RolesView create & edit inline via dialogs. Old
              deep links to the form pages redirect to the matching tab. */}
          <Route path="/settings/access-control/groups/new" element={
            <Navigate to="/settings/access-control?tab=groups" replace />
          } />
          <Route path="/settings/access-control/groups/:id" element={
            <Navigate to="/settings/access-control?tab=groups" replace />
          } />
          <Route path="/settings/access-control/roles/new" element={
            <Navigate to="/settings/access-control?tab=roles" replace />
          } />
          <Route path="/settings/access-control/roles/:id" element={
            <Navigate to="/settings/access-control?tab=roles" replace />
          } />
          {/* Legacy form routes redirect into the right-side flyout (NAN-557). */}
          <Route path="/settings/access-control/sso/new" element={
            <Navigate to="/settings/oidc?provider=new" replace />
          } />
          <Route path="/settings/access-control/sso/:id" element={
            <SsoEditRedirect />
          } />
          {/* NAN-5329: the standalone API key form (old bubbly style, its own
              reveal modal) is retired; create / edit live in the dense
              Access Control > API keys tab, with one reveal-once card for
              create and rotate. */}
          <Route path="/settings/access-control/api-keys/new" element={
            <Navigate to="/settings/access-control?tab=api-keys&new=1" replace />
          } />
          <Route path="/settings/access-control/api-keys/:id" element={
            <ApiKeyEditRedirect />
          } />

          {/* NAN-1192: legacy standalone list pages retired in favour of the
              dense Access Control tabbed surface. */}
          <Route path="/settings/users" element={
            <Navigate to="/settings/access-control?tab=users" replace />
          } />
          <Route path="/settings/groups" element={
            <Navigate to="/settings/access-control?tab=groups" replace />
          } />
          <Route path="/settings/roles" element={
            <Navigate to="/settings/access-control?tab=roles" replace />
          } />
          {/* NAN-3378: gated on capabilities.sso — open builds have no
              OIDC API, so render a notice instead of a page that 404s. */}
          <Route path="/settings/oidc" element={
            <PermissionRoute permission="settings:system" capability="sso" element={
              <LoadingIconScope variant="stripes">
                <SsoRouteGate>
                  <Suspense fallback={<ListPageLoadingFallback />}>
                    <OidcProvidersPage key={resetKey} />
                  </Suspense>
                </SsoRouteGate>
              </LoadingIconScope>
            } />
          } />
          {/* NAN-1005: `/settings/sso` is the spec'd path; the canonical
              implementation lives at /settings/oidc (which carries the gate). */}
          <Route path="/settings/sso" element={
            <Navigate to="/settings/oidc" replace />
          } />
          <Route path="/settings/api-keys" element={
            <Navigate to="/settings/access-control?tab=api-keys" replace />
          } />
          <Route path="/settings/sessions" element={
            <Navigate to="/settings/access-control?tab=sessions" replace />
          } />
          <Route path="/settings/audit" element={
            <PermissionRoute permission="audit:view" element={
              <LoadingIconScope variant="stripes">
                <Suspense fallback={<ListPageLoadingFallback />}>
                  <AuditLogPage key={resetKey} />
                </Suspense>
              </LoadingIconScope>
            } />
          } />
          {/* NAN-1005: `/settings/audit-log` was the spec'd path; canonical
              implementation lives at /settings/audit. */}
          <Route path="/settings/audit-log" element={
            <Navigate to="/settings/audit" replace />
          } />

          {/* NAN-4941: retired Source Configs page → Cloud pull; a config opens under Log Sources. */}
          <Route path="/ingestion/source-configurations" element={<Suspense fallback={<ListPageLoadingFallback />}><LegacySourceConfigRedirect /></Suspense>} />
          <Route path="/ingestion/source-configurations/:id" element={<Suspense fallback={<DetailPageLoadingFallback />}><LegacySourceConfigRedirect /></Suspense>} />

          {/* User Settings - accessible to all authenticated users */}
          <Route path="/settings/user" element={
            <LoadingIconScope variant="stripes">
              <Suspense fallback={<SettingsLoadingFallback />}>
                <UserSettings key={resetKey} />
              </Suspense>
            </LoadingIconScope>
          } />

          {/* Docs - redirect to external docs site */}
          <Route path="/docs" element={
            <ExternalRedirect url="https://nano.rs/docs/" />
          } />
          {/* NAN-1008: `/help` had no inbound links anywhere in the app —
              just a leftover placeholder stub. Route removed entirely so
              the global 404 catch-all handles stale bookmarks. */}

          {/* 404 catch-all */}
          {/* NAN-5798: e2e/dev builds with a DSN and the test trigger only (build-time; absent otherwise). */}
          {SENTRY_TEST_TRIGGER && <Route path={SENTRY_TEST_PATH} element={<SentryTestThrow />} />}
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
        </RouteErrorBoundary>
      </AppLayout>
      </PageContextProvider>
      </LayoutProvider>
    </NotebookProvider>
    </TierProvider>
  );
}

/** NAN-4606: pivt panel runs and action cards never outlive the session.
    Only meloD deployments have panel runs to clear. */
function PivtSessionBinding() {
  const { capabilities } = useCapabilities();
  return capabilities.melod ? <PivtSessionGuard /> : null;
}

function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        {/* NAN-5698: one app-wide provider so no Tooltip can crash a route. */}
        <TooltipProvider>
        <BrowserRouter basename={getEnclaveBasePath() || undefined}>
          <CapabilitiesProvider>
          <AuthProvider>
            {/* NAN-4606: pivt runs and action cards never outlive the session. */}
            <PivtSessionBinding />
            {/* NAN-5706: per-user cached lists never outlive the session. */}
            <SessionQueryCacheGuard />
            <UserPreferencesProvider>
              <SetupRedirect>
                <Routes>
                {/* Public routes - outside ProtectedRoute */}
                <Route path="/login" element={<LoadingIconScope variant="nano"><Login /></LoadingIconScope>} />
                <Route path="/invite" element={<LoadingIconScope variant="nano"><AcceptInvite /></LoadingIconScope>} />
                <Route path="/mfa-setup" element={<LoadingIconScope variant="nano"><MfaSetup /></LoadingIconScope>} />
                <Route path="/demo" element={<LoadingIconScope variant="nano"><Demo /></LoadingIconScope>} />
                <Route path="/d/:token" element={<LoadingIconScope variant="nano"><DemoClaim /></LoadingIconScope>} />
                <Route path="/denied" element={<Denied />} />
                <Route path="/setup" element={<LoadingIconScope variant="nano"><Setup /></LoadingIconScope>} />
                <Route path="/auth/callback/:provider" element={
                  <LoadingIconScope variant="nano">
                    <CapabilityRoute capability="sso"><AuthCallback /></CapabilityRoute>
                  </LoadingIconScope>
                } />

                {/* Protected routes - require authentication */}
                <Route
                  path="/*"
                  element={
                    <ProtectedRoute>
                      <UserScopedProtectedAppRoutes />
                    </ProtectedRoute>
                  }
                />
              </Routes>
              </SetupRedirect>
              <Toaster />
              {/* NAN-5253: Help > Report a bug / Get support, from any shell. */}
              <SupportDialogHost />
              <Suspense fallback={null}>
                <EnrichSheetHost />
              </Suspense>
            </UserPreferencesProvider>
          </AuthProvider>
          </CapabilitiesProvider>
        </BrowserRouter>
        </TooltipProvider>
      </ThemeProvider>
    </QueryClientProvider>
  );
}

export default App;
