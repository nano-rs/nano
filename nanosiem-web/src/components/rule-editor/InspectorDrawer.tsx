// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-484 PR 3 — right-side Inspector drawer.
//
// Collapsed: 40px icon rail (expand + pivt / Cases / Versions entry buttons).
// Expanded: 360px panel with tab header + one of:
//   • pivt     — Triage hints (AiTriageHintsEditor)
//   • Cases    — InspectorCasesTab (case visibility + default queue)
//   • Versions — InspectorVersionsTab (plain version list; selects diff in main pane)

import { useEffect, useState, type RefObject } from 'react';
import {
  ChevronRight,
  FlaskConical,
  PanelRight,
  Shield,
  History,
} from 'lucide-react';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { cn } from '@/lib/utils';
import { useCapabilities } from '@/hooks/use-capabilities';
import { Button } from '@/components/ui/button';
import { ScrollArea } from '@/components/ui/scroll-area';
import type {
  AiTriageHints,
  CanaryEventFixture,
  CaseVisibility,
  RuleVersionResponse,
} from '@/lib/api/types';
import { AiTriageHintsEditor } from '@/enterprise/components/detection/editor/AiTriageHintsEditor';
import { InspectorCasesTab } from '@/enterprise/components/rule-editor/InspectorCasesTab';
import { InspectorCanariesTab } from './InspectorCanariesTab';
import { InspectorVersionsTab } from './InspectorVersionsTab';

type TabId = 'ai' | 'cases' | 'canaries' | 'versions';

interface InspectorDrawerProps {
  collapsed: boolean;
  onToggle: () => void;
  disabled?: boolean;

  // AI tab
  hints: AiTriageHints;
  onHintsChange: (hints: AiTriageHints) => void;
  ruleMeta: { name?: string; description?: string; query: string; mitreTactics?: string[]; mitreTechniques?: string[] };
  melodConnected?: boolean;
  ruleId?: string;
  readOnly?: boolean;

  // Cases tab
  caseVisibility: CaseVisibility;
  caseGroupIds: string[];
  caseAssignedGroupId: string | null;
  onCaseVisibilityChange: (visibility: CaseVisibility) => void;
  onCaseGroupIdsChange: (groupIds: string[]) => void;
  onCaseAssignedGroupChange: (groupId: string | null) => void;

  // Canaries tab (NAN-6444)
  canaryEvents?: CanaryEventFixture[];
  onCanaryEventsChange?: (next: CanaryEventFixture[]) => void;

  // Versions tab
  versions?: RuleVersionResponse[] | null;
  versionsLoading?: boolean;
  versionsError?: { message: string } | null;
  onRetryVersions?: () => void;
  selectedVersionId?: number | null;
  onSelectVersion?: (version: RuleVersionResponse | null) => void;
  dirty?: boolean;
  currentVersionRowRef?: RefObject<HTMLButtonElement | null>;
  /**
   * Set by the parent when an external surface (e.g. BottomTray version
   * chip) wants to focus a specific version. The drawer reacts by switching
   * to the versions tab; the inner tab consumes the id and clears it via
   * `onPendingVersionConsumed`.
   */
  pendingVersionFocusId?: number | string | null;
  onPendingVersionConsumed?: () => void;
}

function TabButton({
  active,
  onClick,
  label,
}: {
  active: boolean;
  onClick: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={cn(
        'flex-1 h-7 inline-flex items-center justify-center rounded-[4px] text-[11.5px] font-medium transition-colors',
        active ? 'bg-foreground/[0.07] text-foreground' : 'text-muted-foreground hover:text-foreground',
      )}
    >
      {label}
    </button>
  );
}

export function InspectorDrawer(props: InspectorDrawerProps) {
  const { collapsed, onToggle, disabled, pendingVersionFocusId } = props;

  // NAN-2356: the pivt and Cases tabs render enterprise components that resolve
  // to `return null` stubs in open builds. Without these gates the tab buttons
  // still appeared and opened a blank panel.
  const { capabilities } = useCapabilities();
  const showAiTab = capabilities.melod;
  const showCasesTab = capabilities.cases;

  const [tab, setTab] = useState<TabId>(showAiTab ? 'ai' : 'versions');

  // Capabilities arrive from an async fetch and start at the enterprise-everywhere
  // fallback, so a tab chosen on the first render can become hidden a moment
  // later. Fall back to Versions (always core) rather than stranding the drawer
  // on an invisible tab.
  useEffect(() => {
    if ((tab === 'ai' && !showAiTab) || (tab === 'cases' && !showCasesTab)) {
      setTab('versions');
    }
  }, [tab, showAiTab, showCasesTab]);

  // When a parent surface requests a version focus, switch to the versions
  // tab so the inner tab can pick it up. The id itself stays in parent
  // state until `InspectorVersionsTab` consumes it.
  useEffect(() => {
    if (pendingVersionFocusId != null) setTab('versions');
  }, [pendingVersionFocusId]);

  if (collapsed) {
    return (
      <aside className="w-10 bg-[var(--panel)] border-l border-border flex flex-col items-center py-2 gap-1 shrink-0">
        <button
          type="button"
          onClick={onToggle}
          disabled={disabled}
          aria-label="Expand inspector"
          className="h-8 w-8 rounded hover:bg-[color-mix(in_srgb,var(--foreground)_5%,transparent)] text-muted-foreground hover:text-foreground inline-flex items-center justify-center disabled:opacity-40"
        >
          <PanelRight className="w-4 h-4" strokeWidth={1.5} />
        </button>
        <div className="h-px w-6 bg-border my-1" />
        {showAiTab && (
          <button
            type="button"
            onClick={() => {
              if (disabled) return;
              setTab('ai');
              onToggle();
            }}
            disabled={disabled}
            title="Triage hints for pivt"
            className="h-8 w-8 rounded hover:bg-[color-mix(in_srgb,var(--foreground)_5%,transparent)] text-[var(--primary)] inline-flex items-center justify-center disabled:opacity-40"
          >
            <PivtIcon className="w-4 h-4" />
          </button>
        )}
        {showCasesTab && (
          <button
            type="button"
            onClick={() => {
              if (disabled) return;
              setTab('cases');
              onToggle();
            }}
            disabled={disabled}
            title="Case permissions"
            className="h-8 w-8 rounded hover:bg-[color-mix(in_srgb,var(--foreground)_5%,transparent)] text-muted-foreground hover:text-foreground inline-flex items-center justify-center disabled:opacity-40"
          >
            <Shield className="w-4 h-4" strokeWidth={1.5} />
          </button>
        )}
        <Button
          type="button"
          variant="ghost"
          size="icon"
          onClick={() => {
            if (disabled) return;
            setTab('canaries');
            onToggle();
          }}
          disabled={disabled}
          title="Canary attack fixtures"
          aria-label="Canary attack fixtures"
          className="text-muted-foreground hover:text-foreground"
        >
          <FlaskConical className="w-4 h-4" strokeWidth={1.5} />
        </Button>
        <button
          type="button"
          onClick={() => {
            if (disabled) return;
            setTab('versions');
            onToggle();
          }}
          disabled={disabled}
          title="Version history"
          className="h-8 w-8 rounded hover:bg-[color-mix(in_srgb,var(--foreground)_5%,transparent)] text-muted-foreground hover:text-foreground inline-flex items-center justify-center disabled:opacity-40"
        >
          <History className="w-4 h-4" strokeWidth={1.5} />
        </button>
      </aside>
    );
  }

  return (
    <aside className="w-[360px] bg-[var(--panel)] border-l border-border flex flex-col shrink-0 min-h-0">
      <div className="h-10 border-b border-border flex items-center gap-0.5 px-1.5 shrink-0">
        {showAiTab && <TabButton active={tab === 'ai'} onClick={() => setTab('ai')} label="pivt" />}
        {showCasesTab && <TabButton active={tab === 'cases'} onClick={() => setTab('cases')} label="Cases" />}
        <TabButton
          active={tab === 'canaries'}
          onClick={() => setTab('canaries')}
          label={
            props.canaryEvents && props.canaryEvents.length > 0
              ? `Canaries (${props.canaryEvents.length})`
              : 'Canaries'
          }
        />
        <TabButton active={tab === 'versions'} onClick={() => setTab('versions')} label="Versions" />
        <button
          type="button"
          onClick={onToggle}
          aria-label="Collapse inspector"
          className="h-7 w-7 shrink-0 rounded hover:bg-[color-mix(in_srgb,var(--foreground)_5%,transparent)] text-muted-foreground hover:text-foreground inline-flex items-center justify-center ml-0.5"
        >
          <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.5} />
        </button>
      </div>

      {tab === 'ai' && showAiTab && <AiTab {...props} />}
      {tab === 'cases' && showCasesTab && (
        <InspectorCasesTab
          visibility={props.caseVisibility}
          groupIds={props.caseGroupIds}
          assignedGroupId={props.caseAssignedGroupId}
          onVisibilityChange={props.onCaseVisibilityChange}
          onGroupIdsChange={props.onCaseGroupIdsChange}
          onAssignedGroupChange={props.onCaseAssignedGroupChange}
          disabled={props.readOnly || props.disabled}
        />
      )}
      {tab === 'canaries' && (
        <InspectorCanariesTab
          ruleId={props.ruleId}
          query={props.ruleMeta.query}
          canaries={props.canaryEvents ?? []}
          onChange={props.onCanaryEventsChange ?? (() => {})}
          readOnly={props.readOnly}
          disabled={props.disabled}
        />
      )}
      {tab === 'versions' && (
        <InspectorVersionsTab
          ruleId={props.ruleId}
          versions={props.versions}
          loading={props.versionsLoading}
          error={props.versionsError}
          onRetry={props.onRetryVersions}
          selectedVersionId={props.selectedVersionId}
          onSelectVersion={props.onSelectVersion}
          dirty={props.dirty}
          focusVersionId={props.pendingVersionFocusId}
          onFocusConsumed={props.onPendingVersionConsumed}
          currentRowRef={props.currentVersionRowRef}
        />
      )}
    </aside>
  );
}

function AiTab({
  hints,
  onHintsChange,
  ruleMeta,
  melodConnected,
  ruleId,
  readOnly,
}: InspectorDrawerProps) {
  return (
    <ScrollArea className="flex-1 min-h-0">
      <div className="p-3">
        <AiTriageHintsEditor
          hints={hints}
          onChange={onHintsChange}
          ruleMetadata={ruleMeta}
          melodConnected={melodConnected}
          ruleId={ruleId ?? null}
          disabled={readOnly}
        />
      </div>
    </ScrollArea>
  );
}

export { type TabId as InspectorTabId };
