// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-484 — redesigned rule editor subcomponents.
export { RuleRail } from './RuleRail';
export { EditorTopBar, type ViewMode } from './EditorTopBar';
export { CodeLens } from './CodeLens';
export { FormLens } from './FormLens';
export { FlowLens } from './FlowLens';
export { BottomTray, type RuleVersionSummary } from './BottomTray';
export { InspectorDrawer } from './InspectorDrawer';
export { InspectorCanariesTab } from './InspectorCanariesTab';
export {
  RuleVersionDiffPane,
  type CompareTarget,
  type DiffLayout,
} from './RuleVersionDiffPane';
export { TestDrawer } from './TestDrawer';
export { ValidationDetailsDialog } from './ValidationDetailsDialog';
// NewRuleAiPanel (lifted to enterprise in NAN-745) was removed in NAN-4595: drafting runs in pivt (`@detection`).
export * from './helpers';
export { ArchivedRuleBanner } from './ArchivedRuleBanner';
export { ruleEditorActionAccess, type RuleEditorActionAccess } from './rule-action-access';
