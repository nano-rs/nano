// SPDX-License-Identifier: AGPL-3.0-or-later

// Open-edition stub for usePivtState. PIVT (the AI assistant shell) is
// enterprise-only; in open builds AppLayout still mounts <PivtSummon> +
// <PivtShellOverlay> until the AppLayout gating in Task #17 lands, so we
// hand back a frozen no-op state object. The components themselves are
// stubbed to render nothing, so the state's only role is keeping the type
// contract whole and the keyboard shortcut handlers no-ops.

export type PivtMode = 'dock' | 'float' | 'hidden';
export type PivtDockSide = 'left' | 'right';

export interface PivtState {
  open: boolean;
  mode: PivtMode;
  dockSide: PivtDockSide;
  opacity: number;
  dockWidth: number;
  unread: number;
  notebookId: string;
  toggle: () => void;
  setOpen: (open: boolean) => void;
  setMode: (mode: PivtMode) => void;
  setDockSide: (side: PivtDockSide) => void;
  switchDockFloat: () => void;
  setOpacity: (opacity: number) => void;
  setDockWidth: (width: number) => void;
  setNotebookId: (id: string) => void;
  incrementUnread: (n?: number) => void;
  clearUnread: () => void;
}

export const MIN_DOCK_WIDTH = 320;
export const MAX_DOCK_WIDTH = 640;

const NOOP = () => {};

const STUB_STATE: PivtState = {
  open: false,
  mode: 'hidden',
  dockSide: 'right',
  opacity: 100,
  dockWidth: MIN_DOCK_WIDTH,
  unread: 0,
  notebookId: '',
  toggle: NOOP,
  setOpen: NOOP,
  setMode: NOOP,
  setDockSide: NOOP,
  switchDockFloat: NOOP,
  setOpacity: NOOP,
  setDockWidth: NOOP,
  setNotebookId: NOOP,
  incrementUnread: NOOP,
  clearUnread: NOOP,
};

export function usePivtState(): PivtState {
  return STUB_STATE;
}
