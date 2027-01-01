// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * CodeMirror-based search query editor
 * Designed to replace the textarea+overlay in SearchQueryInput
 * with CodeMirror syntax highlighting while maintaining visual parity
 */
import React, { useRef, useEffect, useImperativeHandle, useCallback, useLayoutEffect, useState } from 'react';
import { EditorState, Extension, Compartment, Prec } from '@codemirror/state';
import { EditorView, keymap, lineNumbers, highlightActiveLineGutter, placeholder as placeholderExt } from '@codemirror/view';
import { defaultKeymap, history, historyKeymap, insertNewlineAndIndent } from '@codemirror/commands';
import { bracketMatching } from '@codemirror/language';
import { closeBrackets, closeBracketsKeymap, completionStatus, startCompletion, acceptCompletion } from '@codemirror/autocomplete';
import { syntaxHighlighting, HighlightStyle } from '@codemirror/language';
import { tags } from '@lezer/highlight';

import { sql, StandardSQL } from '@codemirror/lang-sql';
import { queryLanguage } from './query-language';
import { searchBarTheme, searchBarSyntaxTheme } from './search-bar-theme';
import { searchAutocomplete } from './search-autocomplete';

/**
 * Plain highlight style that neutralizes all syntax coloring for AI mode.
 * Every token renders in the default foreground with normal weight/style.
 */
const plainHighlightStyle = HighlightStyle.define([
  { tag: tags.comment, color: 'inherit', fontStyle: 'normal' },
  { tag: tags.lineComment, color: 'inherit', fontStyle: 'normal' },
  { tag: tags.blockComment, color: 'inherit', fontStyle: 'normal' },
  { tag: tags.string, color: 'inherit' },
  { tag: tags.number, color: 'inherit' },
  { tag: tags.keyword, color: 'inherit', fontWeight: 'normal' },
  { tag: tags.operatorKeyword, color: 'inherit', fontWeight: 'normal' },
  { tag: tags.function(tags.variableName), color: 'inherit', fontWeight: 'normal' },
  { tag: tags.operator, color: 'inherit' },
  { tag: tags.compareOperator, color: 'inherit' },
  { tag: tags.arithmeticOperator, color: 'inherit' },
  { tag: tags.separator, color: 'inherit', fontWeight: 'normal' },
  { tag: tags.regexp, color: 'inherit', fontWeight: 'normal' },
  { tag: tags.propertyName, color: 'inherit', fontWeight: 'normal' },
  { tag: tags.special(tags.propertyName), color: 'inherit', fontWeight: 'normal' },
  { tag: tags.variableName, color: 'inherit' },
  { tag: tags.bool, color: 'inherit', fontWeight: 'normal' },
]);

/**
 * Cursor coordinates for dropdown positioning
 */
export interface CursorCoords {
  x: number;
  y: number;
  lineHeight: number;
}

/**
 * Editor ref methods
 */
export interface SearchQueryEditorRef {
  focus: () => void;
  getValue: () => string;
  setValue: (value: string) => void;
  getCursorCoords: () => CursorCoords | null;
  getCursorPosition: () => number;
  setCursorPosition: (pos: number) => void;
}

/**
 * Editor props
 */
export interface SearchQueryEditorProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  aiMode?: boolean;
  /** When true, use SQL syntax highlighting instead of nPL */
  sqlMode?: boolean;
  /** Called for keyboard events - return true to prevent CodeMirror from handling */
  onKeyDown?: (event: KeyboardEvent, view: EditorView) => boolean;
  /** Called when cursor position changes */
  onCursorChange?: (position: number, coords: CursorCoords | null) => void;
  onFocus?: () => void;
  onBlur?: () => void;
  /** Called when Enter or Cmd/Ctrl+Enter submits the search */
  onSubmit?: () => void;
  /** Called when Tab is pressed */
  onTabPress?: () => void;
  /** Enable CodeMirror-native autocomplete. 'auto' = as-you-type, 'manual' = Ctrl+Space only, false = off */
  autocomplete?: 'auto' | 'manual' | false;
  /** Show code-editor line numbers in the left gutter (with resize-aware ghost rows). */
  showLineNumbers?: boolean;
  /** Extra caller extensions (e.g. decorations); reconfigured when the array identity changes. */
  extensions?: Extension[];
}

const EDITOR_LINE_HEIGHT = 19;
const EDITOR_CONTENT_PAD_TOP = 7;
const EDITOR_CONTENT_PAD_BOTTOM = 5;

interface GhostGutterState {
  startLine: number;
  count: number;
  topPx: number;
  widthPx: number;
}

/** CodeMirror's cross-platform search-submit shortcut. */
export const SEARCH_SUBMIT_KEY = 'Mod-Enter';

/** Shared by the key binding and its regression test. */
export function runSearchSubmit(onSubmit?: () => void): true {
  onSubmit?.();
  return true;
}

/**
 * CodeMirror-based Search Query Editor
 */
export function SearchQueryEditor({
  value,
  onChange,
  placeholder = '',
  aiMode = false,
  sqlMode = false,
  onKeyDown,
  onCursorChange,
  onFocus,
  onBlur,
  onSubmit,
  onTabPress,
  autocomplete: autocompleteProp = false,
  showLineNumbers = false,
  extensions: extraExtensions,
  ref,
}: SearchQueryEditorProps & { ref?: React.Ref<SearchQueryEditorRef> }) {
    const containerRef = useRef<HTMLDivElement>(null);
    const viewRef = useRef<EditorView | null>(null);
    const isInternalChange = useRef(false);
    const aiModeCompartment = useRef(new Compartment());
    const languageCompartment = useRef(new Compartment());
    const keymapCompartment = useRef(new Compartment());
    const autocompleteCompartment = useRef(new Compartment());
    const lineNumbersCompartment = useRef(new Compartment());
    const extraCompartment = useRef(new Compartment());
    const extraRef = useRef(extraExtensions);
    extraRef.current = extraExtensions;
    const showLineNumbersRef = useRef(showLineNumbers);
    showLineNumbersRef.current = showLineNumbers;
    const [ghostGutter, setGhostGutter] = useState<GhostGutterState>({
      startLine: 2,
      count: 0,
      topPx: 26,
      widthPx: 32,
    });

    const syncGhostGutter = useCallback(() => {
      if (!showLineNumbersRef.current) {
        setGhostGutter((prev) => (prev.count === 0 ? prev : { ...prev, count: 0 }));
        return;
      }
      const container = containerRef.current;
      const view = viewRef.current;
      if (!container || !view) return;
      const hostHeight = container.clientHeight;
      if (hostHeight <= 0) return;

      let realLinesBottom = EDITOR_CONTENT_PAD_TOP + view.state.doc.lines * EDITOR_LINE_HEIGHT;
      try {
        const lastBlock = view.lineBlockAt(view.state.doc.length);
        if (lastBlock.bottom > 0) {
          realLinesBottom = EDITOR_CONTENT_PAD_TOP + lastBlock.bottom;
        }
      } catch {
        // Fallback to line-count estimate in headless/jsdom environments
      }

      const scrollTop = view.scrollDOM?.scrollTop ?? 0;
      const available = hostHeight - realLinesBottom - EDITOR_CONTENT_PAD_BOTTOM;
      const count = scrollTop === 0 && available >= EDITOR_LINE_HEIGHT
        ? Math.floor(available / EDITOR_LINE_HEIGHT)
        : 0;
      const gutterEl = view.dom.querySelector<HTMLElement>('.cm-gutters');
      // Subtract 1px for the right border so ghost digits sit flush with CodeMirror digits
      const widthPx = gutterEl && gutterEl.offsetWidth > 1 ? gutterEl.offsetWidth - 1 : 32;
      const startLine = view.state.doc.lines + 1;
      const topPx = Math.round(realLinesBottom);

      setGhostGutter((prev) =>
        prev.startLine === startLine &&
        prev.count === count &&
        prev.topPx === topPx &&
        prev.widthPx === widthPx
          ? prev
          : { startLine, count, topPx, widthPx },
      );
    }, []);

    // Store callbacks in refs - updated synchronously via useLayoutEffect
    const callbacksRef = useRef({
      onChange,
      onKeyDown,
      onCursorChange,
      onFocus,
      onBlur,
      onSubmit,
      onTabPress,
    });

    // Update refs synchronously before paint using useLayoutEffect
    useLayoutEffect(() => {
      callbacksRef.current = {
        onChange,
        onKeyDown,
        onCursorChange,
        onFocus,
        onBlur,
        onSubmit,
        onTabPress,
      };
    });

    // Get cursor coordinates relative to container
    const getCursorCoords = useCallback((): CursorCoords | null => {
      const view = viewRef.current;
      if (!view) return null;

      const pos = view.state.selection.main.head;
      const coords = view.coordsAtPos(pos);
      if (!coords) return null;

      const containerRect = containerRef.current?.getBoundingClientRect();
      if (!containerRect) return null;

      return {
        x: coords.left - containerRect.left,
        y: coords.bottom - containerRect.top,
        lineHeight: coords.bottom - coords.top,
      };
    }, []);

    // Create update listener
    const createUpdateListener = useCallback(() => {
      return EditorView.updateListener.of((update) => {
        if (update.docChanged && !isInternalChange.current) {
          callbacksRef.current.onChange(update.state.doc.toString());
        }
        // Notify cursor position changes
        if (update.selectionSet || update.docChanged) {
          const pos = update.state.selection.main.head;
          const coords = getCursorCoords();
          callbacksRef.current.onCursorChange?.(pos, coords);
        }
        if (update.docChanged || update.geometryChanged) {
          syncGhostGutter();
        }
      });
    }, [getCursorCoords, syncGhostGutter]);

    // Create focus/blur handlers
    const createFocusHandlers = useCallback(() => {
      return EditorView.domEventHandlers({
        focus: () => {
          callbacksRef.current.onFocus?.();
          return false;
        },
        blur: () => {
          // Delay blur to allow click handlers on dropdowns to fire
          setTimeout(() => {
            callbacksRef.current.onBlur?.();
          }, 150);
          return false;
        },
      });
    }, []);

    // Create high-precedence keymap for our custom key handling
    // When CodeMirror autocomplete is active, defer Tab/Enter/Arrows to it
    const createCustomKeymap = useCallback(() => {
      return Prec.highest(keymap.of([
        // Tab - accept completion if open, trigger it if not, then fall back to parent
        {
          key: 'Tab',
          run: (view) => {
            // If autocomplete dropdown is open, accept the selected completion
            if (completionStatus(view.state) === 'active') {
              return acceptCompletion(view);
            }
            // Let parent handle (e.g. close history dropdown)
            const event = new KeyboardEvent('keydown', { key: 'Tab', shiftKey: false });
            if (callbacksRef.current.onKeyDown?.(event, view)) return true;
            // If autocomplete extension is loaded, trigger it
            startCompletion(view);
            return true;
          },
        },
        // Enter - if autocomplete open, let CM handle. Otherwise parent → submit.
        {
          key: 'Enter',
          run: (view) => {
            if (completionStatus(view.state) === 'active') return false; // let CM accept completion
            const event = new KeyboardEvent('keydown', { key: 'Enter', shiftKey: false, metaKey: false });
            if (callbacksRef.current.onKeyDown?.(event, view)) return true;
            return runSearchSubmit(callbacksRef.current.onSubmit);
          },
        },
        // Cmd/Ctrl+Enter - explicit shortcut advertised by the search UI.
        {
          key: SEARCH_SUBMIT_KEY,
          run: () => runSearchSubmit(callbacksRef.current.onSubmit),
        },
        // Shift+Enter - insert newline
        {
          key: 'Shift-Enter',
          run: insertNewlineAndIndent,
        },
        // Cmd+Shift+Enter - let parent handle (AI search shortcut)
        {
          key: 'Mod-Shift-Enter',
          run: (view) => {
            const event = new KeyboardEvent('keydown', { key: 'Enter', shiftKey: true, metaKey: true });
            return callbacksRef.current.onKeyDown?.(event, view) ?? false;
          },
        },
        // Arrow keys - if autocomplete open, let CM handle. Otherwise parent.
        {
          key: 'ArrowDown',
          run: (view) => {
            if (completionStatus(view.state) === 'active') return false;
            const event = new KeyboardEvent('keydown', { key: 'ArrowDown' });
            return callbacksRef.current.onKeyDown?.(event, view) ?? false;
          },
        },
        {
          key: 'ArrowUp',
          run: (view) => {
            if (completionStatus(view.state) === 'active') return false;
            const event = new KeyboardEvent('keydown', { key: 'ArrowUp' });
            return callbacksRef.current.onKeyDown?.(event, view) ?? false;
          },
        },
        // Escape - if autocomplete open, let CM close it. Otherwise parent.
        {
          key: 'Escape',
          run: (view) => {
            if (completionStatus(view.state) === 'active') return false;
            const event = new KeyboardEvent('keydown', { key: 'Escape' });
            return callbacksRef.current.onKeyDown?.(event, view) ?? false;
          },
        },
      ]));
    }, []);

    // Build extensions
    const getExtensions = useCallback((): Extension[] => {
      return [
        // Custom keymap with highest precedence (before default keymaps)
        keymapCompartment.current.of(createCustomKeymap()),

        // Minimal features
        history(),
        bracketMatching(),
        closeBrackets(),

        // Keymaps
        keymap.of([
          ...closeBracketsKeymap,
          ...defaultKeymap,
          ...historyKeymap,
        ]),

        // Language (switchable between nPL and SQL via compartment)
        languageCompartment.current.of(
          sqlMode
            ? sql({ dialect: StandardSQL, upperCaseKeywords: true })
            : queryLanguage
        ),
        searchBarTheme,
        syntaxHighlighting(searchBarSyntaxTheme),

        // Placeholder
        placeholder ? placeholderExt(placeholder) : [],

        // Update listener
        createUpdateListener(),

        // Focus/blur handlers
        createFocusHandlers(),

        // AI mode compartment (empty by default, reconfigured when aiMode changes)
        aiModeCompartment.current.of([]),

        // Autocomplete compartment
        autocompleteCompartment.current.of(
          autocompleteProp ? searchAutocomplete(autocompleteProp === 'auto') : []
        ),

        // Line numbers gutter compartment (enabled in Search bar query mode)
        lineNumbersCompartment.current.of(
          showLineNumbers ? [lineNumbers(), highlightActiveLineGutter()] : []
        ),

        // Allow line wrapping for multi-line queries
        EditorView.lineWrapping,

        // Caller extensions
        extraCompartment.current.of(extraRef.current ?? []),
      ].flat();
    }, [placeholder, createUpdateListener, createFocusHandlers, createCustomKeymap]);

    // Initialize editor
    useEffect(() => {
      if (!containerRef.current) return;

      const state = EditorState.create({
        doc: value,
        extensions: getExtensions(),
      });

      const view = new EditorView({
        state,
        parent: containerRef.current,
      });

      viewRef.current = view;
      prevShowLineNumbersRef.current = showLineNumbers;
      const scrollDom = view.scrollDOM;
      scrollDom.addEventListener('scroll', syncGhostGutter, { passive: true });

      let ro: ResizeObserver | null = null;
      if (typeof ResizeObserver !== 'undefined' && containerRef.current) {
        ro = new ResizeObserver(() => syncGhostGutter());
        ro.observe(containerRef.current);
      }
      requestAnimationFrame(() => syncGhostGutter());

      return () => {
        ro?.disconnect();
        scrollDom.removeEventListener('scroll', syncGhostGutter);
        view.destroy();
        viewRef.current = null;
      };
    }, []); // Only on mount

    // Handle showLineNumbers changes (e.g. toggling Natural Language mode).
    // Skip no-op mount/rerun dispatches so CodeMirror doesn't tear down and recreate
    // the gutter DOM when showLineNumbers hasn't actually changed.
    const prevShowLineNumbersRef = useRef(showLineNumbers);
    useEffect(() => {
      if (prevShowLineNumbersRef.current === showLineNumbers) return;
      prevShowLineNumbersRef.current = showLineNumbers;
      const view = viewRef.current;
      if (!view) return;
      view.dispatch({
        effects: lineNumbersCompartment.current.reconfigure(
          showLineNumbers ? [lineNumbers(), highlightActiveLineGutter()] : []
        ),
      });
      requestAnimationFrame(() => syncGhostGutter());
    }, [showLineNumbers, syncGhostGutter]);

    // Reconfigure caller extensions when they change
    useEffect(() => {
      viewRef.current?.dispatch({ effects: extraCompartment.current.reconfigure(extraExtensions ?? []) });
    }, [extraExtensions]);

    // Handle external value changes
    useEffect(() => {
      const view = viewRef.current;
      if (!view) return;

      const currentValue = view.state.doc.toString();
      if (currentValue !== value) {
        isInternalChange.current = true;
        view.dispatch({
          changes: {
            from: 0,
            to: currentValue.length,
            insert: value,
          },
        });
        isInternalChange.current = false;
      }
    }, [value]);

    // Handle aiMode changes - override syntax highlighting with plain style
    useEffect(() => {
      const view = viewRef.current;
      if (!view) return;

      view.dispatch({
        effects: aiModeCompartment.current.reconfigure(
          aiMode ? Prec.highest(syntaxHighlighting(plainHighlightStyle)) : []
        ),
      });
    }, [aiMode]);

    // Handle autocomplete prop changes
    useEffect(() => {
      const view = viewRef.current;
      if (!view) return;

      view.dispatch({
        effects: autocompleteCompartment.current.reconfigure(
          autocompleteProp ? searchAutocomplete(autocompleteProp === 'auto') : []
        ),
      });
    }, [autocompleteProp]);

    // Handle sqlMode changes - swap between nPL and SQL language
    useEffect(() => {
      const view = viewRef.current;
      if (!view) return;

      view.dispatch({
        effects: languageCompartment.current.reconfigure(
          sqlMode
            ? sql({ dialect: StandardSQL, upperCaseKeywords: true })
            : queryLanguage
        ),
      });
    }, [sqlMode]);

    // Expose ref methods
    useImperativeHandle(ref, () => ({
      focus: () => viewRef.current?.focus(),
      getValue: () => viewRef.current?.state.doc.toString() ?? '',
      setValue: (newValue: string) => {
        const view = viewRef.current;
        if (!view) return;
        isInternalChange.current = true;
        view.dispatch({
          changes: { from: 0, to: view.state.doc.length, insert: newValue },
        });
        isInternalChange.current = false;
      },
      getCursorCoords,
      getCursorPosition: () => viewRef.current?.state.selection.main.head ?? 0,
      setCursorPosition: (pos: number) => {
        const view = viewRef.current;
        if (!view) return;
        view.dispatch({
          selection: { anchor: pos },
        });
      },
    }), [getCursorCoords]);

  return (
    <div
      className="relative w-full flex-1 min-h-0 flex flex-col"
      data-ai-mode={aiMode}
      data-line-numbers={showLineNumbers ? 'true' : undefined}
    >
      <div
        ref={containerRef}
        className="w-full flex-1 min-h-0 flex flex-col"
      />
      {showLineNumbers && ghostGutter.count > 0 && (
        <div
          aria-hidden="true"
          data-testid="editor-ghost-lines"
          className="pointer-events-none select-none absolute left-0 z-[1]"
          style={{
            top: `${ghostGutter.topPx}px`,
            width: `${ghostGutter.widthPx}px`,
          }}
        >
          {Array.from({ length: ghostGutter.count }, (_, idx) => {
            const lineNum = ghostGutter.startLine + idx;
            return (
              <div key={lineNum} className="search-editor-ghost-num">
                {lineNum}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default SearchQueryEditor;
