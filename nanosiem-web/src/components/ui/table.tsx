// SPDX-License-Identifier: AGPL-3.0-or-later

import * as React from 'react';

import { cn } from '@/lib/utils';

export type TableDensity = 'comfortable' | 'compact';

const TableDensityContext = React.createContext<TableDensity>('comfortable');
const TableHeaderContext = React.createContext<boolean>(false);

export interface TableProps extends React.TableHTMLAttributes<HTMLTableElement> {
  ref?: React.Ref<HTMLTableElement>;
  /**
   * Row density propagated to `TableHead`, `TableRow`, and `TableCell`.
   * - `'comfortable'` (default): ~44–52px rows (`py-2.5`), supports 2-line title + subtitle/metadata.
   * - `'compact'`: ~32px dense single-line tabular rows (`h-8 py-1.5`), `tabular-nums`, `whitespace-nowrap`.
   */
  density?: TableDensity;
  /**
   * Bleed the table wrapper outward by 12px (`-mx-3`) on unframed full-width tables so column text
   * stays aligned with page titles and toolbars while hover/selected fills breathe 12px past the text
   * on both outer edges.
   */
  bleed?: boolean;
  /**
   * Enable CSS container queries (`@container/table`) on the wrapper so responsive columns can hide
   * at narrow table widths (e.g. `@max-[760px]/table:hidden`).
   */
  containerQuery?: boolean;
  /** Convenience `data-testid` applied to the `<table>` element. */
  testId?: string;
  /** Extra classes applied to the outer scroll wrapper `<div>`. */
  wrapperClassName?: string;
  /** Extra classes applied to the `<table>` element (merged with `className`). */
  tableClassName?: string;
  /** Optional HTML attributes forwarded to the outer scroll wrapper `<div>`. */
  wrapperProps?: React.HTMLAttributes<HTMLDivElement>;
}

function Table({
  className,
  density = 'comfortable',
  bleed = false,
  containerQuery = false,
  testId,
  wrapperClassName,
  tableClassName,
  wrapperProps,
  ref,
  ...props
}: TableProps) {
  const { className: wrapperPropsClassName, ...restWrapperProps } = wrapperProps ?? {};
  return (
    <TableDensityContext.Provider value={density}>
      <div
        {...restWrapperProps}
        className={cn(
          'relative overflow-x-auto',
          bleed ? '-mx-3 w-[calc(100%+1.5rem)] rounded-md' : 'w-full',
          containerQuery && '@container/table',
          wrapperPropsClassName,
          wrapperClassName,
        )}
      >
        <table
          ref={ref}
          data-density={density}
          className={cn(
            'w-full border-collapse caption-bottom text-[12px]',
            density === 'compact' && 'tabular-nums',
            className,
            tableClassName,
          )}
          {...props}
          {...(testId !== undefined ? { 'data-testid': testId } : {})}
        />
      </div>
    </TableDensityContext.Provider>
  );
}

function TableHeader({
  className,
  ref,
  ...props
}: React.HTMLAttributes<HTMLTableSectionElement> & { ref?: React.Ref<HTMLTableSectionElement> }) {
  return (
    <TableHeaderContext.Provider value={true}>
      <thead
        ref={ref}
        className={cn('[&_tr]:border-b [&_tr]:border-border', className)}
        {...props}
      />
    </TableHeaderContext.Provider>
  );
}

function TableBody({
  className,
  ref,
  ...props
}: React.HTMLAttributes<HTMLTableSectionElement> & { ref?: React.Ref<HTMLTableSectionElement> }) {
  return (
    <tbody
      ref={ref}
      className={cn('[&_tr:last-child]:border-0', className)}
      {...props}
    />
  );
}

function TableFooter({
  className,
  ref,
  ...props
}: React.HTMLAttributes<HTMLTableSectionElement> & { ref?: React.Ref<HTMLTableSectionElement> }) {
  return (
    <tfoot
      ref={ref}
      className={cn(
        'border-t border-border bg-muted/50 font-medium [&>tr]:last:border-b-0',
        className,
      )}
      {...props}
    />
  );
}

export interface TableRowProps extends React.HTMLAttributes<HTMLTableRowElement> {
  ref?: React.Ref<HTMLTableRowElement>;
  /** Marks the row as clickable with pointer cursor and inset keyboard focus ring. */
  interactive?: boolean;
  /** Convenience prop setting `data-state="selected"` for canonical row selection highlighting. */
  selected?: boolean;
}

function TableRow({
  className,
  interactive,
  selected,
  ref,
  ...props
}: TableRowProps) {
  const inHeader = React.useContext(TableHeaderContext);
  const existingDataState = (props as Record<string, unknown>)['data-state'];
  const dataState =
    selected !== undefined ? (selected ? 'selected' : undefined) : (existingDataState as string | undefined);

  return (
    <tr
      ref={ref}
      {...props}
      data-state={dataState}
      className={cn(
        inHeader
          ? 'border-b border-border'
          : 'border-b border-border/60 transition-colors hover:bg-card/50 data-[state=selected]:bg-primary/[0.08] data-[state=selected]:hover:bg-primary/[0.10]',
        interactive &&
          'cursor-pointer focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring',
        className,
      )}
    />
  );
}

export interface TableHeadProps extends React.ThHTMLAttributes<HTMLTableCellElement> {
  ref?: React.Ref<HTMLTableCellElement>;
}

function TableHead({ className, ref, ...props }: TableHeadProps) {
  return (
    <th
      ref={ref}
      className={cn(
        'h-8 px-2.5 first:pl-3 last:pr-3 text-left align-middle text-[11.5px] font-medium text-muted-foreground whitespace-nowrap first:[&:has([role=checkbox])]:pr-0 [&>[role=checkbox]]:translate-y-[2px]',
        className,
      )}
      {...props}
    />
  );
}

export interface TableCellProps extends React.TdHTMLAttributes<HTMLTableCellElement> {
  ref?: React.Ref<HTMLTableCellElement>;
  /** Render literal machine values in Geist Mono with tabular numerals. */
  mono?: boolean;
  /**
   * Line-wrap control.
   * - In `'compact'` density, cells default to `whitespace-nowrap`; pass `wrap` to allow wrapping.
   * - In `'comfortable'` density, cells wrap naturally; pass `wrap={false}` for `whitespace-nowrap`.
   */
  wrap?: boolean;
}

function TableCell({ className, mono, wrap, ref, ...props }: TableCellProps) {
  const density = React.useContext(TableDensityContext);
  const nowrap = density === 'compact' ? !wrap : wrap === false;

  return (
    <td
      ref={ref}
      className={cn(
        'px-2.5 first:pl-3 last:pr-3 align-middle first:[&:has([role=checkbox])]:pr-0 [&>[role=checkbox]]:translate-y-[2px]',
        density === 'compact' ? 'h-8 py-1.5 tabular-nums' : 'py-2.5',
        nowrap && 'whitespace-nowrap',
        mono && 'font-mono text-[11.5px] tabular-nums',
        className,
      )}
      {...props}
    />
  );
}

function TableCaption({
  className,
  ref,
  ...props
}: React.HTMLAttributes<HTMLTableCaptionElement> & { ref?: React.Ref<HTMLTableCaptionElement> }) {
  return (
    <caption
      ref={ref}
      className={cn('mt-3 text-[11px] text-muted-foreground', className)}
      {...props}
    />
  );
}

export {
  Table,
  TableHeader,
  TableBody,
  TableFooter,
  TableHead,
  TableRow,
  TableCell,
  TableCaption,
};
