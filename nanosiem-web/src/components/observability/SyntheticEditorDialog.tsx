// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * SyntheticEditorDialog (NAN-1538)
 *
 * Dense create/edit form for a synthetic HTTP check. Backs the checks list in
 * SyntheticsTab. On submit it calls the parent-provided `onSubmit`
 * (api.observability.createSynthetic / updateSynthetic) with a validated
 * payload.
 *
 * Validation mirrors the backend contract: target_url must be http(s),
 * interval_secs ∈ [30, 3600], expected_status ∈ [100, 599]. The check type is
 * pinned to "http" (the only type the runner supports today).
 */

import { useEffect, useState } from 'react';

import { FormSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import type { SyntheticCheck, SyntheticCheckInput } from '@/lib/api/observability';

export interface SyntheticEditorDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** When set, the dialog edits an existing check; otherwise it creates one. */
  check?: SyntheticCheck | null;
  /**
   * Persist the form. The parent routes the payload to createSynthetic (new) or
   * updateSynthetic (edit) — the dialog only ever sends the four editable
   * fields, which are valid for both. Throws on failure (surfaced inline).
   */
  onSubmit: (input: SyntheticCheckInput) => Promise<unknown>;
}

interface FormState {
  name: string;
  target_url: string;
  intervalSecs: string;
  expectedStatus: string;
  timeoutSecs: string;
}

const EMPTY: FormState = {
  name: '',
  target_url: '',
  intervalSecs: '60',
  expectedStatus: '200',
  timeoutSecs: '10',
};

function fromCheck(c: SyntheticCheck): FormState {
  return {
    name: c.name,
    target_url: c.target_url,
    intervalSecs: c.interval_secs.toString(),
    expectedStatus: c.expected_status.toString(),
    timeoutSecs: (c.timeout_secs ?? 10).toString(),
  };
}

const FIELD_LABEL = 'text-[11.5px] font-medium text-muted-foreground';

function isHttpUrl(value: string): boolean {
  try {
    const u = new URL(value);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

export function SyntheticEditorDialog({
  open,
  onOpenChange,
  check,
  onSubmit,
}: SyntheticEditorDialogProps) {
  const editing = check != null;
  const [form, setForm] = useState<FormState>(EMPTY);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Reset the form whenever the dialog (re)opens for a different target.
  useEffect(() => {
    if (open) {
      setForm(check != null ? fromCheck(check) : EMPTY);
      setError(null);
    }
  }, [open, check]);

  const set = <K extends keyof FormState>(k: K, v: FormState[K]) =>
    setForm((f) => ({ ...f, [k]: v }));

  const intervalNum = Number(form.intervalSecs);
  const statusNum = Number(form.expectedStatus);
  const timeoutNum = Number(form.timeoutSecs);

  const urlValid = isHttpUrl(form.target_url.trim());
  const intervalValid =
    Number.isInteger(intervalNum) && intervalNum >= 30 && intervalNum <= 3600;
  const statusValid = Number.isInteger(statusNum) && statusNum >= 100 && statusNum <= 599;
  const timeoutValid = Number.isInteger(timeoutNum) && timeoutNum >= 1 && timeoutNum <= 120;
  const valid =
    form.name.trim().length > 0 && urlValid && intervalValid && statusValid && timeoutValid;

  const handleSubmit = async () => {
    if (!valid || submitting) return;
    setSubmitting(true);
    setError(null);
    const input: SyntheticCheckInput = {
      name: form.name.trim(),
      target_url: form.target_url.trim(),
      interval_secs: intervalNum,
      expected_status: statusNum,
      timeout_secs: timeoutNum,
    };
    try {
      await onSubmit(input);
      onOpenChange(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <FormSheet
      open={open}
      onOpenChange={onOpenChange}
      size="md"
      title={editing ? 'Edit check' : 'New synthetic check'}
      description="An HTTP GET probe run on a schedule."
      onSubmit={() => void handleSubmit()}
      submitLabel={editing ? 'Save changes' : 'Create check'}
      pending={submitting}
      submitDisabled={!valid}
      submitOnEnter={false}
    >
      <div className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="syn-name" className={FIELD_LABEL}>
              Name
            </Label>
            <Input
              id="syn-name"
              value={form.name}
              onChange={(e) => set('name', e.target.value)}
              placeholder="Homepage uptime"
              autoFocus
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="syn-url" className={FIELD_LABEL}>
              Target URL
            </Label>
            <Input
              id="syn-url"
              value={form.target_url}
              onChange={(e) => set('target_url', e.target.value)}
              placeholder="https://example.com/health"
              className="font-mono"
            />
            {form.target_url.trim().length > 0 && !urlValid && (
              <span className="text-[11px] text-destructive">Must be an http(s) URL.</span>
            )}
          </div>

          <div className="grid grid-cols-3 gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="syn-interval" className={FIELD_LABEL}>
                Interval (s)
              </Label>
              <Input
                id="syn-interval"
                type="number"
                inputMode="numeric"
                step="1"
                min={30}
                max={3600}
                value={form.intervalSecs}
                onChange={(e) => set('intervalSecs', e.target.value)}
                className="font-mono tabular-nums"
              />
              {form.intervalSecs.length > 0 && !intervalValid && (
                <span className="text-[11px] text-destructive">30–3600 seconds.</span>
              )}
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="syn-timeout" className={FIELD_LABEL}>
                Timeout (s)
              </Label>
              <Input
                id="syn-timeout"
                type="number"
                inputMode="numeric"
                step="1"
                min={1}
                max={120}
                value={form.timeoutSecs}
                onChange={(e) => set('timeoutSecs', e.target.value)}
                className="font-mono tabular-nums"
              />
              {form.timeoutSecs.length > 0 && !timeoutValid && (
                <span className="text-[11px] text-destructive">1–120 seconds.</span>
              )}
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="syn-status" className={FIELD_LABEL}>
                Expected status
              </Label>
              <Input
                id="syn-status"
                type="number"
                inputMode="numeric"
                step="1"
                min={100}
                max={599}
                value={form.expectedStatus}
                onChange={(e) => set('expectedStatus', e.target.value)}
                className="font-mono tabular-nums"
              />
              {form.expectedStatus.length > 0 && !statusValid && (
                <span className="text-[11px] text-destructive">100–599.</span>
              )}
            </div>
          </div>

          {error != null && (
            <Notice tone="danger" role="alert">{error}</Notice>
          )}
        </div>
    </FormSheet>
  );
}

export default SyntheticEditorDialog;
