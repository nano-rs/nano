// SPDX-License-Identifier: AGPL-3.0-or-later

import { useRef, useState } from 'react';
import { Save } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { SectionLabel } from '@/components/ui/section-label';
import { Textarea } from '@/components/ui/textarea';
import { useReturnFocus } from '@/hooks/use-return-focus';

export interface SaveQueryValues {
  name: string;
  description: string;
  shared: boolean;
}

export interface SaveQueryDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The window the query reopens on (NAN-5311). A preset stays relative to now. */
  timeRangeLabel: string;
  /** Whether the user may share (`search:share`). Without it the search is saved as private. */
  canShare: boolean;
  /** Rejecting keeps the dialog open and shows the error. */
  onSave: (values: SaveQueryValues) => Promise<void>;
}

const EMPTY: SaveQueryValues = { name: '', description: '', shared: false };

/** Name and save the current search (NAN-374). Mounted while closed, so a cancelled draft is kept. */
export function SaveQueryDialog({ open, onOpenChange, timeRangeLabel, canShare, onSave }: SaveQueryDialogProps) {
  const [values, setValues] = useState(EMPTY);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const nameRef = useRef<HTMLInputElement>(null);
  const returnFocus = useReturnFocus(() => nameRef.current);
  const canSave = values.name.trim().length > 0 && !saving;

  const changeOpen = (next: boolean) => {
    // A failed save reports here, so stay open until the save is done.
    if (!next && saving) return;
    if (!next) setError(null);
    onOpenChange(next);
  };

  const save = async () => {
    if (!canSave) return;
    setSaving(true);
    setError(null);
    try {
      await onSave({ ...values, shared: canShare && values.shared });
      setValues(EMPTY);
      onOpenChange(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save the query. Try again.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent className="max-w-[480px] gap-0 p-0" data-testid="save-query-dialog" {...returnFocus}>
        <DialogHeader className="border-b border-border px-4 py-3 pr-10">
          <DialogTitle className="flex items-center gap-2 text-[13px]">
            <Save className="h-3.5 w-3.5 text-primary" strokeWidth={1.5} />
            Save query
          </DialogTitle>
          <DialogDescription className="sr-only">Name this search so you can run it again.</DialogDescription>
        </DialogHeader>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <div className="space-y-3.5 px-4 py-4">
            <div>
              <SectionLabel as="label" htmlFor="save-query-name" className="mb-1.5 block">
                Name
              </SectionLabel>
              <Input
                ref={nameRef}
                id="save-query-name"
                value={values.name}
                onChange={(e) => setValues({ ...values, name: e.target.value })}
                placeholder="e.g. Failed console logins"
              />
            </div>
            <div>
              <SectionLabel as="label" htmlFor="save-query-description" className="mb-1.5 block">
                Description <span className="font-normal text-muted-foreground/60">(optional)</span>
              </SectionLabel>
              <Textarea
                id="save-query-description"
                value={values.description}
                onChange={(e) => setValues({ ...values, description: e.target.value })}
                rows={2}
                placeholder="Short explanation for your team"
                className="min-h-0 resize-none text-[12px]"
              />
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="min-w-0 truncate text-[11px] text-muted-foreground">
                Time range{' '}
                <span className="font-mono text-[10.5px] text-foreground/80" data-testid="save-query-time-range">
                  {timeRangeLabel}
                </span>
              </span>
              {canShare && (
                <label className="inline-flex shrink-0 cursor-pointer items-center gap-2">
                  <Checkbox
                    checked={values.shared}
                    onCheckedChange={(checked) => setValues({ ...values, shared: checked === true })}
                    className="h-3.5 w-3.5"
                  />
                  <span className="text-[12px] text-foreground/80">Share with team</span>
                </label>
              )}
            </div>
            {error && (
              <p role="alert" className="m-0 text-[11.5px] text-destructive">
                {error}
              </p>
            )}
          </div>
          <DialogFooter className="border-t border-border px-4 py-3">
            <Button type="button" variant="ghost" disabled={saving} onClick={() => changeOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={!canSave}>
              {saving && <LoadingIcon variant="tail" className="h-3.5 w-3.5" />}
              Save query
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
