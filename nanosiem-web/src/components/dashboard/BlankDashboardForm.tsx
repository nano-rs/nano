// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * BlankDashboardForm — the name / description / visibility fields for creating
 * an empty dashboard.
 *
 * This lives in CORE on purpose (NAN-2356). It used to be inline JSX inside
 * `@/enterprise/components/dashboard/DashboardGenerationWizard`, which meant
 * open-core builds resolved the whole wizard to a `return null` stub and every
 * create affordance on `/dashboards` became inert — the header button, both
 * density cards, and the empty state. Creating a blank dashboard is core
 * functionality; only the meloD *generation* half is enterprise.
 *
 * Controlled on purpose: the enterprise wizard resets its draft from
 * `resetWizard()` on close, and the open dialog resets on open. Owning the
 * state here would make both of those impossible without a remount hack.
 */

import { Globe, Lock } from 'lucide-react';

import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { cn } from '@/lib/utils';
import { Term } from '@/components/ui/term';

export interface BlankDashboardDraft {
  name: string;
  description: string;
  visibility: 'private' | 'public';
}

export const EMPTY_BLANK_DASHBOARD_DRAFT: BlankDashboardDraft = {
  name: '',
  description: '',
  // NAN-5328: a new dashboard starts private; the author shares it explicitly.
  visibility: 'private',
};

export interface BlankDashboardFormProps {
  draft: BlankDashboardDraft;
  onDraftChange: (draft: BlankDashboardDraft) => void;
}

export function BlankDashboardForm({
  draft,
  onDraftChange,
}: BlankDashboardFormProps) {
  const patch = (next: Partial<BlankDashboardDraft>) => onDraftChange({ ...draft, ...next });

  return (
      <div className="flex flex-col gap-4">
        <div>
          <label className="text-[11px] text-muted-foreground font-medium block mb-1.5" htmlFor="blank-dashboard-name">
            Name
          </label>
          <Input
            id="blank-dashboard-name"
            value={draft.name}
            onChange={e => patch({ name: e.target.value })}
            placeholder="e.g., Security Overview"
            className="h-8 text-[12.5px]"
          />
        </div>

        <div>
          <label className="text-[11px] text-muted-foreground font-medium block mb-1.5" htmlFor="blank-dashboard-description">
            Description
          </label>
          <Textarea
            id="blank-dashboard-description"
            value={draft.description}
            onChange={e => patch({ description: e.target.value })}
            placeholder="What does this dashboard monitor?"
            className="h-[80px] resize-none text-[12px]"
          />
        </div>

        <div>
          <label className="text-[11px] text-muted-foreground font-medium block mb-1.5">
            <Term id="dashboard-visibility">Visibility</Term>
          </label>
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              aria-pressed={draft.visibility === 'private'}
              onClick={() => patch({ visibility: 'private' })}
              className={cn(
                'h-[60px] px-3 rounded-md border text-left transition-colors flex flex-col justify-center gap-0.5',
                draft.visibility === 'private'
                  ? 'border-primary bg-primary/10'
                  : 'border-border hover:bg-foreground/[0.04]',
              )}
            >
              <div className="flex items-center gap-1.5 text-[12px] font-medium text-foreground">
                <Lock className="w-[12px] h-[12px]" strokeWidth={1.5} />
                Private
              </div>
              <p className="text-[11px] text-muted-foreground leading-[1.4]">
                Only you can view this dashboard.
              </p>
            </button>
            <button
              type="button"
              aria-pressed={draft.visibility === 'public'}
              onClick={() => patch({ visibility: 'public' })}
              className={cn(
                'h-[60px] px-3 rounded-md border text-left transition-colors flex flex-col justify-center gap-0.5',
                draft.visibility === 'public'
                  ? 'border-primary bg-primary/10'
                  : 'border-border hover:bg-foreground/[0.04]',
              )}
            >
              <div className="flex items-center gap-1.5 text-[12px] font-medium text-foreground">
                <Globe className="w-[12px] h-[12px]" strokeWidth={1.5} />
                Public
              </div>
              <p className="text-[11px] text-muted-foreground leading-[1.4]">
                Visible to anyone with dashboard access.
              </p>
            </button>
          </div>
        </div>
      </div>

  );
}

export default BlankDashboardForm;
