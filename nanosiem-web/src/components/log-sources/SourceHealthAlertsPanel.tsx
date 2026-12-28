// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Notice } from '@/components/ui/notice';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type {
  LogSourceHealthAlertConfig,
  UpdateLogSourceHealthAlertRequest,
} from '@/lib/api/log-sources';

const NO_CHANNEL = '__none__';

export interface SourceHealthAlertsPanelProps {
  logSourceId: string;
  canEdit: boolean;
  /** Gate GET /api/settings/webhooks on `settings:webhooks` to prevent 403s for non-admin viewers. */
  canListChannels?: boolean;
}

interface FormDraft {
  silent_enabled: boolean;
  silent_minutes: string;
  volume_anomaly_enabled: boolean;
  parse_failure_enabled: boolean;
  parse_failure_pct: string;
  notification_channel_id: string | null;
}

function toDraft(cfg: LogSourceHealthAlertConfig): FormDraft {
  return {
    silent_enabled: cfg.silent_enabled,
    silent_minutes: String(cfg.silent_minutes),
    volume_anomaly_enabled: cfg.volume_anomaly_enabled,
    parse_failure_enabled: cfg.parse_failure_enabled,
    parse_failure_pct: String(cfg.parse_failure_pct),
    notification_channel_id: cfg.notification_channel_id,
  };
}

export function SourceHealthAlertsPanel({
  logSourceId,
  canEdit,
  canListChannels = true,
}: SourceHealthAlertsPanelProps) {
  const queryClient = useQueryClient();
  const { toast } = useToast();

  const alertQuery = useQuery({
    queryKey: ['log-sources', logSourceId, 'health-alerts'],
    queryFn: () => api.getLogSourceHealthAlerts(logSourceId),
    staleTime: 30_000,
    retry: 0,
  });

  const webhooksQuery = useQuery({
    queryKey: ['settings', 'webhooks'],
    queryFn: () => api.webhooks.listWebhooks(),
    enabled: canEdit && canListChannels,
    staleTime: 60_000,
    retry: 0,
  });

  const [draft, setDraft] = useState<FormDraft | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const loadedSourceIdRef = useRef<string>(logSourceId);

  const isDirty = useMemo(() => {
    if (!draft || !alertQuery.data) return false;
    const orig = toDraft(alertQuery.data);
    return (
      draft.silent_enabled !== orig.silent_enabled ||
      draft.silent_minutes !== orig.silent_minutes ||
      draft.volume_anomaly_enabled !== orig.volume_anomaly_enabled ||
      draft.parse_failure_enabled !== orig.parse_failure_enabled ||
      draft.parse_failure_pct !== orig.parse_failure_pct ||
      draft.notification_channel_id !== orig.notification_channel_id
    );
  }, [draft, alertQuery.data]);
  const isDirtyRef = useRef(isDirty);
  isDirtyRef.current = isDirty;

  // Reset form cleanly when navigating to a different log source.
  useEffect(() => {
    if (loadedSourceIdRef.current !== logSourceId) {
      loadedSourceIdRef.current = logSourceId;
      setDraft(null);
      setValidationError(null);
    }
  }, [logSourceId]);

  // Hydrate form from server only on initial load or when the user has no unsaved edits.
  useEffect(() => {
    if (!alertQuery.data) return;
    setDraft((prev) => {
      if (prev !== null && isDirtyRef.current) return prev;
      return toDraft(alertQuery.data);
    });
    if (!isDirtyRef.current) {
      setValidationError(null);
    }
  }, [alertQuery.data]);

  // Backend rejects disabled channels and email channels on health alerts.
  const eligibleChannels = useMemo(
    () =>
      (webhooksQuery.data ?? []).filter(
        (ch) => ch.enabled && ch.channel_type?.toLowerCase() !== 'email',
      ),
    [webhooksQuery.data],
  );

  const saveMutation = useMutation({
    mutationFn: (payload: UpdateLogSourceHealthAlertRequest) =>
      api.updateLogSourceHealthAlerts(logSourceId, payload),
    onSuccess: (updated) => {
      queryClient.setQueryData(['log-sources', logSourceId, 'health-alerts'], updated);
      setDraft(toDraft(updated));
      setValidationError(null);
      toast({
        title: 'Health alerts saved',
        description: 'Notification rules updated for this log source.',
      });
    },
    onError: (err) => {
      const msg = err instanceof Error ? err.message : 'Failed to save health alerts';
      setValidationError(msg);
      toast({
        title: 'Could not save health alerts',
        description: msg,
        variant: 'destructive',
      });
    },
  });

  const handleSave = () => {
    if (!draft) return;
    const fallbackSilent = alertQuery.data?.silent_minutes ?? 60;
    const parsedSilent = Number.parseInt(draft.silent_minutes, 10);
    const silentMinutes = draft.silent_enabled
      ? parsedSilent
      : Number.isFinite(parsedSilent) && parsedSilent >= 5 && parsedSilent <= 10080
        ? parsedSilent
        : fallbackSilent;
    if (
      draft.silent_enabled &&
      (!Number.isFinite(silentMinutes) || silentMinutes < 5 || silentMinutes > 10080)
    ) {
      setValidationError('Silence window must be between 5 and 10,080 minutes.');
      return;
    }

    const fallbackParsePct = alertQuery.data?.parse_failure_pct ?? 5;
    const parsedParsePct = Number.parseFloat(draft.parse_failure_pct);
    const parsePct = draft.parse_failure_enabled
      ? parsedParsePct
      : Number.isFinite(parsedParsePct) && parsedParsePct >= 0.1 && parsedParsePct <= 100
        ? parsedParsePct
        : fallbackParsePct;
    if (
      draft.parse_failure_enabled &&
      (!Number.isFinite(parsePct) || parsePct < 0.1 || parsePct > 100)
    ) {
      setValidationError('Parse failure threshold must be between 0.1% and 100%.');
      return;
    }

    setValidationError(null);
    saveMutation.mutate({
      silent_enabled: draft.silent_enabled,
      silent_minutes: silentMinutes,
      volume_anomaly_enabled: draft.volume_anomaly_enabled,
      parse_failure_enabled: draft.parse_failure_enabled,
      parse_failure_pct: parsePct,
      notification_channel_id: draft.notification_channel_id,
    });
  };

  if (alertQuery.isLoading && !draft) {
    return (
      <section
        data-testid="source-health-alerts-panel"
        className="rounded-md border border-border bg-card/70 p-5 space-y-2 min-w-0"
      >
        <h2 className="text-[14px] font-semibold text-foreground">Tell me when</h2>
        <div className="text-[12.5px] text-muted-foreground">Loading alert settings…</div>
      </section>
    );
  }

  if (!draft) {
    return (
      <section
        data-testid="source-health-alerts-panel"
        className="rounded-md border border-border bg-card/70 p-5 space-y-2 min-w-0"
      >
        <h2 className="text-[14px] font-semibold text-foreground">Tell me when</h2>
        <div className="text-[12.5px] text-muted-foreground">
          Per-source health alerts are unavailable for this source.
        </div>
      </section>
    );
  }

  const cfg = alertQuery.data;
  const savedChannelMissing =
    draft.notification_channel_id &&
    !eligibleChannels.some((c) => c.id === draft.notification_channel_id);

  return (
    <section
      aria-label="Tell me when"
      data-testid="source-health-alerts-panel"
      className="rounded-md border border-border bg-card/70 p-5 space-y-4 min-w-0"
    >
      <h2 className="text-[14px] font-semibold text-foreground">Tell me when</h2>

      <div className="space-y-3 text-[13px] text-foreground">
        {/* Rule 1: Silence */}
        <div className="flex flex-wrap items-center gap-2">
          <Checkbox
            id="health-alert-silent-toggle"
            checked={draft.silent_enabled}
            disabled={!canEdit}
            onCheckedChange={(checked) =>
              setDraft((prev) => (prev ? { ...prev, silent_enabled: checked === true } : prev))
            }
            data-testid="health-alert-silent-toggle"
            className="h-4 w-4 shrink-0"
          />
          <label
            htmlFor="health-alert-silent-toggle"
            className="cursor-pointer select-none"
          >
            It is silent for
          </label>
          <Input
            type="number"
            min={5}
            max={10080}
            value={draft.silent_minutes}
            disabled={!canEdit || !draft.silent_enabled}
            onChange={(e) =>
              setDraft((prev) => (prev ? { ...prev, silent_minutes: e.target.value } : prev))
            }
            aria-label="Silent alert minutes"
            data-testid="health-alert-silent-minutes"
            className="h-7 w-16 px-2 text-center bg-background font-mono text-[12px] tabular-nums"
          />
          <span className="text-foreground">minutes</span>
        </div>

        {/* Rule 2: Volume anomaly */}
        <label className="flex items-center gap-2.5 cursor-pointer select-none">
          <Checkbox
            checked={draft.volume_anomaly_enabled}
            disabled={!canEdit}
            onCheckedChange={(checked) =>
              setDraft((prev) =>
                prev ? { ...prev, volume_anomaly_enabled: checked === true } : prev,
              )
            }
            data-testid="health-alert-volume-toggle"
            className="h-4 w-4 shrink-0"
          />
          <span>Volume leaves the normal range</span>
        </label>

        {/* Rule 3: Parse failure spike */}
        <div className="flex flex-wrap items-center gap-2">
          <Checkbox
            id="health-alert-parse-toggle"
            checked={draft.parse_failure_enabled}
            disabled={!canEdit}
            onCheckedChange={(checked) =>
              setDraft((prev) =>
                prev ? { ...prev, parse_failure_enabled: checked === true } : prev,
              )
            }
            data-testid="health-alert-parse-toggle"
            className="h-4 w-4 shrink-0"
          />
          <label
            htmlFor="health-alert-parse-toggle"
            className="cursor-pointer select-none"
          >
            More than
          </label>
          <Input
            type="number"
            min={0.1}
            max={100}
            step={0.1}
            value={draft.parse_failure_pct}
            disabled={!canEdit || !draft.parse_failure_enabled}
            onChange={(e) =>
              setDraft((prev) => (prev ? { ...prev, parse_failure_pct: e.target.value } : prev))
            }
            aria-label="Parse failure threshold percent"
            data-testid="health-alert-parse-pct"
            className="h-7 w-16 px-2 text-center bg-background font-mono text-[12px] tabular-nums"
          />
          <span className="text-foreground">% of events fail to parse</span>
        </div>
      </div>

      {/* Notification channel + subtle Save */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <div className="flex items-center gap-2 min-w-0 flex-1">
          <span className="text-[12.5px] font-medium text-muted-foreground shrink-0">Send to</span>
          <Select
            value={draft.notification_channel_id ?? NO_CHANNEL}
            disabled={!canEdit}
            onValueChange={(v) =>
              setDraft((prev) =>
                prev ? { ...prev, notification_channel_id: v === NO_CHANNEL ? null : v } : prev,
              )
            }
          >
            <SelectTrigger
              aria-label="Notification channel"
              data-testid="health-alert-channel-select"
              className="h-8 max-w-[220px] bg-background text-[12.5px]"
            >
              <SelectValue placeholder="Choose channel…" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={NO_CHANNEL}>In-app only</SelectItem>
              {savedChannelMissing && draft.notification_channel_id && (
                <SelectItem value={draft.notification_channel_id}>
                  {cfg?.notification_channel_name || draft.notification_channel_id}
                </SelectItem>
              )}
              {eligibleChannels.map((ch) => (
                <SelectItem key={ch.id} value={ch.id}>
                  <span>{ch.name}</span>
                  {ch.channel_type && (
                    <span className="ml-2 font-mono text-[10.5px] text-muted-foreground">
                      {ch.channel_type}
                    </span>
                  )}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {canEdit && (
          <Button
            type="button"
            variant={isDirty ? 'default' : 'outline'}
            size="sm"
            className="h-8 gap-1.5 px-3 text-[12.5px] shrink-0"
            disabled={!isDirty || saveMutation.isPending}
            onClick={handleSave}
            data-testid="health-alerts-save-btn"
          >
            {saveMutation.isPending && <LoadingIcon variant="parse" className="h-3 w-3" />}
            {saveMutation.isPending ? 'Saving…' : 'Save'}
          </Button>
        )}
      </div>

      {validationError && (
        <Notice tone="danger" role="alert">
          {validationError}
        </Notice>
      )}
    </section>
  );
}
