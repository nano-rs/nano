// SPDX-License-Identifier: AGPL-3.0-or-later

import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Term } from '@/components/ui/term';
import { api } from '@/lib/api';
import { INGEST_TOKENS_QUERY_KEY, type IngestToken } from '@/lib/api/ingest-tokens';
import {
  CONNECT_STATUS_QUERY_KEY,
  UNASSIGNED_SOURCES_QUERY_KEY,
  type UnassignedSource,
} from '@/lib/api/log-source-connect';

/** The same alphabet the server accepts for a source key. */
export const SOURCE_KEY_RE = /^[a-z0-9][a-z0-9_.-]{0,99}$/;

export type ConvertUnassignedTarget =
  | { kind: 'key'; source: UnassignedSource }
  | { kind: 'token'; token: IngestToken };

export function ConvertUnassignedDialog({
  target,
  onClose,
}: {
  target: ConvertUnassignedTarget | null;
  onClose: () => void;
}) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const initialKey = target?.kind === 'key' ? target.source.route_key : '';
  const [key, setKey] = useState(initialKey);
  const [name, setName] = useState(initialKey);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!target) return null;
  const keyValid = SOURCE_KEY_RE.test(key);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const result = await api.logSourceConnect.convert({
        route_key: key,
        name: name.trim() || undefined,
        credential_id: target.kind === 'token' ? target.token.credential_id : undefined,
      });
      void queryClient.invalidateQueries({ queryKey: UNASSIGNED_SOURCES_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: INGEST_TOKENS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: ['log-sources'] });
      onClose();
      // Continue at Parse: the received events become the parser's samples.
      navigate(`/ingestion/log-sources/new?source_id=${encodeURIComponent(result.log_source.id)}&stage=parse`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not create the source');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="text-[14px]">
            {target.kind === 'key' ? 'Create source from unassigned data' : 'Assign token to a new source'}
          </DialogTitle>
          <DialogDescription className="text-[11.5px]">
            {target.kind === 'key'
              ? 'Creates a draft source with this key. No token changes: senders keep their configuration and their events land in the new source.'
              : `Creates a draft source and binds ${target.token.name} (${target.token.token_prefix}…) to it. Same token value: the sender's configuration stays valid.`}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <label className="block space-y-1">
            <span className="text-[11px] font-medium text-foreground/80">
              <Term nested id="source-key">Source key</Term>
            </span>
            <Input
              value={key}
              disabled={target.kind === 'key'}
              onChange={(e) => setKey(e.target.value.toLowerCase())}
              className="h-8 font-mono text-[12px]"
              data-testid="convert-key"
            />
            {!keyValid && key && (
              <span className="text-[11px] text-destructive">
                Lowercase letters, digits, _ - . ; start with a letter or digit.
              </span>
            )}
          </label>
          <label className="block space-y-1">
            <span className="text-[11px] font-medium text-foreground/80">Name</span>
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="h-8 text-[12px]"
              data-testid="convert-name"
            />
          </label>
          {error && (
            <div role="alert" className="text-[11px] text-destructive" data-testid="convert-error">
              {error}
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" size="sm" className="h-8 text-[12px]" onClick={onClose}>
            Cancel
          </Button>
          <Button
            size="sm"
            className="h-8 text-[12px]"
            disabled={busy || !keyValid}
            onClick={() => void submit()}
            data-testid="convert-submit"
          >
            {busy ? 'Creating…' : 'Create source'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
