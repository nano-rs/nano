// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Edit API Key dialog — change an existing key's name, description, and scopes
 * in place (previously the only options were create / delete).
 *
 * `PUT /api/api-keys/{id}` is a tri-state partial update (NAN-1088): omitted
 * fields are left unchanged, so we simply don't send `expires_at`/`rate_limit`.
 * Expiry/rate-limit changes are intentionally out of scope here — rotate or
 * recreate for those. A clear of the description sends an explicit `null`.
 *
 * Scope selection is delegated to the shared `ScopeSelector`.
 */

import { useEffect, useMemo, useState } from 'react';
import { Route } from 'lucide-react';
import { useToast } from '@/hooks/use-toast';
import {
  api,
  type ApiKeySummary,
  type PermissionInfo,
} from '@/lib/api';
import { ScopeSelector } from './ScopeSelector';
import { useAuth } from '@/contexts/AuthContext';
import { FormSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';

interface EditApiKeyDialogProps {
  open: boolean;
  apiKey: ApiKeySummary;
  permissions: PermissionInfo[];
  onClose: () => void;
  onSaved: () => void | Promise<void>;
}

export function EditApiKeyDialog({ open, apiKey, permissions, onClose, onSaved }: EditApiKeyDialogProps) {
  const { toast } = useToast();
  // NAN-5329: only permissions the creator holds are grantable.
  const { hasPermission } = useAuth();
  const [name, setName] = useState(apiKey.name);
  const [description, setDescription] = useState(apiKey.description ?? '');
  const [scopes, setScopes] = useState<string[]>(apiKey.permissions);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) return;
    setName(apiKey.name);
    setDescription(apiKey.description ?? '');
  }, [open, apiKey]);

  // NAN-5901: scopes the permission list no longer has (retired by a
  // migration but left on the key). The server refuses to save a key that
  // still lists them, so block Save until they are cleared rather than send a
  // request that is sure to fail. Only checked once the catalogue has loaded.
  const unknownSelected = useMemo(() => {
    if (permissions.length === 0) return [];
    const known = new Set(permissions.map(p => p.id));
    return scopes.filter(s => !known.has(s));
  }, [permissions, scopes]);

  const isAgentLane = apiKey.agent_lane === true;
  const auditBlocked = isAgentLane && scopes.includes('audit:view');
  const canGrantForKey = (permissionId: string) =>
    hasPermission(permissionId) && !(isAgentLane && permissionId === 'audit:view');

  const nameValid = name.trim().length >= 2;
  const scopeValid = scopes.length > 0;
  const canSubmit = nameValid && scopeValid && unknownSelected.length === 0 && !auditBlocked && !saving;

  const handleSubmit = async () => {
    if (!canSubmit) return;
    setSaving(true);
    try {
      await api.updateApiKey(apiKey.id, {
        name: name.trim(),
        // Explicit null clears the description; omitting expiry/rate-limit
        // leaves them unchanged (partial update — NAN-1088).
        description: description.trim() || null,
        permissions: scopes,
      });
      toast({ title: 'Key updated', description: `${name.trim()}: ${scopes.length} scope(s)` });
      await onSaved();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to update key',
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <FormSheet
      open={open}
      onOpenChange={(v) => { if (!v && !saving) onClose(); }}
      size="md"
      title="Edit API key"
      description={<span className="font-mono">{apiKey.key_prefix}…</span>}
      onSubmit={() => void handleSubmit()}
      submitOnEnter={false}
      submitLabel="Save changes"
      submitDisabled={!canSubmit}
      pending={saving}
    >
        <div className="flex flex-col gap-4">
          {isAgentLane && (
            <Notice
              data-testid="edit-agent-lane-notice"
              icon={<Route className="h-[13px] w-[13px]" strokeWidth={1.5} />}
              title="Agent Lane key"
            >
              Queries automatically route through the isolated Agent Lane pool. This flag is permanent and{' '}
              <span className="font-mono text-[11px]">audit:view</span> cannot be granted.
            </Notice>
          )}

          <div>
            <label className="block text-[12px] font-medium text-foreground mb-1.5">Name</label>
            <input
              autoFocus
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder="e.g. ci-deploy-robot"
              className="w-full h-8 px-2.5 rounded-md border border-border bg-card text-[12px] text-foreground placeholder:text-muted-foreground/70 outline-none focus:border-primary/60"
            />
          </div>

          <div>
            <label className="block text-[12px] font-medium text-foreground mb-1.5">
              Description <span className="text-muted-foreground/70 font-normal ml-1">(optional)</span>
            </label>
            <input
              value={description}
              onChange={e => setDescription(e.target.value)}
              placeholder="What is this key for?"
              className="w-full h-8 px-2.5 rounded-md border border-border bg-card text-[12px] text-foreground placeholder:text-muted-foreground/70 outline-none focus:border-primary/60"
            />
          </div>

          <div>
            <label className="block text-[12px] font-medium text-foreground mb-1.5">Scopes</label>
            <ScopeSelector
              key={open ? apiKey.id : 'closed'}
              permissions={permissions}
              canGrant={canGrantForKey}
              initialScopes={apiKey.permissions}
              onChange={setScopes}
            />
            {auditBlocked && (
              <div className="text-[11px] text-warning mt-1.5" data-testid="agent-lane-audit-block">
                Agent Lane keys cannot hold <span className="font-mono">audit:view</span>. Remove it to save.
              </div>
            )}
            {unknownSelected.length > 0 && (
              <div className="text-[11px] text-warning mt-1.5" data-testid="unknown-scopes-block">
                Clear {unknownSelected.length === 1 ? 'the 1 scope' : `the ${unknownSelected.length} scopes`} under
                "Unknown or retired" to save this key.
              </div>
            )}
            {!scopeValid && (
              <div className="text-[11px] text-warning mt-1.5">
                Pick at least one scope. A key with no scopes can't call any API.
              </div>
            )}
          </div>

          <div className="text-[11px] text-muted-foreground/70">
            Scope changes apply at once. Rotate or recreate the key to change expiry or rate limit.
          </div>
        </div>

    </FormSheet>
  );
}
