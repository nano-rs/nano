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
import { KeyRound, Route } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useToast } from '@/hooks/use-toast';
import {
  api,
  type ApiKeySummary,
  type PermissionInfo,
} from '@/lib/api';
import { Button } from '@/components/ui/button';
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
  SheetFooter,
} from '@/components/ui/sheet';
import { ScopeSelector } from './ScopeSelector';
import { useAuth } from '@/contexts/AuthContext';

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
      toast({ title: 'Key updated', description: `${name.trim()} · ${scopes.length} scope(s)` });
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
    <Sheet open={open} onOpenChange={(v) => !v && !saving && onClose()}>
      <SheetContent side="right" className="w-[600px] sm:max-w-[600px] p-0 gap-0 flex flex-col">
        <SheetHeader className="px-5 py-3.5 border-b border-border flex flex-row items-center gap-3 space-y-0 pr-12">
          <div className="w-8 h-8 rounded-md bg-primary/12 text-primary flex items-center justify-center shrink-0">
            <KeyRound className="w-[14px] h-[14px]" />
          </div>
          <div className="flex-1 min-w-0">
            <SheetTitle className="text-[14px] font-semibold leading-none">Edit API key</SheetTitle>
            <SheetDescription className="text-[11px] text-muted-foreground mt-1 font-mono truncate">
              {apiKey.key_prefix}…
            </SheetDescription>
          </div>
        </SheetHeader>

        <div className="overflow-y-auto scrollbar-thin px-5 py-4 flex flex-col gap-4 flex-1 min-h-0">
          {isAgentLane && (
            <div className="rounded-md border border-emerald-500/35 bg-emerald-500/5 px-3 py-2 text-[11px] text-foreground/85 flex items-start gap-2" data-testid="edit-agent-lane-notice">
              <Route className="w-[13px] h-[13px] text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" strokeWidth={1.5} />
              <div>
                <span className="font-medium text-emerald-600 dark:text-emerald-400">Agent Lane key</span>
                {' — '}queries automatically route through the isolated Agent Lane pool. This flag is permanent and{' '}
                <span className="font-mono text-[10.5px]">audit:view</span> cannot be granted.
              </div>
            </div>
          )}

          <div>
            <label className="block text-[11px] font-medium text-foreground/80 mb-1.5">Name</label>
            <input
              autoFocus
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder="e.g. ci-deploy-robot"
              className="w-full h-8 px-2.5 rounded-md border border-border bg-card text-[12px] text-foreground placeholder:text-muted-foreground/70 outline-none focus:border-primary/60"
            />
          </div>

          <div>
            <label className="block text-[11px] font-medium text-foreground/80 mb-1.5">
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
            <label className="block text-[11px] font-medium text-foreground/80 mb-1.5">Scopes</label>
            <ScopeSelector
              key={open ? apiKey.id : 'closed'}
              permissions={permissions}
              canGrant={canGrantForKey}
              initialScopes={apiKey.permissions}
              onChange={setScopes}
            />
            {auditBlocked && (
              <div className="text-[10.5px] text-yellow-500 mt-1.5" data-testid="agent-lane-audit-block">
                Agent Lane keys cannot hold <span className="font-mono">audit:view</span>. Remove it to save.
              </div>
            )}
            {unknownSelected.length > 0 && (
              <div className="text-[10.5px] text-yellow-500 mt-1.5" data-testid="unknown-scopes-block">
                Clear {unknownSelected.length === 1 ? 'the 1 scope' : `the ${unknownSelected.length} scopes`} under
                "Unknown or retired" to save this key.
              </div>
            )}
            {!scopeValid && (
              <div className="text-[10.5px] text-yellow-500 mt-1.5">
                Pick at least one scope. A key with no scopes can't call any API.
              </div>
            )}
          </div>

          <div className="text-[10.5px] text-muted-foreground/70">
            Scope changes apply at once. Rotate or recreate the key to change expiry or rate limit.
          </div>
        </div>

        <SheetFooter className="border-t border-border px-5 py-3 flex flex-row items-center gap-2 sm:justify-end space-x-0">
          <Button variant="ghost" size="sm" onClick={onClose} className="h-7 text-[11.5px]" disabled={saving}>
            Cancel
          </Button>
          <Button size="sm" onClick={handleSubmit} disabled={!canSubmit} className="h-7 text-[11.5px]">
            {saving && <LoadingIcon className="w-3 h-3" />}
            Save changes
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
