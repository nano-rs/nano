// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Edit User flyout. Replaces the legacy `pages/Settings/UserForm.tsx` route
 * (NAN-670) — Users now matches Groups / Roles / API Keys: edit happens in a
 * right-side `Sheet`, never a full-page navigation. Create flow remains
 * `InviteUserDialog`.
 *
 * SSO users: email + password are managed by the provider and rendered
 * disabled; group memberships still apply locally.
 */

import { Checkbox } from '@/components/ui/checkbox';
import { useEffect, useMemo, useState } from 'react';
import { Shield, RefreshCw, Copy, Check, AlertCircle } from 'lucide-react';
import { cn } from '@/lib/utils';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { api, type UserDetail, type GroupDetail, type UpdateUserRequest } from '@/lib/api';
import { generateSecurePassword } from '@/lib/password';
import { FormSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';
import { copyText } from '@/lib/clipboard';

interface EditUserDialogProps {
  open: boolean;
  user: UserDetail | null;
  groups: GroupDetail[];
  onClose: () => void;
  onUpdated: () => void | Promise<void>;
}

/** A group bound to the built-in (system) Admin role. */
function grantsAdmin(group: GroupDetail): boolean {
  return group.roles.some(r => r.is_system && r.name === 'Admin');
}

export function EditUserDialog({ open, user, groups, onClose, onUpdated }: EditUserDialogProps) {
  const { toast } = useToast();
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [groupIds, setGroupIds] = useState<Set<string>>(new Set());
  const [saving, setSaving] = useState(false);
  const [pwCopied, setPwCopied] = useState(false);
  const [revokeKeys, setRevokeKeys] = useState(false);
  const { user: currentUser } = useAuth();

  const ssoLocked = !!user?.oidc_provider;
  // Your own password / email change through the profile flow, which
  // re-authenticates with the current password (the API answers 409 here).
  const isSelf = !!user && !!currentUser && currentUser.id === user.id;
  const credentialsLocked = ssoLocked || isSelf;

  useEffect(() => {
    if (!open || !user) return;
    setName(user.name);
    setEmail(user.email);
    setPassword('');
    setGroupIds(new Set(user.groups.map(g => g.id)));
    setPwCopied(false);
    setRevokeKeys(false);
  }, [open, user?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const sortedGroups = useMemo(() => {
    return [...groups].sort((a, b) => a.name.localeCompare(b.name));
  }, [groups]);

  // NAN-5707: on your own account, groups that grant the built-in Admin role
  // stay checked (the API refuses removing your own administrator access).
  const lockedGroupIds = useMemo(() => {
    if (!isSelf || !user) return new Set<string>();
    const mine = new Set(user.groups.map(g => g.id));
    return new Set(groups.filter(g => mine.has(g.id) && grantsAdmin(g)).map(g => g.id));
  }, [isSelf, user, groups]);

  const toggleGroup = (id: string) => {
    if (lockedGroupIds.has(id)) return;
    setGroupIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleGenerate = () => {
    setPassword(generateSecurePassword());
    setPwCopied(false);
  };

  const handleCopy = () => {
    if (!password) return;
    void copyText(password).then((ok) => {
      if (!ok) {
        toast({ title: 'Copy failed', description: 'Select the text and copy it by hand before you close this.', variant: 'destructive' });
        return;
      }
      setPwCopied(true);
      setTimeout(() => setPwCopied(false), 1800);
    });
  };

  const nameValid = name.trim().length >= 1;
  const emailValid = credentialsLocked || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
  const canSubmit = !!user && nameValid && emailValid && !saving;

  const handleSave = async () => {
    if (!canSubmit || !user) return;
    setSaving(true);
    try {
      const request: UpdateUserRequest = {
        name: name.trim() !== user.name ? name.trim() : undefined,
        email: !credentialsLocked && email.trim() !== user.email ? email.trim() : undefined,
        password: !credentialsLocked && password ? password : undefined,
        group_ids: [...groupIds],
        revoke_api_keys: !credentialsLocked && password && revokeKeys ? true : undefined,
      };
      await api.updateUser(user.id, request);
      toast({ title: 'User updated', description: `${name.trim()} has been updated.` });
      await onUpdated();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to update user',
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
      title={user ? `Edit ${user.name}` : 'Edit user'}
      description={ssoLocked
        ? 'Profile fields are managed by SSO. Group memberships still apply locally.'
        : 'Update profile, password, and group memberships.'}
      onSubmit={() => void handleSave()}
      submitOnEnter={false}
      submitLabel="Save changes"
      submitDisabled={!canSubmit}
      pending={saving}
      footerStart={
        <span className="text-[11.5px] text-muted-foreground">
          {ssoLocked ? 'SSO manages this user, so you can only change their groups.' : 'Changes apply immediately on save.'}
        </span>
      }
    >
        <div className="flex flex-col gap-4">
          {ssoLocked && user?.oidc_provider && (
            <Notice icon={<Shield className="h-3.5 w-3.5" strokeWidth={1.5} />}>
              Authenticated via <span className="font-mono">{user.oidc_provider}</span>. Email and password are read-only here.
            </Notice>
          )}
          {user?.invite_pending && !ssoLocked && (
            <Notice tone="warning" icon={<AlertCircle className="h-3.5 w-3.5" strokeWidth={1.5} />}>
              This user has a pending invite. Changing their email revokes the current link so you can generate a fresh invite link; setting a password cancels the invite.
            </Notice>
          )}

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[12px] font-medium text-foreground mb-1.5">Name</label>
              <input
                value={name}
                onChange={e => setName(e.target.value)}
                placeholder="Jane Doe"
                className="w-full h-8 px-2.5 rounded-md border border-border bg-card text-[12px] text-foreground placeholder:text-muted-foreground/70 outline-none focus:border-primary/60"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium text-foreground mb-1.5">Email</label>
              <input
                type="email"
                value={email}
                onChange={e => setEmail(e.target.value)}
                disabled={credentialsLocked}
                placeholder="jane@example.com"
                className="w-full h-8 px-2.5 rounded-md border border-border bg-card text-[12px] text-foreground placeholder:text-muted-foreground/70 outline-none focus:border-primary/60 disabled:opacity-60 disabled:cursor-not-allowed font-mono"
              />
            </div>
          </div>

          {isSelf && !ssoLocked && (
            <p className="text-[11px] text-muted-foreground/70">
              Change your own email or password from your profile.
            </p>
          )}

          {!credentialsLocked && (
            <div>
              <div className="flex items-center gap-2 mb-1.5">
                <label className="text-[12px] font-medium text-foreground">Password</label>
                {!password && (
                  <button
                    type="button"
                    onClick={handleGenerate}
                    className="ml-auto inline-flex items-center gap-1 text-[11px] text-primary hover:text-primary/90"
                  >
                    <RefreshCw className="w-[10px] h-[10px]" />
                    Reset password
                  </button>
                )}
              </div>

              {password ? (
                <Notice tone="warning" icon={<AlertCircle className="h-3.5 w-3.5" strokeWidth={1.5} />}>
                      <div>
                        Copy this password now; it won't be shown again. Share it over a secure channel. Saving ends all of this user's sessions.
                      </div>
                      <div className="mt-2 rounded-md border border-border bg-card p-2 flex items-center gap-2 font-mono text-[11.5px] text-foreground break-all">
                        <span className="flex-1">{password}</span>
                        <button
                          type="button"
                          onClick={handleCopy}
                          className="shrink-0 inline-flex items-center gap-1 text-[11px] text-primary hover:text-primary/90"
                        >
                          {pwCopied ? <Check className="w-[11px] h-[11px]" /> : <Copy className="w-[11px] h-[11px]" />}
                          {pwCopied ? 'Copied' : 'Copy'}
                        </button>
                      </div>
                      <div className="mt-2 flex items-center gap-3">
                        <button
                          type="button"
                          onClick={handleGenerate}
                          className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground"
                        >
                          <RefreshCw className="w-[10px] h-[10px]" />
                          Regenerate
                        </button>
                        <button
                          type="button"
                          onClick={() => { setPassword(''); setPwCopied(false); setRevokeKeys(false); }}
                          className="text-[11px] text-muted-foreground hover:text-foreground"
                        >
                          Cancel reset
                        </button>
                      </div>
                      <label className="mt-2 flex items-center gap-2 text-[11px] text-foreground/80 cursor-pointer">
                        <Checkbox
                          checked={revokeKeys}
                          onCheckedChange={checked => setRevokeKeys(checked === true)}
                        />
                        Also revoke this user&apos;s API keys
                      </label>
                </Notice>
              ) : (
                <p className="text-[11px] text-muted-foreground/70">
                  Existing password unchanged. Reset to issue a new one.
                </p>
              )}
            </div>
          )}

          <div>
            <div className="flex items-center gap-2 mb-1.5">
              <label className="text-[12px] font-medium text-foreground">Group memberships</label>
              <span className="text-[11px] text-muted-foreground tabular-nums">
                {groupIds.size}/{sortedGroups.length}
              </span>
            </div>
            <div className="border-y border-border">
              <div className="max-h-[280px] overflow-y-auto scrollbar-thin">
                {sortedGroups.length === 0 ? (
                  <div className="px-3 py-4 text-center text-[11px] text-muted-foreground">
                    No groups yet. Create one in the Groups tab.
                  </div>
                ) : (
                  sortedGroups.map(g => {
                    const on = groupIds.has(g.id);
                    const locked = lockedGroupIds.has(g.id);
                    return (
                      <button
                        key={g.id}
                        type="button"
                        role="checkbox"
                        aria-checked={on}
                        aria-label={g.name}
                        disabled={locked}
                        title={locked ? 'You cannot remove your own administrator access' : undefined}
                        onClick={() => toggleGroup(g.id)}
                        className={cn(
                          'w-full flex items-center gap-2 px-2.5 h-8 border-b border-border/50 last:border-b-0 transition-colors text-left',
                          on ? 'bg-muted' : 'hover:bg-card/50',
                        )}
                      >
                        <div className={cn(
                          'w-3.5 h-3.5 rounded-sm border flex items-center justify-center shrink-0',
                          on ? 'border-primary bg-primary text-primary-foreground' : 'border-border bg-card',
                        )}>
                          {on && <Check className="w-[9px] h-[9px]" />}
                        </div>
                        <span className="text-[11.5px] text-foreground truncate">{g.name}</span>
                        {g.is_system && (
                          <span className="text-[11px] text-muted-foreground">system</span>
                        )}
                        {g.description && (
                          <span className="text-[11px] text-muted-foreground truncate ml-auto max-w-[220px]">
                            {g.description}
                          </span>
                        )}
                      </button>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        </div>

    </FormSheet>
  );
}
