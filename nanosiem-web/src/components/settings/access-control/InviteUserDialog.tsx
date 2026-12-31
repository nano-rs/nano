// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Invite User sheet (NAN-6301).
 *
 * Creates a pending local user via `POST /api/users/invite` and surfaces a
 * single-use cryptographic invite link once for the administrator to share
 * out-of-band. No temporary password is ever generated or shown to the admin.
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import { Check, Copy, AlertCircle, Users as UsersIcon } from 'lucide-react';
import { cn } from '@/lib/utils';
import { useToast } from '@/hooks/use-toast';
import { api, type GroupDetail } from '@/lib/api';
import { formatUTC } from '@/lib/date-utils';
import { Button } from '@/components/ui/button';
import { FormSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';
import { copyText } from '@/lib/clipboard';
import { buildInviteUrl } from './invite-link';

interface InviteUserDialogProps {
  open: boolean;
  groups: GroupDetail[];
  onClose: () => void;
  onCreated: () => void | Promise<void>;
}

interface SuccessState {
  email: string;
  inviteUrl: string;
  expiresAt: string;
}

function nameFromEmail(email: string): string {
  const local = email.split('@')[0] || 'New User';
  return local
    .replace(/[._-]+/g, ' ')
    .split(' ')
    .filter(Boolean)
    .map(w => w[0].toUpperCase() + w.slice(1))
    .join(' ');
}

export function InviteUserDialog({ open, groups, onClose, onCreated }: InviteUserDialogProps) {
  const { toast } = useToast();
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [groupIds, setGroupIds] = useState<Set<string>>(new Set());
  const [success, setSuccess] = useState<SuccessState | null>(null);
  const [saving, setSaving] = useState(false);
  const [linkCopied, setLinkCopied] = useState(false);
  const [copyStatus, setCopyStatus] = useState('');
  const copyTimerRef = useRef<number | null>(null);
  const wasOpenRef = useRef(false);
  const userTouchedGroupsRef = useRef(false);

  // Reset form strictly on the `false -> true` open edge so parent `groups`
  // reference churn never wipes an active form or a displayed one-time link.
  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (!wasOpenRef.current) {
      wasOpenRef.current = true;
      userTouchedGroupsRef.current = false;
      setEmail('');
      setName('');
      setUserTypedName(false);
      setSuccess(null);
      setLinkCopied(false);
      setCopyStatus('');
      const everyone = groups.find(g => g.name.toLowerCase() === 'everyone');
      setGroupIds(everyone ? new Set([everyone.id]) : new Set());
      return;
    }
    // If groups loaded asynchronously after open while the user hasn't edited
    // groups or completed an invite yet, seed the default "Everyone" group.
    if (!userTouchedGroupsRef.current && !success) {
      const everyone = groups.find(g => g.name.toLowerCase() === 'everyone');
      if (everyone) {
        setGroupIds(prev => (prev.size === 0 ? new Set([everyone.id]) : prev));
      }
    }
  }, [open, groups, success]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  // Auto-derive name from email until the user types one explicitly.
  const [userTypedName, setUserTypedName] = useState(false);
  useEffect(() => {
    if (!userTypedName && email) {
      setName(nameFromEmail(email));
    }
  }, [email, userTypedName]);

  const toggleGroup = (id: string) => {
    userTouchedGroupsRef.current = true;
    setGroupIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const emailValid = useMemo(() => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()), [email]);
  const nameValid = name.trim().length >= 1;
  const canSend = emailValid && nameValid && !saving;

  const handleSend = async () => {
    if (!canSend) return;
    setSaving(true);
    try {
      const res = await api.inviteUser({
        email: email.trim(),
        name: name.trim(),
        group_ids: [...groupIds],
      });
      const inviteUrl = buildInviteUrl(res.invite_token, res.invite_path);
      setSuccess({
        email: res.user?.email || email.trim(),
        inviteUrl,
        expiresAt: res.expires_at,
      });
      setLinkCopied(false);
      setCopyStatus('');
      toast({
        title: 'Invite link created',
        description: `Share the one-time link with ${email.trim()} to finish setup.`,
      });
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to create invite link',
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleCopyLink = () => {
    if (!success) return;
    void copyText(success.inviteUrl).then((ok) => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      if (!ok) {
        setCopyStatus('Copy failed');
        toast({
          title: 'Copy failed',
          description: 'Select the invite link and copy it manually before closing.',
          variant: 'destructive',
        });
        return;
      }
      setLinkCopied(true);
      setCopyStatus('Invite link copied');
      copyTimerRef.current = window.setTimeout(() => {
        setLinkCopied(false);
        setCopyStatus('');
      }, 2000);
    });
  };

  const handleInviteAnother = async () => {
    await onCreated();
    userTouchedGroupsRef.current = false;
    setEmail('');
    setName('');
    setUserTypedName(false);
    setSuccess(null);
    setLinkCopied(false);
    setCopyStatus('');
    const everyone = groups.find(g => g.name.toLowerCase() === 'everyone');
    setGroupIds(everyone ? new Set([everyone.id]) : new Set());
  };

  const handleClose = async () => {
    if (success) {
      // Refresh parent so the new pending user appears in the list.
      await onCreated();
    }
    onClose();
  };

  return (
    <FormSheet
      open={open}
      onOpenChange={(v) => { if (!v && !saving) void handleClose(); }}
      size="md"
      title={success ? 'Invite link ready' : 'Invite user'}
      description={success
        ? `Share this one-time link with ${success.email} so they can set their own password.`
        : 'Create a pending user account and generate a single-use invite link.'}
      onSubmit={() => { if (!success) void handleSend(); }}
      submitOnEnter={false}
      submitLabel="Create invite link"
      submitDisabled={!canSend}
      pending={saving}
      footerStart={
        <span className="text-[11.5px] text-muted-foreground">
          User stays pending until they accept the invite link and set a password.
        </span>
      }
      footer={success ? (
        // The invite link is shown once: no submit button while it is on screen.
        <>
          <Button type="button" variant="outline" size="sm" onClick={() => void handleClose()} className="h-8 text-[12px]">
            Close
          </Button>
          <Button type="button" size="sm" onClick={() => void handleInviteAnother()} className="h-8 text-[12px]">
            Invite another
          </Button>
        </>
      ) : undefined}
    >
      {!success ? (
        <div className="flex flex-col gap-4">
          <div>
            <label htmlFor="invite-user-email" className="block text-[12px] font-medium text-foreground mb-1.5">
              Email
            </label>
            <input
              id="invite-user-email"
              autoFocus
              type="email"
              spellCheck={false}
              autoCapitalize="off"
              value={email}
              onChange={e => setEmail(e.target.value)}
              placeholder="person@acme.io"
              className="w-full h-8 px-2.5 rounded-md border border-border bg-card text-[12px] text-foreground placeholder:text-muted-foreground/70 outline-none focus:border-primary/60"
            />
            {email && !emailValid && (
              <div className="text-[11px] text-warning mt-1">Enter a valid email address.</div>
            )}
          </div>

          <div>
            <label htmlFor="invite-user-name" className="block text-[12px] font-medium text-foreground mb-1.5">
              Name
            </label>
            <input
              id="invite-user-name"
              type="text"
              value={name}
              onChange={e => { setName(e.target.value); setUserTypedName(true); }}
              placeholder="Auto-filled from email"
              className="w-full h-8 px-2.5 rounded-md border border-border bg-card text-[12px] text-foreground placeholder:text-muted-foreground/70 outline-none focus:border-primary/60"
            />
          </div>

          <div>
            <div className="flex items-center gap-2 mb-1.5">
              <label className="text-[12px] font-medium text-foreground">Groups</label>
              <span className="text-[11px] text-muted-foreground tabular-nums">{groupIds.size}</span>
            </div>
            {groups.length === 0 ? (
              <div className="text-[12px] text-muted-foreground">
                No groups yet. Create one in the Groups tab.
              </div>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {groups.map(g => {
                  const on = groupIds.has(g.id);
                  return (
                    <button
                      key={g.id}
                      type="button"
                      role="checkbox"
                      aria-checked={on}
                      aria-label={g.name}
                      onClick={() => toggleGroup(g.id)}
                      className={cn(
                        'inline-flex items-center gap-1.5 h-8 px-2.5 rounded-md border text-[12px] transition-colors',
                        on
                          ? 'border-foreground/25 bg-muted text-foreground'
                          : 'border-border bg-card text-muted-foreground hover:text-foreground hover:border-foreground/20',
                      )}
                    >
                      {on && <Check className="w-[11px] h-[11px]" />}
                      {!on && <UsersIcon className="w-[11px] h-[11px]" />}
                      {g.name}
                      <span className="text-[11px] text-muted-foreground tabular-nums">{g.member_count}</span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="text-[12px] text-muted-foreground">
            One-time invite link for <span className="font-mono text-foreground">{success.email}</span>:
          </div>
          <Notice tone="warning" icon={<AlertCircle className="h-3.5 w-3.5" strokeWidth={1.5} />}>
            <div>
              This link is shown once and expires in 48 hours (
              <span className="font-mono text-foreground">{formatUTC(success.expiresAt)}</span>
              ). Share it with <span className="font-mono text-foreground">{success.email}</span> so they can set their own password.
            </div>
            <div className="mt-2 rounded-md border border-border bg-card p-2 flex items-center gap-2">
              <span
                className="flex-1 min-w-0 font-mono text-[11.5px] text-foreground break-all select-all"
                data-testid="invite-link"
              >
                {success.inviteUrl}
              </span>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleCopyLink}
                className="h-7 px-2 text-[11.5px] shrink-0"
              >
                {linkCopied ? <Check className="w-[11px] h-[11px]" /> : <Copy className="w-[11px] h-[11px]" />}
                {linkCopied ? 'Copied' : 'Copy invite link'}
              </Button>
            </div>
            <span className="sr-only" role="status">{copyStatus}</span>
          </Notice>
        </div>
      )}
    </FormSheet>
  );
}
