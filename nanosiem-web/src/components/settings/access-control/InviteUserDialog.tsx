// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Invite User dialog. Mirrors `design-ref/shadcn/settings-invite.jsx` but
 * adapted to backend reality: there's no email-link invite flow yet, so we
 * create the user with an auto-generated temporary password and surface it
 * once for the admin to share out-of-band.
 *
 * When `/api/users/invite` ships, swap the password generation for a real
 * invite call and drop the reveal-once card.
 */

import { useEffect, useMemo, useState } from 'react';
import { Check, Copy, AlertCircle, Users as UsersIcon } from 'lucide-react';
import { cn } from '@/lib/utils';
import { useToast } from '@/hooks/use-toast';
import { api, type GroupDetail } from '@/lib/api';
import { generateSecurePassword } from '@/lib/password';
import { Button } from '@/components/ui/button';
import { FormSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';
import { copyText } from '@/lib/clipboard';

interface InviteUserDialogProps {
  open: boolean;
  groups: GroupDetail[];
  onClose: () => void;
  onCreated: () => void | Promise<void>;
}

interface SuccessState {
  email: string;
  password: string;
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
  const [message, setMessage] = useState('');
  const [success, setSuccess] = useState<SuccessState | null>(null);
  const [saving, setSaving] = useState(false);
  const [pwCopied, setPwCopied] = useState(false);

  // Default groups: "Everyone" if it exists, else nothing.
  useEffect(() => {
    if (!open) return;
    setEmail('');
    setName('');
    setMessage('');
    setSuccess(null);
    const everyone = groups.find(g => g.name.toLowerCase() === 'everyone');
    setGroupIds(everyone ? new Set([everyone.id]) : new Set());
  }, [open, groups]);

  // Auto-derive name from email until the user types one explicitly.
  const [userTypedName, setUserTypedName] = useState(false);
  useEffect(() => {
    if (!userTypedName && email) {
      setName(nameFromEmail(email));
    }
  }, [email, userTypedName]);

  const toggleGroup = (id: string) => {
    setGroupIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const emailValid = useMemo(() => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email), [email]);
  const nameValid = name.trim().length >= 1;
  const canSend = emailValid && nameValid && !saving;

  const handleSend = async () => {
    if (!canSend) return;
    setSaving(true);
    try {
      const password = generateSecurePassword();
      await api.createUser({
        email: email.trim(),
        name: name.trim(),
        password,
        group_ids: [...groupIds],
      });
      setSuccess({ email: email.trim(), password });
      toast({ title: 'User created', description: `${email.trim()} can now sign in.` });
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to create user',
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleClose = async () => {
    if (success) {
      // Refresh parent so the new user appears in the list.
      await onCreated();
    }
    onClose();
  };

  return (
    <FormSheet
      open={open}
      onOpenChange={(v) => { if (!v && !saving) void handleClose(); }}
      size="md"
      title={success ? 'User created' : 'Invite user'}
      description={success
        ? `${success.email} is ready. Share the temporary password. They'll set their own on first sign-in.`
        : 'Add a new user. They can sign in with the temporary password, then change it.'}
      onSubmit={() => { if (!success) void handleSend(); }}
      submitOnEnter={false}
      submitLabel="Create user"
      submitDisabled={!canSend}
      pending={saving}
      footerStart={<span className="text-[11.5px] text-muted-foreground">User will be created in Active state.</span>}
      footer={success ? (
        // The password is shown once: no submit button while it is on screen.
        <>
          <Button type="button" variant="outline" size="sm" onClick={handleClose} className="h-8 text-[12px]">
            Close
          </Button>
          <Button type="button" size="sm" onClick={() => { setSuccess(null); }} className="h-8 text-[12px]">
            Invite another
          </Button>
        </>
      ) : undefined}
    >
        {!success ? (
            <div className="flex flex-col gap-4">
              <div>
                <label className="block text-[12px] font-medium text-foreground mb-1.5">Email</label>
                <input
                  autoFocus
                  type="email"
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
                <label className="block text-[12px] font-medium text-foreground mb-1.5">Name</label>
                <input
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

              <div>
                <label className="block text-[12px] font-medium text-foreground mb-1.5">
                  Personal message
                  <span className="text-muted-foreground/70 font-normal ml-1">(optional, you'll share this manually)</span>
                </label>
                <textarea
                  value={message}
                  onChange={e => setMessage(e.target.value)}
                  rows={3}
                  placeholder="Added you to the SOC team. See you in #triage."
                  className="w-full px-2.5 py-2 rounded-md border border-border bg-card text-[12px] text-foreground placeholder:text-muted-foreground/70 outline-none focus:border-primary/60 resize-none"
                />
                <div className="text-[11px] text-muted-foreground/70 mt-1">
                  Invite emails aren't available yet; share the temp password yourself.
                </div>
              </div>
            </div>
        ) : (
            <div className="flex flex-col gap-4">
              <div className="text-[12px] text-muted-foreground">
                Sign-in details for <span className="font-mono text-foreground">{success.email}</span>:
              </div>
              <Notice tone="warning" icon={<AlertCircle className="h-3.5 w-3.5" strokeWidth={1.5} />}>
                    <div>
                      Copy this temporary password now; it won't be shown again. Share it over a secure channel; the user replaces it on first sign-in.
                    </div>
                    <div className="mt-2 rounded-md border border-border bg-card p-2 flex items-center gap-2 font-mono text-[11.5px] text-foreground break-all">
                      <span className="flex-1" data-testid="invite-temp-password">{success.password}</span>
                      <button
                        type="button"
                        onClick={() => {
                          void copyText(success.password).then((ok) => {
                            if (!ok) {
                              toast({ title: 'Copy failed', description: 'Select the text and copy it by hand before you close this.', variant: 'destructive' });
                              return;
                            }
                            setPwCopied(true);
                            setTimeout(() => setPwCopied(false), 1800);
                          });
                        }}
                        className="shrink-0 inline-flex items-center gap-1 text-[11px] text-primary hover:text-primary/90"
                      >
                        {pwCopied ? <Check className="w-[11px] h-[11px]" /> : <Copy className="w-[11px] h-[11px]" />}
                        {pwCopied ? 'Copied' : 'Copy'}
                      </button>
                    </div>
              </Notice>
            </div>
        )}
    </FormSheet>
  );
}
