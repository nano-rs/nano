// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Create / Edit Group dialog. Mirrors `design-ref/shadcn/settings-create-group.jsx`.
 *
 * Flow:
 *   • name (required, ≥ 2 chars)
 *   • description (optional, single line)
 *   • default role grid — system roles excluded
 *   • initial members picker (search + multi-select)
 *
 * After create, walks the selected user list and updates each user's group
 * memberships to include the new group — the create endpoint accepts roles
 * but not members.
 */

import { useEffect, useMemo, useState } from 'react';
import { Search as SearchIcon, X, Check } from 'lucide-react';
import { cn } from '@/lib/utils';
import { useToast } from '@/hooks/use-toast';
import {
  api,
  type RoleSummary,
  type UserDetail,
  type GroupDetail,
} from '@/lib/api';
import { Term } from '@/components/ui/term';
import { FormSheet } from '@/components/ui/detail-sheet';

interface CreateGroupDialogProps {
  open: boolean;
  /** When set, the dialog renders in edit mode for the given group. */
  editing?: GroupDetail | null;
  onClose: () => void;
  onCreated: () => void | Promise<void>;
  roles: RoleSummary[];
  users: UserDetail[];
}

export function CreateGroupDialog({
  open,
  editing,
  onClose,
  onCreated,
  roles,
  users,
}: CreateGroupDialogProps) {
  const { toast } = useToast();
  const isEditing = !!editing;
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [roleId, setRoleId] = useState<string>('');
  const [memberIds, setMemberIds] = useState<Set<string>>(new Set());
  const [memberQuery, setMemberQuery] = useState('');
  const [saving, setSaving] = useState(false);

  // Re-seed form whenever the dialog (re-)opens. In edit mode we hydrate from
  // the editing target; in create mode we reset.
  useEffect(() => {
    if (!open) return;
    if (editing) {
      setName(editing.name);
      setDescription(editing.description || '');
      setRoleId(editing.roles[0]?.id || '');
      const initial = new Set<string>();
      for (const u of users) {
        if (u.groups.some(g => g.id === editing.id)) initial.add(u.id);
      }
      setMemberIds(initial);
    } else {
      setName('');
      setDescription('');
      setRoleId(roles.find(r => !r.is_system)?.id || '');
      setMemberIds(new Set());
    }
    setMemberQuery('');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, editing?.id]);

  const assignableRoles = useMemo(() => roles.filter(r => !r.is_system), [roles]);
  const filteredUsers = useMemo(() => {
    const q = memberQuery.trim().toLowerCase();
    if (!q) return users;
    return users.filter(u =>
      u.name.toLowerCase().includes(q) || u.email.toLowerCase().includes(q),
    );
  }, [memberQuery, users]);

  const toggleMember = (id: string) => {
    setMemberIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const nameValid = name.trim().length >= 2;
  const canSubmit = nameValid && !saving;

  const handleSubmit = async () => {
    if (!canSubmit) return;
    setSaving(true);
    try {
      const role_ids = roleId ? [roleId] : [];
      let groupId: string;
      if (isEditing && editing) {
        await api.updateGroup(editing.id, {
          name: name.trim(),
          description: description.trim() || undefined,
          role_ids,
        });
        groupId = editing.id;
      } else {
        const created = await api.createGroup({
          name: name.trim(),
          description: description.trim() || undefined,
          role_ids,
        });
        groupId = created.id;
      }

      // Reconcile members. Compare desired vs current and patch each user.
      const desired = memberIds;
      const usersById = new Map(users.map(u => [u.id, u]));
      const updates: Promise<unknown>[] = [];
      for (const uid of desired) {
        const u = usersById.get(uid);
        if (!u) continue;
        const has = u.groups.some(g => g.id === groupId);
        if (!has) {
          const next = [...u.groups.map(g => g.id), groupId];
          updates.push(api.updateUser(u.id, { group_ids: next }).catch(() => undefined));
        }
      }
      if (isEditing) {
        for (const u of users) {
          const has = u.groups.some(g => g.id === groupId);
          if (has && !desired.has(u.id)) {
            const next = u.groups.map(g => g.id).filter(id => id !== groupId);
            updates.push(api.updateUser(u.id, { group_ids: next }).catch(() => undefined));
          }
        }
      }
      if (updates.length) await Promise.all(updates);

      toast({
        title: isEditing ? 'Group updated' : 'Group created',
        description: `${name.trim()} is ready${desired.size ? ` with ${desired.size} member(s)` : ''}.`,
      });
      await onCreated();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to save group',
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
      title={isEditing ? 'Edit group' : 'New group'}
      description="Groups cluster users that share a default role and scopes."
      onSubmit={() => void handleSubmit()}
      submitOnEnter={false}
      submitLabel={isEditing ? 'Save changes' : 'Create group'}
      submitDisabled={!canSubmit}
      pending={saving}
      footerStart={
        <span className="text-[11.5px] text-muted-foreground">
          {isEditing ? 'Member changes apply immediately.' : 'You can add more members later.'}
        </span>
      }
    >
        <div className="flex flex-col gap-4">
          <div>
            <label className="block text-[12px] font-medium text-foreground mb-1.5">Name</label>
            <input
              autoFocus
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder="e.g. Threat Intel"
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
              placeholder="One line: who is in this group"
              className="w-full h-8 px-2.5 rounded-md border border-border bg-card text-[12px] text-foreground placeholder:text-muted-foreground/70 outline-none focus:border-primary/60"
            />
          </div>

          {assignableRoles.length > 0 && (
            <div>
              <label className="block text-[12px] font-medium text-foreground mb-1.5"><Term id="default-role" nested>Default role</Term></label>
              <div className="grid grid-cols-3 gap-2">
                {assignableRoles.map(r => (
                  <button
                    key={r.id}
                    type="button"
                    onClick={() => setRoleId(r.id)}
                    className={cn(
                      'px-2.5 py-2 rounded-md border text-left transition-colors',
                      roleId === r.id
                        ? 'border-foreground/25 bg-muted'
                        : 'border-border bg-card hover:border-foreground/20',
                    )}
                  >
                    <div className={cn('text-[11.5px] font-medium truncate', 'text-foreground')}>
                      {r.name}
                    </div>
                    <div className="text-[11px] text-muted-foreground mt-0.5">
                      {r.is_system ? 'system' : 'role'}
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div>
            <div className="flex items-center gap-2 mb-1.5">
              <label className="text-[12px] font-medium text-foreground">
                {isEditing ? 'Members' : 'Initial members'}{' '}
                <span className="text-muted-foreground/70 font-normal">({memberIds.size})</span>
              </label>
              <div className="flex-1" />
              <div className="h-8 flex-none rounded-md border border-border bg-card flex items-center gap-1.5 px-1.5 w-[180px]">
                <SearchIcon className="w-[11px] h-[11px] text-muted-foreground" />
                <input
                  value={memberQuery}
                  onChange={e => setMemberQuery(e.target.value)}
                  placeholder="Filter users…"
                  className="flex-1 bg-transparent outline-none text-[12px] text-foreground placeholder:text-muted-foreground/70 min-w-0"
                />
              </div>
            </div>
            <div className="border-y border-border">
              <div className="max-h-[180px] overflow-y-auto scrollbar-thin">
                {filteredUsers.slice(0, 50).map(u => {
                  const on = memberIds.has(u.id);
                  return (
                    <button
                      key={u.id}
                      type="button"
                      role="checkbox"
                      aria-checked={on}
                      aria-label={`${u.name} (${u.email})`}
                      onClick={() => toggleMember(u.id)}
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
                      <span className="text-[11.5px] text-foreground truncate">{u.name}</span>
                      <span className="font-mono text-[11px] text-muted-foreground truncate">{u.email}</span>
                    </button>
                  );
                })}
                {filteredUsers.length === 0 && (
                  <div className="px-3 py-4 text-center text-[11px] text-muted-foreground">No users match.</div>
                )}
              </div>
            </div>
            {memberIds.size > 0 && (
              <div className="flex flex-wrap gap-1 mt-2">
                {[...memberIds].slice(0, 6).map(id => {
                  const u = users.find(x => x.id === id);
                  if (!u) return null;
                  return (
                    <span key={id} className="inline-flex items-center gap-1 h-5 pr-2 text-foreground text-[11.5px]">
                      {u.name}
                      <button
                        type="button"
                        onClick={() => toggleMember(id)}
                        className="text-muted-foreground hover:text-foreground"
                      >
                        <X className="w-[9px] h-[9px]" />
                      </button>
                    </span>
                  );
                })}
                {memberIds.size > 6 && (
                  <span className="inline-flex items-center h-5 px-1.5 text-[11px] text-muted-foreground">
                    +{memberIds.size - 6} more
                  </span>
                )}
              </div>
            )}
          </div>
        </div>

    </FormSheet>
  );
}
