// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Users — Access Control deep-dive.
 *
 * Mirrors `design-ref/shadcn/settings-users.jsx` `UsersView`:
 *   • Filter bar: search input · status pill filters · Export CSV · Invite user
 *   • Sticky column header
 *   • Dense rows (28-30px), avatar · name · email · status pill · groups · last login
 *   • Footer count line (mono, redesign-density)
 *   • Right-side drawer with user detail + actions (Edit / Disable / Enable / Delete)
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Search as SearchIcon,
  Plus,
  Download,
  ChevronRight,
  X,
  Copy,
  Check,
  RefreshCw,
  AlertCircle,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { csvCell } from '@/lib/csv-safe';
import { copyText } from '@/lib/clipboard';
import { cn } from '@/lib/utils';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { useTierContext } from '@/hooks/use-tier';
import { api, type UserDetail, type GroupDetail } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Notice } from '@/components/ui/notice';
import { MetaRow } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { userDrawerActions } from './user-drawer-actions';
import { buildInviteUrl } from './invite-link';
import { formatUTC } from '@/lib/date-utils';
import { TierUsageBar } from '@/components/TierUsageBar';
import { InviteUserDialog } from './InviteUserDialog';
import { EditUserDialog } from './EditUserDialog';
import { fetchAllUsers } from './pagination';
import { MfaEnforcementPanel } from './MfaEnforcementPanel';
import { EnterpriseTerm } from '@/enterprise/components/glossary/EnterpriseTerm';

// ---------- presentation helpers ----------

type UserStatus = 'active' | 'locked' | 'disabled';
type UserStatusFilter = 'all' | 'active' | 'pending' | 'locked' | 'disabled';

const USER_STATUS_META: Record<UserStatus, { label: string; tone: StatusTone }> = {
  active: { label: 'Active', tone: 'success' },
  locked: { label: 'Locked', tone: 'warning' },
  disabled: { label: 'Disabled', tone: 'danger' },
};

function resolveUserStatusDisplay(user: Pick<UserDetail, 'status' | 'invite_pending' | 'invite_expired'>): {
  label: string;
  tone: StatusTone;
} {
  if (user.invite_pending) {
    return user.invite_expired
      ? { label: 'Invite expired', tone: 'danger' }
      : { label: 'Pending invite', tone: 'warning' };
  }
  return USER_STATUS_META[user.status as UserStatus] ?? { label: user.status, tone: 'neutral' as StatusTone };
}

function StatusPill({ user }: { user: Pick<UserDetail, 'status' | 'invite_pending' | 'invite_expired'> }) {
  const def = resolveUserStatusDisplay(user);
  return (
    <StatusText tone={def.tone} className={def.tone === 'success' ? 'font-normal text-foreground' : undefined}>
      {def.label}
    </StatusText>
  );
}

function initialsFor(name: string): string {
  if (!name) return 'U';
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return name.substring(0, 2).toUpperCase();
}

function Avatar({ name, isSso }: { name: string; isSso?: boolean }) {
  return (
    <div
      className={cn(
        'w-6 h-6 rounded-full flex items-center justify-center font-medium text-[11px] shrink-0',
        'bg-muted text-muted-foreground',
      )}
      title={isSso ? 'Provisioned via SSO' : undefined}
    >
      {initialsFor(name)}
    </div>
  );
}

// ---------- row ----------

interface UserRowProps {
  user: UserDetail;
  selected: boolean;
  onSelect: (id: string) => void;
}

function UserRow({ user, selected, onSelect }: UserRowProps) {
  return (
    <button
      onClick={() => onSelect(user.id)}
      className={cn(
        'group grid grid-cols-[28px_minmax(180px,2fr)_minmax(180px,2fr)_124px_minmax(160px,2fr)_minmax(120px,1fr)_18px] gap-3 items-center px-6 h-8 border-b border-border/60 text-left transition-colors w-full',
        selected ? 'bg-foreground/[0.04]' : 'hover:bg-card/50',
      )}
    >
      <Avatar name={user.name} isSso={!!user.oidc_provider} />
      <div className="min-w-0 flex items-baseline gap-2">
        <div className="text-[12.5px] text-foreground truncate leading-tight">{user.name}</div>
        {user.oidc_provider && (
          <div className="text-[11px] text-muted-foreground truncate leading-tight">via {user.oidc_provider}</div>
        )}
      </div>
      <div className="min-w-0 font-mono text-[11.5px] text-foreground/80 truncate">{user.email}</div>
      <div><StatusPill user={user} /></div>
      <div className="min-w-0 flex items-center gap-x-3 flex-wrap">
        {user.groups.slice(0, 2).map(g => (
          <span key={g.id} className="text-[11.5px] text-foreground">
            {g.name}
          </span>
        ))}
        {user.groups.length > 2 && (
          <span className="text-[11px] text-muted-foreground">+{user.groups.length - 2}</span>
        )}
      </div>
      <div className="min-w-0 font-mono text-[11px] text-muted-foreground tabular-nums truncate">
        {user.last_login_at ? formatUTC(user.last_login_at) : '-'}
      </div>
      <ChevRight className="text-muted-foreground/70 group-hover:text-muted-foreground" />
    </button>
  );
}

function ChevRight({ className }: { className?: string }) {
  return <ChevronRight className={cn('w-[11px] h-[11px]', className)} />;
}

// ---------- detail drawer ----------

interface RegeneratedInviteLink {
  userId: string;
  url: string;
  expiresAt: string;
}

interface UserDrawerProps {
  user: UserDetail | null;
  /** The signed-in user's id (a `user_…` TypeID, same shape as `user.id`). */
  currentUserId: string | undefined;
  canCreate?: boolean;
  canEdit: boolean;
  canDelete: boolean;
  onClose: () => void;
  onEdit: (user: UserDetail) => void;
  onDisable: (user: UserDetail) => void;
  onEnable: (user: UserDetail) => void;
  onUnlock: (user: UserDetail) => void;
  onDelete: (user: UserDetail) => void;
  onInviteRegenerated?: () => void | Promise<void>;
}

export function UserDrawer({
  user,
  currentUserId,
  canCreate = false,
  canEdit,
  canDelete,
  onClose,
  onEdit,
  onDisable,
  onEnable,
  onUnlock,
  onDelete,
  onInviteRegenerated,
}: UserDrawerProps) {
  const { toast } = useToast();
  const [regenerating, setRegenerating] = useState(false);
  const [generatedLink, setGeneratedLink] = useState<RegeneratedInviteLink | null>(null);
  const [copied, setCopied] = useState(false);
  const [copyStatus, setCopyStatus] = useState('');
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    setGeneratedLink(null);
    setCopied(false);
    setCopyStatus('');
  }, [user?.id]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  if (!user) return null;
  const isSelf = !!currentUserId && currentUserId === user.id;
  const invitePending = !!user.invite_pending;
  const inviteExpired = !!user.invite_expired;
  const actions = userDrawerActions({
    status: user.status,
    isSelf,
    canEdit,
    canDelete,
    canCreate,
    invitePending,
  });
  const anyAction = actions.edit || actions.unlock || actions.disable || actions.enable || actions.delete;
  const activeGeneratedLink = generatedLink && generatedLink.userId === user.id ? generatedLink : null;

  const handleRegenerateInvite = async () => {
    if (regenerating) return;
    setRegenerating(true);
    try {
      const res = await api.regenerateUserInvite(user.id);
      const url = buildInviteUrl(res.invite_token, res.invite_path);
      setGeneratedLink({ userId: user.id, url, expiresAt: res.expires_at });
      setCopied(false);
      setCopyStatus('');
      toast({
        title: 'New invite link generated',
        description: `Previous invite links for ${user.email} have been invalidated.`,
      });
      await onInviteRegenerated?.();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to generate new invite link',
        variant: 'destructive',
      });
    } finally {
      setRegenerating(false);
    }
  };

  const handleCopyGenerated = () => {
    if (!activeGeneratedLink) return;
    void copyText(activeGeneratedLink.url).then((ok) => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      if (!ok) {
        setCopyStatus('Copy failed');
        toast({
          title: 'Copy failed',
          description: 'Select the invite link and copy it manually.',
          variant: 'destructive',
        });
        return;
      }
      setCopied(true);
      setCopyStatus('Invite link copied');
      copyTimerRef.current = window.setTimeout(() => {
        setCopied(false);
        setCopyStatus('');
      }, 2000);
    });
  };

  return (
    <aside
      className="w-[340px] border-l border-border flex flex-col shrink-0"
      style={{ background: 'var(--panel)' }}
      aria-label="User details"
    >
      <div className="h-10 px-3 flex items-center gap-2 border-b border-border shrink-0">
        <Avatar name={user.name} isSso={!!user.oidc_provider} />
        <div className="min-w-0 flex-1">
          <div className="text-[12px] font-medium text-foreground truncate leading-tight">{user.name}</div>
          <div className="text-[11px] text-muted-foreground font-mono truncate">{user.email}</div>
        </div>
        <button
          onClick={onClose}
          className="w-5 h-5 rounded flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-foreground/5"
        >
          <X className="w-[12px] h-[12px]" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto scrollbar-thin px-3 py-3 flex flex-col gap-4">
        <div>
          <SectionLabel as="div" className="mb-1.5">Status</SectionLabel>
          <div className="flex items-center gap-3 flex-wrap">
            <StatusPill user={user} />
            {user.oidc_provider && (
              <span className="inline-flex items-center gap-1.5 text-[11px] text-muted-foreground">
                <EnterpriseTerm id="sso">SSO</EnterpriseTerm>
                <span>{user.oidc_provider}</span>
              </span>
            )}
          </div>
          {invitePending && user.invite_expires_at && (
            <div
              className={cn(
                'mt-1.5 text-[11.5px]',
                inviteExpired ? 'text-destructive' : 'text-muted-foreground',
              )}
            >
              {inviteExpired ? 'Expired ' : 'Expires '}
              <span className="font-mono">{formatUTC(user.invite_expires_at)}</span>
            </div>
          )}
        </div>

        {invitePending && (
          <div className="flex flex-col gap-2">
            <SectionLabel as="div">Invite link</SectionLabel>
            {inviteExpired && !activeGeneratedLink && (
              <Notice tone="warning" icon={<AlertCircle className="h-3.5 w-3.5" strokeWidth={1.5} />}>
                This invite link has expired. Generate a new link so{' '}
                <span className="font-mono text-foreground">{user.email}</span> can finish activating their account.
              </Notice>
            )}
            {actions.regenerateInvite && (
              <div className="flex flex-col gap-1.5">
                <Button
                  type="button"
                  size="sm"
                  variant={inviteExpired ? 'default' : 'outline'}
                  className="h-8 text-[12px] justify-center"
                  disabled={regenerating}
                  onClick={() => void handleRegenerateInvite()}
                >
                  {regenerating ? (
                    <LoadingIcon className="w-3.5 h-3.5" />
                  ) : (
                    <RefreshCw className="w-3 h-3" strokeWidth={1.5} />
                  )}
                  Generate new invite link
                </Button>
                <p className="text-[11px] text-muted-foreground">
                  Generating a new link immediately invalidates any previous invite link.
                </p>
              </div>
            )}
            {activeGeneratedLink && (
              <Notice tone="warning" icon={<AlertCircle className="h-3.5 w-3.5" strokeWidth={1.5} />}>
                <div>
                  Shown once; previous links were invalidated. Expires{' '}
                  <span className="font-mono text-foreground">{formatUTC(activeGeneratedLink.expiresAt)}</span>.
                </div>
                <div className="mt-2 rounded-md border border-border bg-card p-2 flex flex-col gap-2">
                  <span
                    className="font-mono text-[11px] text-foreground break-all select-all"
                    data-testid="regenerated-invite-link"
                  >
                    {activeGeneratedLink.url}
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={handleCopyGenerated}
                    className="h-7 px-2 text-[11.5px] self-start"
                  >
                    {copied ? <Check className="w-[11px] h-[11px]" /> : <Copy className="w-[11px] h-[11px]" />}
                    {copied ? 'Copied' : 'Copy invite link'}
                  </Button>
                </div>
                <span className="sr-only" role="status">{copyStatus}</span>
              </Notice>
            )}
          </div>
        )}

        <div>
          <SectionLabel as="div" className="mb-1.5">Groups</SectionLabel>
          {user.groups.length === 0 ? (
            <div className="text-[12px] text-muted-foreground">No groups</div>
          ) : (
            <div className="flex items-center gap-x-3 gap-y-1 flex-wrap">
              {user.groups.map(g => (
                <span key={g.id} className="text-[11.5px] text-foreground">
                  {g.name}
                </span>
              ))}
            </div>
          )}
        </div>

        <div>
          <SectionLabel as="div" className="mb-1.5">Last login</SectionLabel>
          <div className="text-[12px] text-foreground font-mono">
            {user.last_login_at ? formatUTC(user.last_login_at) : '-'}
          </div>
        </div>

        <div>
          <SectionLabel as="div" className="mb-1.5">Created</SectionLabel>
          <div className="text-[12px] text-foreground/80 font-mono">{formatUTC(user.created_at)}</div>
        </div>
      </div>

      {anyAction && (
      <div className="shrink-0 border-t border-border px-3 py-2 flex items-center gap-2 flex-wrap">
        {actions.edit && (
          <Button size="sm" variant="outline" className="h-8 text-[12px] px-2.5" onClick={() => onEdit(user)}>
            Edit
          </Button>
        )}
        {actions.unlock && (
          <Button size="sm" variant="outline" className="h-8 text-[12px] px-2.5" onClick={() => onUnlock(user)}>
            Unlock
          </Button>
        )}
        <div className="flex-1" />
        {actions.disable && (
          <Button
            size="sm"
            variant="ghost"
            className="h-8 text-[12px] px-2.5 text-warning hover:text-warning/90"
            onClick={() => onDisable(user)}
          >
            Disable
          </Button>
        )}
        {actions.enable && (
          <Button
            size="sm"
            variant="ghost"
            className="h-8 text-[12px] px-2.5 text-success hover:text-success/90"
            onClick={() => onEnable(user)}
          >
            Enable
          </Button>
        )}
        {actions.delete && (
          <Button
            size="sm"
            variant="ghost"
            className="h-8 text-[12px] px-2.5 text-destructive hover:text-destructive/90"
            onClick={() => onDelete(user)}
          >
            Delete
          </Button>
        )}
      </div>
      )}
    </aside>
  );
}

// ---------- view ----------

const STATUS_FILTERS: Array<{ id: UserStatusFilter; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'active', label: 'Active' },
  { id: 'pending', label: 'Pending invite' },
  { id: 'locked', label: 'Locked' },
  { id: 'disabled', label: 'Disabled' },
];

interface PendingAction {
  user: UserDetail;
  kind: 'delete' | 'disable' | 'enable' | 'unlock';
}

export function UsersView() {
  const { toast } = useToast();
  const { hasPermission, user: currentUser } = useAuth();
  const { status: tierStatus, isEnforced } = useTierContext();

  const canCreate = hasPermission('users:create');
  const canEdit = hasPermission('users:edit');
  const canDelete = hasPermission('users:delete');
  const canListGroups = hasPermission('groups:view');

  const [users, setUsers] = useState<UserDetail[]>([]);
  const [groups, setGroups] = useState<GroupDetail[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<UserStatusFilter>('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [pending, setPending] = useState<PendingAction | null>(null);
  const [actionLoading, setActionLoading] = useState(false);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [editing, setEditing] = useState<UserDetail | null>(null);

  const fetchData = async () => {
    setLoading(true);
    try {
      const [res, groupsRes] = await Promise.all([
        fetchAllUsers(),
        // NAN-5713: GET /api/groups needs groups:view; a users:view-only
        // viewer must not draw a 403 on every load. The edit dialog keeps a
        // user's memberships from `user.groups`, not from this list.
        canListGroups
          ? api.listGroups().catch(() => ({ groups: [] as GroupDetail[], total: 0 }))
          : Promise.resolve({ groups: [] as GroupDetail[], total: 0 }),
      ]);
      setUsers(res.users);
      setGroups(groupsRes.groups);
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to load users',
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const counts = useMemo(() => {
    const c: Record<string, number> = { all: users.length, active: 0, pending: 0, locked: 0, disabled: 0 };
    for (const u of users) {
      if (u.invite_pending) {
        c.pending = (c.pending || 0) + 1;
      } else {
        c[u.status] = (c[u.status] || 0) + 1;
      }
    }
    return c;
  }, [users]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return users.filter(u => {
      if (statusFilter === 'pending') {
        if (!u.invite_pending) return false;
      } else if (statusFilter === 'disabled') {
        if (u.status !== 'disabled' || u.invite_pending) return false;
      } else if (statusFilter !== 'all' && u.status !== statusFilter) {
        return false;
      }
      if (!q) return true;
      return (
        u.name.toLowerCase().includes(q) ||
        u.email.toLowerCase().includes(q) ||
        u.groups.some(g => g.name.toLowerCase().includes(q))
      );
    });
  }, [query, statusFilter, users]);

  const selected = users.find(u => u.id === selectedId) || null;

  const handleEdit = (user: UserDetail) => {
    setEditing(user);
  };

  const performPending = async () => {
    if (!pending) return;
    const { user, kind } = pending;
    setActionLoading(true);
    try {
      if (kind === 'delete') {
        await api.deleteUser(user.id);
        toast({ title: 'User deleted', description: `${user.name} has been deleted.` });
      } else if (kind === 'disable') {
        await api.disableUser(user.id);
        toast({ title: 'User disabled', description: `${user.name} can no longer sign in.` });
      } else if (kind === 'enable') {
        await api.enableUser(user.id);
        toast({ title: 'User enabled', description: `${user.name} can sign in again.` });
      } else if (kind === 'unlock') {
        await api.unlockUser(user.id);
        toast({ title: 'User unlocked', description: `${user.name} can sign in again.` });
      }
      setPending(null);
      if (kind === 'delete' && selectedId === user.id) setSelectedId(null);
      await fetchData();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : `Failed to ${kind} user`,
        variant: 'destructive',
      });
    } finally {
      setActionLoading(false);
    }
  };

  const exportCsv = () => {
    const header = ['name', 'email', 'status', 'groups', 'last_login_at', 'created_at'];
    const rows = filtered.map(u => [
      u.name,
      u.email,
      u.invite_pending ? (u.invite_expired ? 'invite_expired' : 'pending_invite') : u.status,
      u.groups.map(g => g.name).join('|'),
      u.last_login_at || '',
      u.created_at,
    ]);
    const csv = [header, ...rows]
      .map(r => r.map(csvCell).join(','))
      .join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `users-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
  };

  return (
    <>
      <div className="flex-1 flex min-h-0">
        <div className="flex-1 flex flex-col min-w-0">
          {/* Org-wide MFA enforcement (admin-only; renders nothing for
              users without `settings:system`). Sits above the filter bar
              so the policy state is the first thing an admin sees when
              landing on the user list. */}
          <MfaEnforcementPanel />
          {/* Filter bar */}
          <div className="shrink-0 px-6 pt-4 pb-2.5 flex items-center gap-2 flex-wrap">
            <div className="h-8 rounded-md border border-border bg-card flex items-center gap-2 px-2.5 w-[300px]">
              <SearchIcon className="w-[12px] h-[12px] text-muted-foreground" />
              <input
                value={query}
                onChange={e => setQuery(e.target.value)}
                placeholder="Search users, email, group…"
                className="flex-1 bg-transparent outline-none text-[12px] text-foreground placeholder:text-muted-foreground/70"
              />
            </div>
            <div className="flex items-center gap-1 flex-wrap">
              {STATUS_FILTERS.map(f => {
                const active = statusFilter === f.id;
                const n = counts[f.id] ?? 0;
                return (
                  <button
                    key={f.id}
                    onClick={() => setStatusFilter(f.id)}
                    className={cn(
                      'h-8 px-2.5 rounded-md text-[12px] flex items-center gap-1.5 transition-colors',
                      active
                        ? 'bg-muted text-foreground'
                        : 'text-muted-foreground hover:text-foreground hover:bg-muted/50',
                    )}
                  >
                    <span>{f.label}</span>
                    <span className="text-[11px] text-muted-foreground tabular-nums">{n}</span>
                  </button>
                );
              })}
            </div>
            <div className="flex-1" />
            {isEnforced && tierStatus && (
              <TierUsageBar
                label="members"
                current={tierStatus.usage.team_members}
                limit={tierStatus.limits.max_team_members}
              />
            )}
            <Button size="sm" variant="outline" className="h-8 text-[12px] px-2.5" onClick={exportCsv}>
              <Download className="w-[12px] h-[12px]" />
              Export CSV
            </Button>
            {canCreate && (
              <Button
                size="sm"
                className="h-8 text-[12px] px-2.5"
                onClick={() => setInviteOpen(true)}
              >
                <Plus className="w-[12px] h-[12px]" />
                Invite user
              </Button>
            )}
          </div>

          <div className="flex-1 min-h-0 flex flex-col overflow-x-auto">
            <div className="min-w-[880px] flex-1 min-h-0 flex flex-col">
              {/* Column header */}
              <div className="shrink-0 grid grid-cols-[28px_minmax(180px,2fr)_minmax(180px,2fr)_124px_minmax(160px,2fr)_minmax(120px,1fr)_18px] gap-3 px-6 py-1.5 border-b border-border text-[11.5px] text-muted-foreground font-medium">
                <span />
                <span>Name</span>
                <span>Email</span>
                <span>Status</span>
                <span>Groups</span>
                <span>Last login</span>
                <span />
              </div>

              {/* Body */}
              <div className="flex-1 overflow-y-auto scrollbar-thin">
                {loading && (
                  <div className="flex items-center justify-center py-12">
                    <LoadingIcon className="w-5 h-5 text-muted-foreground" />
                  </div>
                )}
                {!loading && filtered.map(u => (
                  <UserRow
                    key={u.id}
                    user={u}
                    selected={selectedId === u.id}
                    onSelect={setSelectedId}
                  />
                ))}
                {!loading && filtered.length === 0 && (
                  <div className="px-6 py-12 text-center text-[12px] text-muted-foreground">
                    {users.length === 0 ? 'No users yet.' : 'No users match those filters.'}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Footer */}
          <div className="shrink-0 h-8 px-6 border-t border-border flex items-center justify-between gap-4 text-[11px] text-muted-foreground tabular-nums">
            <span>{filtered.length} of {users.length} users</span>
            <MetaRow
              className="gap-x-3 text-[11px] tabular-nums"
              items={[
                `${counts.active || 0} active`,
                ...(counts.pending ? [`${counts.pending} pending`] : []),
                `${counts.locked || 0} locked`,
                `${counts.disabled || 0} disabled`,
              ]}
            />
          </div>
        </div>

        {selected && (
          <UserDrawer
            user={selected}
            currentUserId={currentUser?.id}
            canCreate={canCreate}
            canEdit={canEdit}
            canDelete={canDelete}
            onClose={() => setSelectedId(null)}
            onEdit={handleEdit}
            onDisable={(u) => setPending({ user: u, kind: 'disable' })}
            onEnable={(u) => setPending({ user: u, kind: 'enable' })}
            onUnlock={(u) => setPending({ user: u, kind: 'unlock' })}
            onDelete={(u) => setPending({ user: u, kind: 'delete' })}
            onInviteRegenerated={fetchData}
          />
        )}
      </div>

      <InviteUserDialog
        open={inviteOpen}
        groups={groups}
        onClose={() => setInviteOpen(false)}
        onCreated={async () => {
          setInviteOpen(false);
          await fetchData();
        }}
      />

      <EditUserDialog
        open={!!editing}
        user={editing}
        groups={groups}
        onClose={() => setEditing(null)}
        onUpdated={async () => {
          setEditing(null);
          await fetchData();
        }}
      />

      <ConfirmDialog
        open={!!pending}
        onOpenChange={(open) => !open && setPending(null)}
        variant={
          pending?.kind === 'delete'
            ? 'danger'
            : pending?.kind === 'disable'
              ? 'warning'
              : 'default'
        }
        title={
          pending?.kind === 'delete'
            ? 'Delete user'
            : pending?.kind === 'disable'
              ? 'Disable user'
              : pending?.kind === 'enable'
                ? 'Enable user'
                : 'Unlock user'
        }
        description={
          pending?.kind === 'delete' ? (
            <>Permanently delete <span className="text-foreground font-medium">{pending?.user.name}</span>? This cannot be undone.</>
          ) : pending?.kind === 'disable' ? (
            <>Disable <span className="text-foreground font-medium">{pending?.user.name}</span>? They won't be able to sign in until re-enabled.</>
          ) : pending?.kind === 'enable' ? (
            <>Re-enable <span className="text-foreground font-medium">{pending?.user.name}</span>? They'll regain access to the platform.</>
          ) : (
            <>Unlock <span className="text-foreground font-medium">{pending?.user.name}</span>? They'll be able to sign in again.</>
          )
        }
        confirmLabel={
          pending?.kind === 'delete'
            ? 'Delete'
            : pending?.kind === 'disable'
              ? 'Disable'
              : pending?.kind === 'enable'
                ? 'Enable'
                : 'Unlock'
        }
        loading={actionLoading}
        onConfirm={performPending}
      />
    </>
  );
}
