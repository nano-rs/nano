// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Sessions — Access Control deep-dive (table only, no detail pane).
 *
 * Mirrors `design-ref/shadcn/settings-users.jsx` `SessionsView`. Active
 * browser + API sessions with per-row revoke. The mockup shows device,
 * region, started, last seen — backend exposes `user_agent` (parsed
 * client-side for device label), `ip_address`, `created_at`, `last_used_at`,
 * `expires_at`. We map best-effort:
 *
 *   • device — best guess from user_agent
 *   • IP — `ip_address`
 *   • region — left blank until a GeoIP enrichment is wired
 *   • started — `created_at`
 *   • last seen — `last_used_at`
 *
 * The legacy SessionsContent fetched sessions per-user; the redesign shows
 * all sessions. Permission gate matches the legacy: any user with `users:view`.
 */

import { useEffect, useMemo, useState } from 'react';
import { Bolt, User as UserIcon, Search as SearchIcon } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { getEnclaveSlug } from '@/lib/enclave-isolation';
import { MsspEnclaveSessionsSection } from '@/enterprise/components/enclave/MsspEnclaveSessionsSection';
import { api, type SessionInfo, type UserDetail } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { formatRelativeCompact } from '@/lib/date-utils';
import { fetchAllSessions, fetchAllUsers } from './pagination';

export function deviceFromUA(ua: string | undefined): string {
  if (!ua) return 'Unknown';
  const lower = ua.toLowerCase();
  let os = 'Unknown';
  if (lower.includes('mac os') || lower.includes('macintosh')) os = 'macOS';
  else if (lower.includes('windows')) os = 'Windows';
  else if (lower.includes('linux')) os = 'Linux';
  else if (lower.includes('android')) os = 'Android';
  else if (lower.includes('iphone') || lower.includes('ipad')) os = 'iOS';

  let browser = '';
  if (lower.includes('edg/')) browser = 'Edge';
  else if (lower.includes('chrome/')) browser = 'Chrome';
  else if (lower.includes('safari/') && !lower.includes('chrome')) browser = 'Safari';
  else if (lower.includes('firefox/')) browser = 'Firefox';
  else if (lower.includes('python') || lower.includes('curl') || lower.includes('go-http')) {
    return `API, ${ua.split(/[/ ]/)[0]}`;
  }
  return browser ? `${os}, ${browser}` : os;
}

interface SessionRowMeta {
  session: SessionInfo;
  user: UserDetail | null;
}

export function SessionsView() {
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const { edition } = useCapabilities();
  const canRevoke = hasPermission('users:edit');
  const canViewUsers = hasPermission('users:view');

  const [rows, setRows] = useState<SessionRowMeta[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [pendingRevoke, setPendingRevoke] = useState<SessionInfo | null>(null);
  const [revokeAll, setRevokeAll] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);

  const fetchAll = async () => {
    setLoading(true);
    try {
      const [sessionsRes, usersRes] = await Promise.all([
        fetchAllSessions(),
        canViewUsers
          ? fetchAllUsers().catch(() => ({ users: [] as UserDetail[], total: 0, truncated: false }))
          : Promise.resolve({ users: [] as UserDetail[], total: 0, truncated: false }),
      ]);
      const userMap = new Map(usersRes.users.map(u => [u.id, u]));
      setRows(sessionsRes.sessions.map(s => ({ session: s, user: userMap.get(s.user_id) || null })));
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to load sessions',
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter(({ session, user }) =>
      (user?.name?.toLowerCase().includes(q) ?? false)
      || (user?.email?.toLowerCase().includes(q) ?? false)
      || (session.ip_address?.toLowerCase().includes(q) ?? false)
      || (session.user_agent?.toLowerCase().includes(q) ?? false),
    );
  }, [query, rows]);

  const handleRevoke = async () => {
    if (!pendingRevoke) return;
    setActionLoading(true);
    try {
      await api.terminateSession(pendingRevoke.id);
      toast({ title: 'Session revoked' });
      setPendingRevoke(null);
      await fetchAll();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to revoke session',
        variant: 'destructive',
      });
    } finally {
      setActionLoading(false);
    }
  };

  const handleRevokeAll = async () => {
    setActionLoading(true);
    try {
      const others = rows.filter(r => !r.session.is_current);
      const settled = await Promise.allSettled(
        others.map(r => api.terminateSession(r.session.id)),
      );
      const failed = settled.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
      const succeeded = settled.length - failed.length;
      if (failed.length === 0) {
        toast({ title: 'All non-current sessions revoked' });
      } else {
        const firstReason =
          failed[0].reason instanceof Error ? failed[0].reason.message : 'unknown error';
        toast({
          title:
            succeeded > 0
              ? `Revoked ${succeeded} of ${settled.length} sessions`
              : 'Failed to revoke sessions',
          description: `${failed.length} session${failed.length === 1 ? '' : 's'} could not be revoked (${firstReason}).`,
          variant: 'destructive',
        });
      }
      setRevokeAll(false);
      await fetchAll();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to revoke sessions',
        variant: 'destructive',
      });
    } finally {
      setActionLoading(false);
    }
  };

  return (
    <>
      <div className="flex-1 flex flex-col min-h-0">
        <div className="shrink-0 px-6 pt-4 pb-2.5 flex items-center gap-2 flex-wrap">
          <div className="h-8 rounded-md border border-border bg-card flex items-center gap-2 px-2.5 w-[300px]">
            <SearchIcon className="w-[12px] h-[12px] text-muted-foreground" />
            <input
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder="Search by user, email, IP…"
              className="flex-1 bg-transparent outline-none text-[12px] text-foreground placeholder:text-muted-foreground/70"
            />
          </div>
          <div className="text-[12px] text-muted-foreground ml-2">
            Revoking ends a session immediately.
          </div>
          <div className="flex-1" />
          {canRevoke && (
            <Button
              size="sm"
              variant="outline"
              className="h-8 text-[12px] px-2.5 text-destructive hover:text-destructive/90"
              onClick={() => setRevokeAll(true)}
              disabled={rows.filter(r => !r.session.is_current).length === 0}
            >
              Revoke all (except current)
            </Button>
          )}
        </div>

        <div className="flex-1 min-h-0 flex flex-col overflow-x-auto">
          <div className="min-w-[760px] flex-1 min-h-0 flex flex-col">
            <div className="shrink-0 grid grid-cols-[minmax(140px,1.2fr)_minmax(160px,1.4fr)_minmax(120px,1fr)_100px_100px_80px] gap-3 px-6 py-1.5 border-b border-border text-[11.5px] text-muted-foreground font-medium">
              <span>User / client</span>
              <span>Device</span>
              <span>IP</span>
              <span>Started</span>
              <span>Last seen</span>
              <span />
            </div>

            <div className="flex-1 overflow-y-auto scrollbar-thin">
              {loading && (
                <div className="flex items-center justify-center py-12">
                  <LoadingIcon className="w-5 h-5 text-muted-foreground" />
                </div>
              )}
              {!loading && filtered.length === 0 && (
                <div className="px-6 py-12 text-center text-[12px] text-muted-foreground">
                  {rows.length === 0 ? 'No active sessions.' : 'No sessions match.'}
                </div>
              )}
              {!loading && filtered.map(({ session, user }) => {
                const isApi = (session.user_agent || '').toLowerCase().includes('python')
                  || (session.user_agent || '').toLowerCase().includes('curl')
                  || (session.user_agent || '').toLowerCase().startsWith('go-http');
                return (
                  <div
                    key={session.id}
                    data-testid="session-row"
                    data-session-id={session.id}
                    className={cn(
                      'grid grid-cols-[minmax(140px,1.2fr)_minmax(160px,1.4fr)_minmax(120px,1fr)_100px_100px_80px] gap-3 items-center px-6 h-8 border-b border-border/60 transition-colors',
                      session.is_current ? 'bg-muted/60' : 'hover:bg-card/50',
                    )}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      {isApi ? (
                        <Bolt className="w-[12px] h-[12px] text-muted-foreground shrink-0" />
                      ) : (
                        <UserIcon className="w-[12px] h-[12px] text-muted-foreground shrink-0" />
                      )}
                      <span className="text-[12.5px] text-foreground truncate">
                        {user?.name || user?.email || `user ${session.user_id.slice(0, 8)}`}
                      </span>
                      {session.is_current && (
                        <span className="text-[11px] text-muted-foreground shrink-0">current</span>
                      )}
                    </div>
                    <div className="text-[11.5px] text-foreground/80 truncate">{deviceFromUA(session.user_agent)}</div>
                    <div className="font-mono text-[11px] text-muted-foreground truncate">{session.ip_address || '-'}</div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      {formatRelativeCompact(session.created_at)}
                    </div>
                    <div className="font-mono text-[11px] text-muted-foreground">
                      {formatRelativeCompact(session.last_used_at)}
                    </div>
                    {canRevoke ? (
                      <button
                        disabled={session.is_current}
                        onClick={() => setPendingRevoke(session)}
                        className={cn(
                          'text-[11px] text-right',
                          session.is_current
                            ? 'text-muted-foreground/40 cursor-not-allowed'
                            : 'text-destructive hover:underline',
                        )}
                      >
                        Revoke
                      </button>
                    ) : (
                      <span />
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        <div className="shrink-0 h-8 px-6 border-t border-border flex items-center gap-4 text-[11px] tabular-nums text-muted-foreground">
          <span>{filtered.length} of {rows.length} sessions</span>
          <span>{rows.filter(r => r.session.is_current).length} current</span>
          <span>{rows.filter(r => !r.session.is_current).length} others</span>
        </div>
        {edition === 'enterprise' && getEnclaveSlug() !== null && (
          <MsspEnclaveSessionsSection canTerminate={canRevoke} />
        )}
      </div>

      <ConfirmDialog
        open={!!pendingRevoke}
        onOpenChange={(open) => !open && setPendingRevoke(null)}
        variant="danger"
        title="Revoke session"
        description="End this session immediately? The user will need to sign in again."
        confirmLabel="Revoke"
        loadingLabel="Revoking…"
        loading={actionLoading}
        onConfirm={handleRevoke}
      />

      <ConfirmDialog
        open={revokeAll}
        onOpenChange={(open) => !open && setRevokeAll(false)}
        variant="danger"
        title="Revoke all other sessions"
        description="End every active session except your current one. Affected users will need to sign in again."
        confirmLabel="Revoke all"
        loadingLabel="Revoking…"
        loading={actionLoading}
        onConfirm={handleRevokeAll}
      />
    </>
  );
}
