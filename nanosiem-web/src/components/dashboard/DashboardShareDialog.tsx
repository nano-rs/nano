// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * DashboardShareDialog
 *
 * Dialog for changing dashboard visibility and sharing with groups.
 * Supports three visibility levels:
 * - Private: Only the owner can view
 * - Group: Shared with specific groups
 * - Public: All users with dashboards:view permission can view
 */

import { useState, useEffect } from 'react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Checkbox } from '@/components/ui/checkbox';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import {
  Shield,
  Users,
  Globe,
  Lock,
} from 'lucide-react';
import { Notice } from '@/components/ui/notice';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { api, GroupDetail, SharedGroup, DashboardVisibility, DashboardShareResult } from '@/lib/api';
import { useAuthOptional } from '@/contexts/AuthContext';
import { cn } from '@/lib/utils';
import { Term } from '@/components/ui/term';

interface DashboardShareDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  dashboardId: string;
  dashboardName: string;
  currentVisibility: DashboardVisibility;
  currentSharedGroups: SharedGroup[];
  isOwner: boolean;
  /**
   * NAN-1719 (DSH42): admins can re-share dashboards they don't own (the backend
   * already supports admin re-share). When true, the editable dialog opens for a
   * non-owner instead of the view-only block. Optional so existing callers keep
   * the owner-only behavior.
   */
  isAdmin?: boolean;
  onShare: (result: DashboardShareResult) => void;
}

export function DashboardShareDialog({
  open,
  onOpenChange,
  dashboardId,
  dashboardName,
  currentVisibility,
  currentSharedGroups,
  isOwner,
  isAdmin,
  onShare,
}: DashboardShareDialogProps) {
  const auth = useAuthOptional();
  const canEdit = isOwner || Boolean(isAdmin);
  // Mirror NotebookShareDialog / UsersView (NAN-5713): GET /api/groups requires
  // `groups:view`. Non-admin dashboard owners (e.g. Editors) must not trigger a
  // 403 error banner just by opening Permissions.
  const canViewGroups = auth ? auth.hasPermission('groups:view') : false;

  const [visibility, setVisibility] = useState<DashboardVisibility>(currentVisibility);
  const [selectedGroups, setSelectedGroups] = useState<string[]>(() =>
    Array.from(new Set(currentSharedGroups.map(g => g.id)))
  );
  const [availableGroups, setAvailableGroups] = useState<GroupDetail[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [affectedUsers, setAffectedUsers] = useState<{ user_name: string; user_email: string }[]>([]);
  // DSH41: the share result is held here while the "users lost access" banner is
  // shown, and only handed to the parent (onShare) when the user dismisses.
  const [pendingResult, setPendingResult] = useState<DashboardShareResult | null>(null);

  // Reset state when dialog opens
  useEffect(() => {
    if (!open) return;

    let cancelled = false;
    setVisibility(currentVisibility);
    setSelectedGroups(Array.from(new Set(currentSharedGroups.map(g => g.id))));
    setError(null);
    setAffectedUsers([]);
    setPendingResult(null);

    if (!canEdit || !canViewGroups) {
      setAvailableGroups([]);
      setIsLoading(false);
      return;
    }

    setIsLoading(true);
    api
      .listGroups()
      .then(response => {
        if (!cancelled) {
          setAvailableGroups(response.groups);
        }
      })
      .catch(err => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to load groups');
        }
      })
      .finally(() => {
        if (!cancelled) {
          setIsLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [open, currentVisibility, currentSharedGroups, canEdit, canViewGroups]);

  const handleGroupToggle = (groupId: string, checked: boolean) => {
    if (checked) {
      setSelectedGroups(prev => (prev.includes(groupId) ? prev : [...prev, groupId]));
    } else {
      setSelectedGroups(prev => prev.filter(id => id !== groupId));
    }
  };

  const handleSave = async () => {
    // Validate group selection for group visibility
    if (visibility === 'group' && selectedGroups.length === 0) {
      setError('Please select at least one group to share with');
      return;
    }

    setIsSaving(true);
    setError(null);

    try {
      const result = await api.dashboards.shareDashboard(dashboardId, {
        visibility,
        group_ids: visibility === 'group' ? selectedGroups : undefined,
      });

      // DSH41: if this share revoked access for some users, keep the dialog open
      // so the amber "users lost access" banner is actually visible — closing
      // synchronously unmounts before it can render. Hold the result and notify
      // the parent only when the user dismisses (Done). With no affected users,
      // notify + close immediately as before.
      if (result.users_who_lost_access.length > 0) {
        setAffectedUsers(result.users_who_lost_access);
        setPendingResult(result);
      } else {
        onShare(result);
        onOpenChange(false);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update sharing settings');
    } finally {
      setIsSaving(false);
    }
  };

  const hasChanges =
    visibility !== currentVisibility ||
    (visibility === 'group' &&
      JSON.stringify([...selectedGroups].sort()) !==
        JSON.stringify(Array.from(new Set(currentSharedGroups.map(g => g.id))).sort()));

  // Centered share dialog (NAN-3209): a ≤3-field share form stays a Dialog,
  // matching Case / Notebook share. Header + footer strips are shared by the
  // owner and view-only variants.
  const headerNode = (
    <DialogHeader className="space-y-0.5 border-b border-border px-4 py-3 pr-10 text-left">
      <DialogTitle className="flex items-center gap-2 text-[13px] leading-5">
        <Shield className="h-[13px] w-[13px] shrink-0 text-primary" />
        Dashboard Permissions
      </DialogTitle>
      <DialogDescription className="truncate text-[11px]">
        {dashboardName ? `Visibility for "${dashboardName}"` : 'Visibility settings'}
      </DialogDescription>
    </DialogHeader>
  );

  const contentCls = 'flex max-h-[85vh] flex-col gap-0 border-border bg-card p-0 text-foreground sm:max-w-[480px]';
  const footerCls = 'flex shrink-0 items-center justify-end gap-2 border-t border-border px-4 py-2.5';

  // DSH42: owners edit their own dashboards; admins may re-share any dashboard.
  // Everyone else sees the view-only block.
  if (!canEdit) {
    return (
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className={contentCls}>
          {headerNode}
          <div className="flex flex-col items-center justify-center gap-2 px-4 py-6 text-center">
            <Lock className="h-6 w-6 text-muted-foreground/50" />
            <div className="text-[12.5px] font-medium text-foreground">View only</div>
            <div className="text-[11.5px] text-muted-foreground">
              Only the dashboard owner or an administrator can change permissions.
            </div>
          </div>
          <div className={footerCls}>
            <Button variant="ghost" size="sm" className="h-8 text-[12px]" onClick={() => onOpenChange(false)}>
              Close
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    );
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className={contentCls}>
        {headerNode}

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 py-3">
          {isLoading ? (
            <div className="flex items-center justify-center py-8">
              <LoadingIcon variant="stripes" className="w-5 h-5 text-muted-foreground" />
            </div>
          ) : (
            <>
              <div className="flex flex-col gap-1.5">
                <Label className="text-[11px] text-muted-foreground font-medium">
                  <Term id="dashboard-visibility">Visibility</Term>
                </Label>
                <RadioGroup
                  value={visibility}
                  onValueChange={v => setVisibility(v as DashboardVisibility)}
                  className="flex flex-col gap-1.5"
                >
                  {[
                    { id: 'private' as DashboardVisibility, icon: Lock, iconClass: 'text-muted-foreground', label: 'Private', desc: 'Only you can view this dashboard.' },
                    { id: 'group' as DashboardVisibility, icon: Users, iconClass: 'text-muted-foreground', label: 'Share with groups', desc: 'Members of selected groups can view.' },
                    { id: 'public' as DashboardVisibility, icon: Globe, iconClass: 'text-muted-foreground', label: 'Public', desc: 'All users with dashboard access can view.' },
                  ].map(opt => {
                    const Icon = opt.icon;
                    const selected = visibility === opt.id;
                    return (
                      <div
                        key={opt.id}
                        className={cn(
                          'flex items-center gap-2.5 px-3 py-2 rounded-md border cursor-pointer transition-colors',
                          selected
                            ? 'border-primary bg-primary/5'
                            : 'border-border hover:border-primary/40 hover:bg-foreground/[0.03]',
                        )}
                        onClick={() => setVisibility(opt.id)}
                      >
                        <RadioGroupItem value={opt.id} id={opt.id} className="border-border" />
                        <Icon className={cn('w-[13px] h-[13px] shrink-0', opt.iconClass)} strokeWidth={1.5} />
                        <div className="flex-1 min-w-0">
                          <Label
                            htmlFor={opt.id}
                            className="text-[12.5px] font-semibold text-foreground cursor-pointer"
                          >
                            {opt.label}
                          </Label>
                          <p className="text-[11px] text-muted-foreground leading-[1.35]">
                            {opt.desc}
                          </p>
                        </div>
                      </div>
                    );
                  })}
                </RadioGroup>
              </div>

              {visibility === 'group' && (
                <div className="flex flex-col gap-1.5">
                  <Label className="text-[11px] text-muted-foreground font-medium">
                    Select groups
                  </Label>
                  <ScrollArea className="h-[180px] border border-border rounded-md">
                    {availableGroups.length === 0 ? (
                      <div className="p-3 text-center text-[11.5px] text-muted-foreground flex flex-col gap-2">
                        <p>
                          {canViewGroups
                            ? 'No groups available. Create groups in Settings to share dashboards.'
                            : 'You do not have permission to list groups.'}
                        </p>
                        {!canViewGroups && currentSharedGroups.length > 0 && (
                          <div className="border-t border-border/60 pt-2 text-left">
                            <p className="text-[11px] font-medium text-muted-foreground mb-1">
                              Currently shared with
                            </p>
                            <ul className="flex flex-col gap-1">
                              {currentSharedGroups.map(group => (
                                <li
                                  key={group.id}
                                  className="flex items-center gap-1.5 text-[12px] text-foreground"
                                >
                                  <Users className="w-[12px] h-[12px] text-muted-foreground shrink-0" />
                                  <span className="truncate">{group.name}</span>
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="p-1.5 flex flex-col gap-0.5">
                        {availableGroups.map(group => {
                          const isSelected = selectedGroups.includes(group.id);
                          return (
                            <div
                              key={group.id}
                              className={cn(
                                'flex items-center gap-2 px-2 py-1.5 rounded-[3px] cursor-pointer transition-colors',
                                isSelected ? 'bg-primary/10' : 'hover:bg-foreground/[0.04]',
                              )}
                              onClick={() => handleGroupToggle(group.id, !isSelected)}
                            >
                              <Checkbox
                                checked={isSelected}
                                aria-label={group.name}
                                onClick={e => e.stopPropagation()}
                                onCheckedChange={checked =>
                                  handleGroupToggle(group.id, checked === true)
                                }
                                className="border-border"
                              />
                              <Users className="w-[12px] h-[12px] text-muted-foreground shrink-0" />
                              <div className="flex-1 min-w-0">
                                <p className="text-[12px] font-semibold text-foreground truncate">
                                  {group.name}
                                </p>
                                {group.description && (
                                  <p className="text-[11px] text-muted-foreground truncate">
                                    {group.description}
                                  </p>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </ScrollArea>
                  {selectedGroups.length > 0 && (
                    <p className="text-[11px] text-muted-foreground tabular-nums">
                      {selectedGroups.length} group{selectedGroups.length !== 1 ? 's' : ''} selected
                    </p>
                  )}
                </div>
              )}

              {affectedUsers.length > 0 && (
                <Notice tone="warning" role="status" title="Users lost access">
                  {affectedUsers.map(u => u.user_name).join(', ')}
                </Notice>
              )}

              {error && (
                <Notice tone="danger" role="alert">{error}</Notice>
              )}
            </>
          )}
        </div>

        <div className={footerCls}>
          {pendingResult ? (
            // DSH41: the share succeeded and revoked access — the banner above is
            // visible; dismiss explicitly, handing the result to the parent now.
            <Button
              size="sm"
              className="h-8 text-[12px]"
              onClick={() => {
                if (pendingResult) onShare(pendingResult);
                onOpenChange(false);
              }}
            >
              Done
            </Button>
          ) : (
            <>
              <Button variant="ghost" size="sm" className="h-8 text-[12px]" onClick={() => onOpenChange(false)}>
                Cancel
              </Button>
              <Button
                size="sm"
                className="h-8 gap-1.5 text-[12px]"
                onClick={handleSave}
                disabled={isSaving || !hasChanges || isLoading}
              >
                {isSaving ? (
                  <>
                    <LoadingIcon variant="stripes" className="w-[12px] h-[12px]" />
                    Saving…
                  </>
                ) : (
                  <>
                    <Shield className="w-[12px] h-[12px]" />
                    Save
                  </>
                )}
              </Button>
            </>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

export default DashboardShareDialog;
