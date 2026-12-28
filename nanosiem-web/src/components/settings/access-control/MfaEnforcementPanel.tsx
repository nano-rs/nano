// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * MFA enforcement policy panel — a one-row admin control rendered above
 * the Users filter bar in Access Control.
 *
 * The whole stack already exists end-to-end:
 *   - `system_settings.mfa_required` boolean (Postgres)
 *   - `PUT /api/settings/mfa-required` (admin gated on `settings:system`,
 *     audit-logged)
 *   - Login enforcement in `nanosiem-core/src/auth/service.rs` — non-OIDC
 *     users without MFA enrolled get bounced to `/mfa-setup` with a
 *     challenge token before login completes.
 *
 * This component is the missing UI surface to flip the toggle. Hidden
 * for users without `settings:system` so it never appears for tier-1
 * analysts browsing the user list.
 */

import { useEffect, useState } from 'react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Switch } from '@/components/ui/switch';
import { useAuth } from '@/contexts/AuthContext';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import { Term } from '@/components/ui/term';
import { EnterpriseTerm } from '@/enterprise/components/glossary/EnterpriseTerm';
import { StatusText } from '@/components/ui/status-text';

export function MfaEnforcementPanel() {
  const { hasPermission } = useAuth();
  const { toast } = useToast();
  const canManage = hasPermission('settings:system');

  const [required, setRequired] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const fetchPolicy = () => {
    if (!canManage) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setLoadError(null);
    api.auth
      .getMfaStatus()
      .then((s) => {
        setRequired(s.mfa_required_globally);
        setLoadError(null);
      })
      .catch((err) => {
        setRequired(null);
        setLoadError(err instanceof Error ? err.message : 'Could not load MFA policy');
      })
      .finally(() => setLoading(false));
  };

  // Fetch current state on mount. Uses the existing MFA status endpoint
  // (already returns `mfa_required_globally` for any authenticated user)
  // so we don't add a new round trip for the admin-only flag.
  useEffect(() => {
    fetchPolicy();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canManage]);

  if (!canManage) return null;

  const onToggle = async (next: boolean) => {
    if (saving) return;
    const prev = required;
    setSaving(true);
    setRequired(next); // optimistic
    try {
      await api.auth.setMfaRequired(next);
      toast({
        title: next ? 'MFA required for all users' : 'MFA enforcement disabled',
        description: next
          ? 'Users without MFA must set it up the next time they sign in.'
          : 'Users may sign in without MFA. People who already set it up keep it.',
      });
    } catch (err) {
      setRequired(prev);
      toast({
        title: 'Update failed',
        description: err instanceof Error ? err.message : 'Could not save MFA policy',
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  const enabled = required === true;

  return (
    <div className="mx-6 mt-3">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-border pb-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="text-[12.5px] font-medium text-foreground">
              Require <Term id="mfa">multi-factor authentication</Term>
            </span>
            {enabled && (
              <StatusText tone="success">Organization-wide</StatusText>
            )}
          </div>
          <div className="text-[11.5px] text-muted-foreground mt-0.5 leading-snug">
            {enabled ? (
              <>
                Users with a nano password must set up MFA the next time they sign in.{' '}
                <EnterpriseTerm id="sso">SSO</EnterpriseTerm> users follow the rules of their{' '}
                <EnterpriseTerm id="identity-provider">identity provider</EnterpriseTerm>.
              </>
            ) : (
              <>
                Users may sign in with only an email and password. Turn this on to require a phone
                code for everyone with a nano password.
              </>
            )}
          </div>
        </div>
        {loading ? (
          <LoadingIcon className="w-4 h-4 text-muted-foreground" />
        ) : loadError || required === null ? (
          <div className="flex items-center gap-2 shrink-0">
            <span role="alert" className="text-[11px] text-destructive">
              {loadError || 'Unable to load MFA policy'}
            </span>
            <button
              type="button"
              onClick={fetchPolicy}
              className="h-8 px-2.5 rounded-md border border-border text-[12px] text-foreground hover:bg-foreground/5"
            >
              Retry
            </button>
          </div>
        ) : (
          <Switch
            checked={enabled}
            onCheckedChange={onToggle}
            disabled={saving}
            className="h-4 w-7"
            aria-label="Require MFA for all users"
          />
        )}
      </div>
    </div>
  );
}
