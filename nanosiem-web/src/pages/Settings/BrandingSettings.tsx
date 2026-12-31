// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Settings -> Workspace -> Branding & Logo (`/settings/branding`).
 *
 * Lets workspace administrators configure an organization display name and
 * raster logo (PNG / JPEG / WebP, re-encoded cleanly) that renders in the
 * SIEM sidebar header and stamps onto exported escalation & incident reports.
 */
import { useEffect, useRef, useState } from 'react';
import { ImagePlus, RotateCcw, Trash2, Upload } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Logo } from '@/components/ui/logo';
import { PageHeader } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { Switch } from '@/components/ui/switch';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import {
  processBrandingLogoFile,
  resetWorkspaceBranding,
  saveWorkspaceBranding,
  useWorkspaceBranding,
  type WorkspaceBranding,
} from '@/lib/workspace-branding';

export function BrandingSettings() {
  useDocumentTitle('Settings: Branding & Logo');
  const branding = useWorkspaceBranding();
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const recordAudit = Boolean(capabilities.hunts && hasPermission('hunts:view'));
  const { toast } = useToast();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [orgName, setOrgName] = useState(branding.organizationName);
  const [uploading, setUploading] = useState(false);

  useEffect(() => {
    setOrgName(branding.organizationName);
  }, [branding.organizationName]);

  const trySave = (patch: Partial<WorkspaceBranding>): WorkspaceBranding | null => {
    try {
      return saveWorkspaceBranding(patch, { recordAudit });
    } catch (err) {
      toast({
        title: 'Could not save branding',
        description: err instanceof Error ? err.message : 'Save failed',
        variant: 'destructive',
      });
      return null;
    }
  };

  const handleSaveName = () => {
    const saved = trySave({ organizationName: orgName });
    if (saved) {
      setOrgName(saved.organizationName);
      toast({ title: 'Workspace branding saved' });
    }
  };

  const handleFilePicked = async (file: File | null | undefined) => {
    if (!file) return;
    setUploading(true);
    try {
      const processed = await processBrandingLogoFile(file);
      const saved = trySave({
        organizationName: orgName,
        logoDataUrl: processed.dataUrl,
        logoWidth: processed.width,
        logoHeight: processed.height,
        logoSha256: processed.sha256,
      });
      if (saved) {
        toast({
          title: 'Custom logo updated',
          description: `${processed.width}x${processed.height}px PNG applied to header and report exports.`,
        });
      }
    } catch (err) {
      toast({
        title: 'Logo upload rejected',
        description: err instanceof Error ? err.message : 'Invalid image file',
        variant: 'destructive',
      });
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleRemoveLogo = () => {
    const saved = trySave({
      logoDataUrl: null,
      logoWidth: null,
      logoHeight: null,
      logoSha256: null,
    });
    if (saved) {
      toast({ title: 'Custom logo removed', description: 'Reverted to default nano mark.' });
    }
  };

  const handleResetAll = () => {
    resetWorkspaceBranding({ recordAudit });
    setOrgName('');
    toast({ title: 'Branding reset to defaults' });
  };

  return (
    <div className="flex w-full min-w-0 flex-col gap-6 px-6 pt-5 pb-10" data-testid="branding-settings-page">
      <PageHeader
        title="Branding & Logo"
        description="Configure your organization name and custom logo for the SIEM header and exported escalation reports."
        actions={
          (branding.logoDataUrl || branding.organizationName) && (
            <Button type="button" variant="outline" size="sm" onClick={handleResetAll}>
              <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.75} />
              Reset to default
            </Button>
          )
        }
      />

      <div className="grid max-w-[960px] grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        {/* Left: controls */}
        <div className="flex flex-col gap-5 rounded-lg border border-border bg-card p-5">
          <div className="flex flex-col gap-2">
            <SectionLabel as="label" htmlFor="branding-org-name">
              Organization display name
            </SectionLabel>
            <div className="flex items-center gap-2">
              <Input
                id="branding-org-name"
                value={orgName}
                maxLength={80}
                onChange={(e) => setOrgName(e.target.value)}
                onBlur={() => {
                  if (orgName.trim() !== branding.organizationName) handleSaveName();
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') handleSaveName();
                }}
                placeholder="e.g. Northwind Security Operations"
                className="h-8 text-[12.5px]"
              />
              <Button
                type="button"
                size="sm"
                variant="secondary"
                disabled={orgName.trim() === branding.organizationName}
                onClick={handleSaveName}
              >
                Save
              </Button>
            </div>
            <p className="text-[11.5px] text-muted-foreground">
              Shown in exported escalation PDF/HTML report headers and workspace tooltips.
            </p>
          </div>

          <div className="flex flex-col gap-2 border-t border-border/70 pt-4">
            <SectionLabel as="h2">Organization logo</SectionLabel>
            <p className="text-[11.5px] text-muted-foreground">
              Upload a horizontal transparent PNG, JPEG, or WebP (max 2 MB). Re-encoded cleanly to PNG up to 480x120px; SVG is disabled to keep standalone exports script-free.
            </p>
            <input
              ref={fileInputRef}
              type="file"
              accept="image/png,image/jpeg,image/webp"
              aria-label="Upload custom logo"
              className="hidden"
              onChange={(e) => void handleFilePicked(e.target.files?.[0])}
            />
            <div className="mt-1 flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                variant="default"
                disabled={uploading}
                onClick={() => fileInputRef.current?.click()}
              >
                <Upload className="h-3.5 w-3.5" strokeWidth={1.75} />
                {uploading ? 'Processing…' : branding.logoDataUrl ? 'Replace logo' : 'Upload logo'}
              </Button>
              {branding.logoDataUrl && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={handleRemoveLogo}
                >
                  <Trash2 className="h-3.5 w-3.5" strokeWidth={1.75} />
                  Remove logo
                </Button>
              )}
            </div>
            {branding.logoWidth && branding.logoHeight && (
              <div className="mt-1 flex flex-wrap items-center gap-3 font-mono text-[10.5px] text-muted-foreground">
                <span>
                  {branding.logoWidth}x{branding.logoHeight}px PNG
                </span>
                {branding.logoSha256 && <span>sha256 {branding.logoSha256.slice(0, 12)}</span>}
              </div>
            )}
          </div>

          <div className="flex flex-col gap-3 border-t border-border/70 pt-4">
            <SectionLabel as="h2">Placement</SectionLabel>
            <div className="flex items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="text-[12.5px] font-medium text-foreground">Show logo in SIEM header</div>
                <div className="text-[11.5px] text-muted-foreground">
                  Displays your uploaded logo at the top of the navigation sidebar.
                </div>
              </div>
              <Switch
                aria-label="Show logo in SIEM header"
                checked={branding.showInHeader}
                onCheckedChange={(checked) => {
                  trySave({ showInHeader: checked });
                }}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="text-[12.5px] font-medium text-foreground">Stamp logo on exported reports</div>
                <div className="text-[11.5px] text-muted-foreground">
                  Embeds your logo and organization name in Hunt Escalation HTML and PDF reports.
                </div>
              </div>
              <Switch
                aria-label="Stamp logo on exported reports"
                checked={branding.includeInReports}
                onCheckedChange={(checked) => {
                  trySave({ includeInReports: checked });
                }}
              />
            </div>
          </div>
        </div>

        {/* Right: live previews */}
        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-2 rounded-lg border border-border bg-card p-4">
            <SectionLabel as="h3">SIEM header preview</SectionLabel>
            <div className="flex h-12 items-center justify-between rounded-md border border-border bg-sidebar px-3.5 text-sidebar-foreground">
              <div className="flex items-center gap-2.5">
                {branding.logoDataUrl && branding.showInHeader ? (
                  <>
                    <img
                      src={branding.logoDataUrl}
                      alt={branding.organizationName || 'Organization logo'}
                      className="max-h-[22px] max-w-[148px] object-contain"
                    />
                    <span className="h-3.5 w-px bg-border" aria-hidden />
                    <Logo className="h-[13px] w-[13px] text-muted-foreground" size="small" />
                  </>
                ) : (
                  <Logo className="h-[17px]" size="normal" />
                )}
              </div>
              <span className="font-mono text-[10px] text-muted-foreground">sidebar</span>
            </div>
          </div>

          <div className="flex flex-col gap-2 rounded-lg border border-border bg-card p-4">
            <SectionLabel as="h3">Exported escalation report header</SectionLabel>
            <div className="flex flex-col gap-2.5 rounded-md border border-border bg-background p-4">
              <div className="flex items-center justify-between gap-3 border-b border-border/70 pb-3">
                <div className="flex min-w-0 items-center gap-2.5">
                  {branding.logoDataUrl && branding.includeInReports ? (
                    <img
                      src={branding.logoDataUrl}
                      alt={branding.organizationName || 'Organization logo'}
                      className="max-h-[26px] max-w-[148px] object-contain"
                    />
                  ) : (
                    <Logo className="h-[18px]" size="normal" />
                  )}
                  {branding.organizationName && (
                    <span className="truncate text-[12px] font-semibold text-foreground">
                      {branding.organizationName}
                    </span>
                  )}
                </div>
                <span className="shrink-0 rounded border border-warn/40 bg-warn/15 px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-warn">
                  TLP:AMBER
                </span>
              </div>
              <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                <span>Hunt Escalation Case Brief</span>
                <span className="inline-flex items-center gap-1.5 font-mono">
                  <span>Generated by</span>
                  <Logo className="h-[11px] w-[11px]" size="small" />
                  <span>nano</span>
                </span>
              </div>
            </div>
            {!branding.logoDataUrl && (
              <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
                <ImagePlus className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} />
                <span>Upload a logo on the left to replace the default nano header in exports.</span>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
