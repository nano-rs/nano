// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Workspace Branding (organization display name + custom raster logo).
 *
 * Used by:
 *  - Left sidebar / mobile header (`AppLayout.tsx`) when enabled
 *  - Executive escalation & report exports (`escalation-export.ts`, printable HTML/PDF)
 *  - Settings -> Workspace -> Branding & Logo (`/settings/branding`)
 *
 * Security invariants:
 *  - Strictly accepts raster images (PNG, JPEG, WebP) and re-encodes through an
 *    offscreen `<canvas>` to clean PNG (`data:image/png;base64,...`) capped at
 *    480x120px. Raw SVG is explicitly rejected to eliminate script/event-handler
 *    XSS in both the SIEM header and standalone HTML exports.
 *  - Every stored value is re-validated before read/render.
 */
import { useEffect, useState } from 'react';
import { authenticatedFetch } from '@/lib/authenticated-fetch';

export const WORKSPACE_BRANDING_STORAGE_KEY = 'nano:workspace-branding:v1';
const BRANDING_EVENT = 'nano:workspace-branding-changed';
const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;
const MAX_LOGO_WIDTH = 480;
const MAX_LOGO_HEIGHT = 120;
const MAX_DATA_URL_CHARS = 360_000;
const ALLOWED_MIME_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp']);
const VALID_PNG_DATA_URL = /^data:image\/png;base64,[A-Za-z0-9+/=]+$/;

export interface WorkspaceBranding {
  organizationName: string;
  logoDataUrl: string | null;
  logoWidth: number | null;
  logoHeight: number | null;
  logoSha256: string | null;
  showInHeader: boolean;
  includeInReports: boolean;
  updatedAt: string | null;
}

export const DEFAULT_WORKSPACE_BRANDING: WorkspaceBranding = {
  organizationName: '',
  logoDataUrl: null,
  logoWidth: null,
  logoHeight: null,
  logoSha256: null,
  showInHeader: true,
  includeInReports: true,
  updatedAt: null,
};

export function isValidBrandingLogoUrl(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= MAX_DATA_URL_CHARS &&
    VALID_PNG_DATA_URL.test(value)
  );
}

function sanitizeBranding(raw: unknown): WorkspaceBranding {
  if (!raw || typeof raw !== 'object') return DEFAULT_WORKSPACE_BRANDING;
  const obj = raw as Record<string, unknown>;
  const organizationName =
    typeof obj.organizationName === 'string'
      ? obj.organizationName.trim().slice(0, 80)
      : '';
  const logoDataUrl = isValidBrandingLogoUrl(obj.logoDataUrl) ? obj.logoDataUrl : null;
  const logoWidth =
    logoDataUrl && typeof obj.logoWidth === 'number' && Number.isFinite(obj.logoWidth) && obj.logoWidth > 0
      ? Math.round(obj.logoWidth)
      : null;
  const logoHeight =
    logoDataUrl && typeof obj.logoHeight === 'number' && Number.isFinite(obj.logoHeight) && obj.logoHeight > 0
      ? Math.round(obj.logoHeight)
      : null;
  const logoSha256 =
    logoDataUrl && typeof obj.logoSha256 === 'string' && /^[a-f0-9]{64}$/i.test(obj.logoSha256)
      ? obj.logoSha256.toLowerCase()
      : null;
  return {
    organizationName,
    logoDataUrl,
    logoWidth,
    logoHeight,
    logoSha256,
    showInHeader: obj.showInHeader !== false,
    includeInReports: obj.includeInReports !== false,
    updatedAt: typeof obj.updatedAt === 'string' ? obj.updatedAt : null,
  };
}

export function loadWorkspaceBranding(): WorkspaceBranding {
  if (typeof window === 'undefined') return DEFAULT_WORKSPACE_BRANDING;
  try {
    const raw = window.localStorage.getItem(WORKSPACE_BRANDING_STORAGE_KEY);
    if (!raw) return DEFAULT_WORKSPACE_BRANDING;
    return sanitizeBranding(JSON.parse(raw));
  } catch {
    return DEFAULT_WORKSPACE_BRANDING;
  }
}

function notifyBrandingChanged(): void {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent(BRANDING_EVENT));
  }
}

async function recordBrandingAuditBestEffort(branding: WorkspaceBranding): Promise<void> {
  const logoPresent = branding.logoDataUrl != null;
  // Server contract (NAN-2306) requires sha256 + dimensions whenever a logo is
  // present; skip quietly on insecure HTTP origins where `crypto.subtle` is
  // absent rather than emitting a 400.
  if (
    logoPresent &&
    (!branding.logoSha256 || branding.logoWidth == null || branding.logoHeight == null)
  ) {
    return;
  }
  try {
    const endpoint = '/api/hunts/report-branding-events';
    await authenticatedFetch(endpoint, endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        company_name_set: branding.organizationName.length > 0,
        logo_present: logoPresent,
        logo_width: logoPresent ? branding.logoWidth : null,
        logo_height: logoPresent ? branding.logoHeight : null,
        logo_sha256: logoPresent ? branding.logoSha256 : null,
      }),
    });
  } catch {
    // Non-blocking audit hook (fails open when offline or in mock preview).
  }
}

export interface SaveWorkspaceBrandingOptions {
  /** Emit a best-effort audit receipt to `/api/hunts/report-branding-events`. */
  recordAudit?: boolean;
}

export function saveWorkspaceBranding(
  next: Partial<WorkspaceBranding>,
  options?: SaveWorkspaceBrandingOptions,
): WorkspaceBranding {
  const current = loadWorkspaceBranding();
  const merged = sanitizeBranding({
    ...current,
    ...next,
    updatedAt: new Date().toISOString(),
  });
  if (typeof window !== 'undefined') {
    try {
      window.localStorage.setItem(WORKSPACE_BRANDING_STORAGE_KEY, JSON.stringify(merged));
    } catch {
      throw new Error('Could not save branding in browser storage (quota exceeded). Try a smaller logo.');
    }
    notifyBrandingChanged();
  }
  if (options?.recordAudit) {
    void recordBrandingAuditBestEffort(merged);
  }
  return merged;
}

export function resetWorkspaceBranding(options?: SaveWorkspaceBrandingOptions): WorkspaceBranding {
  if (typeof window !== 'undefined') {
    try {
      window.localStorage.removeItem(WORKSPACE_BRANDING_STORAGE_KEY);
    } catch {
      // Ignore storage errors.
    }
    notifyBrandingChanged();
  }
  if (options?.recordAudit) {
    void recordBrandingAuditBestEffort(DEFAULT_WORKSPACE_BRANDING);
  }
  return DEFAULT_WORKSPACE_BRANDING;
}

async function sha256Hex(bytes: Uint8Array): Promise<string | null> {
  try {
    if (typeof crypto === 'undefined' || !crypto.subtle) return null;
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

function decodeBase64Bytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export interface ProcessedLogo {
  dataUrl: string;
  width: number;
  height: number;
  sha256: string | null;
}

/**
 * Validate a user-selected raster image and re-encode it to a sanitized PNG
 * data URL bounded to 480x120px. Rejects SVG and oversized files.
 */
export async function processBrandingLogoFile(file: File): Promise<ProcessedLogo> {
  if (!ALLOWED_MIME_TYPES.has(file.type)) {
    throw new Error('Only PNG, JPEG, or WebP images are supported (SVG is disabled for security).');
  }
  if (file.size <= 0) {
    throw new Error('Selected file is empty.');
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    throw new Error('Logo file must be 2 MB or smaller.');
  }

  const objectUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Could not decode image file.'));
      el.src = objectUrl;
    });

    const natW = img.naturalWidth || img.width;
    const natH = img.naturalHeight || img.height;
    if (natW <= 0 || natH <= 0) {
      throw new Error('Image has invalid dimensions.');
    }

    const scale = Math.min(1, MAX_LOGO_WIDTH / natW, MAX_LOGO_HEIGHT / natH);
    const width = Math.max(1, Math.round(natW * scale));
    const height = Math.max(1, Math.round(natH * scale));

    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      throw new Error('Browser canvas is unavailable.');
    }
    ctx.clearRect(0, 0, width, height);
    ctx.drawImage(img, 0, 0, width, height);

    const dataUrl = canvas.toDataURL('image/png');
    if (!isValidBrandingLogoUrl(dataUrl)) {
      throw new Error('Encoded logo is too large after resize. Try a simpler PNG or smaller dimensions.');
    }
    const base64 = dataUrl.slice('data:image/png;base64,'.length);
    const sha256 = await sha256Hex(decodeBase64Bytes(base64));
    return { dataUrl, width, height, sha256 };
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

export function useWorkspaceBranding(): WorkspaceBranding {
  const [branding, setBranding] = useState<WorkspaceBranding>(() => loadWorkspaceBranding());

  useEffect(() => {
    const refresh = () => setBranding(loadWorkspaceBranding());
    const onStorage = (e: StorageEvent) => {
      if (e.key === WORKSPACE_BRANDING_STORAGE_KEY || e.key === null) refresh();
    };
    window.addEventListener(BRANDING_EVENT, refresh);
    window.addEventListener('storage', onStorage);
    return () => {
      window.removeEventListener(BRANDING_EVENT, refresh);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  return branding;
}
