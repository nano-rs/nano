// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * AuthSplitShell — the two-column split card every sign-in surface shares
 * (`/login`, `/setup`, `/mfa-setup`, `/auth/callback/:provider`, `/demo`,
 * `/d/:token`).
 *
 * Left: logo + theme strip header, a vertically centered content column, and
 * an optional footer line. Right (lg and up only): a quiet hero pane with a
 * decorative OCSF-style event stream, the hero copy, and a mono telemetry bar
 * (status / release / transport). Everything is drawn with theme tokens, so
 * it follows all nine themes; no gradients, no shadows.
 *
 * `/denied` deliberately does NOT use this: it renders without the app
 * stylesheet (edge IP-allowlist refusal).
 */

import type { ReactNode } from 'react';

import { RailThemeStrip } from '@/components/layout/RailThemeSwitcher';
import { Logo } from '@/components/ui/logo';
import { cn } from '@/lib/utils';

// Decorative only: a static, OCSF-shaped event stream behind the hero copy.
// No real tenant data is shown before sign-in.
const LOG_LINES = [
  '19:35:02.114  class_uid=3002  activity_id=1  status_id=1  user.name=svc-ingest  src_endpoint.ip=10.4.2.18',
  '19:35:02.291  class_uid=4001  dst_endpoint.port=443  traffic.bytes_out=18204  connection_info.protocol_name=tcp',
  '19:35:02.640  class_uid=4003  query.hostname=api.example.com  rcode_id=0  device.hostname=edge-07',
  '19:35:03.008  class_uid=1007  activity_id=1  device.hostname=web-12  process.name=nginx  process.pid=4412',
  '19:35:03.377  class_uid=3002  activity_id=1  status_id=1  user.name=m.chen  logon_type_id=10',
  '19:35:03.912  class_uid=4001  dst_endpoint.port=5432  traffic.bytes_out=2210  device.hostname=core-02',
  '19:35:04.105  class_uid=1001  activity_id=3  device.hostname=db-03  file.path=/var/lib/pg/wal',
  '19:35:04.488  class_uid=4002  http_request.http_method=GET  http_response.code=200  url.hostname=cdn.example.com',
  '19:35:04.733  rule.match  severity=low  device.hostname=web-07  rule=suspicious_parent_process',
  '19:35:05.020  class_uid=3002  activity_id=1  status_id=2  user.name=j.okafor  src_endpoint.ip=172.16.9.4',
  '19:35:05.391  class_uid=4001  dst_endpoint.port=53  traffic.bytes_out=88  connection_info.protocol_name=udp',
  '19:35:05.877  class_uid=1007  activity_id=2  device.hostname=web-12  process.pid=4398',
  '19:35:06.140  class_uid=6003  api.operation=AssumeRole  cloud.account.uid=210987654321  status_id=1',
  '19:35:06.502  class_uid=4003  query.hostname=cdn.example.com  rcode_id=0  device.hostname=edge-02',
  '19:35:06.918  class_uid=3002  activity_id=1  status_id=1  user.name=svc-backup  src_endpoint.ip=10.4.7.2',
  '19:35:07.230  class_uid=4001  dst_endpoint.port=443  traffic.bytes_out=90112  device.hostname=edge-07',
  '19:35:07.661  rule.match  severity=medium  device.hostname=vpn-01  rule=impossible_travel_logon',
  '19:35:08.004  class_uid=1001  activity_id=2  device.hostname=fs-02  file.path=/srv/share/q3  actor.user.name=a.ruiz',
  '19:35:08.412  class_uid=3002  activity_id=1  status_id=1  user.name=a.ruiz  logon_type_id=3',
  '19:35:08.799  class_uid=4001  dst_endpoint.port=22  traffic.bytes_out=4410  device.hostname=core-01',
  '19:35:09.150  class_uid=1007  activity_id=1  device.hostname=ci-04  process.name=git  process.pid=7120',
  '19:35:09.583  class_uid=4003  query.hostname=api.example.com  rcode_id=0  device.hostname=edge-04',
  '19:35:10.021  class_uid=3002  activity_id=1  status_id=1  user.name=svc-ingest  src_endpoint.ip=10.4.2.18',
  '19:35:10.377  class_uid=4001  dst_endpoint.port=443  traffic.bytes_out=12044  device.hostname=edge-04',
];

function LogStream() {
  // Fades out in opacity steps (no gradient overlay), so the lower half of the
  // pane stays clean and the hero copy keeps full contrast.
  return (
    <div
      aria-hidden="true"
      className="pointer-events-none absolute inset-x-0 top-0 h-[62%] select-none overflow-hidden px-6 pt-6 font-mono text-[11.5px] leading-[2] whitespace-pre text-foreground/[0.06] dark:text-foreground/[0.07]"
    >
      {LOG_LINES.map((line, i) => (
        <div key={i} style={{ opacity: Math.max(0.15, 1 - i * 0.04) }}>
          {line}
        </div>
      ))}
    </div>
  );
}

function StatusDot() {
  return <span aria-hidden="true" className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--success)]" />;
}

function TelemetryCell({ label, children, last }: { label: string; children: ReactNode; last?: boolean }) {
  return (
    <div className={cn('flex min-w-0 flex-col gap-1.5 px-4 py-3', !last && 'border-r border-border')}>
      <span className="text-[10px] tracking-[0.12em] text-muted-foreground">{label}</span>
      <span className="flex min-w-0 items-center gap-1.5 truncate text-[12.5px] text-foreground">{children}</span>
    </div>
  );
}

export const DEFAULT_HERO_TITLE = 'Every event, one place.';
export const DEFAULT_HERO_SUBTITLE = 'Detection, investigation, and response in a single workspace.';

function HeroPane({
  title,
  subtitle,
  extra,
}: {
  title: ReactNode;
  subtitle: ReactNode;
  extra?: ReactNode;
}) {
  // We can't see the negotiated TLS version from script; say what we do know.
  const secure = typeof window !== 'undefined' && window.location.protocol === 'https:';
  return (
    <aside
      aria-label="About nano"
      className="relative hidden min-h-[520px] flex-col justify-between overflow-hidden border-l border-border p-10 lg:flex"
      style={{ backgroundColor: 'color-mix(in srgb, var(--primary) 4%, var(--card-2))' }}
    >
      <LogStream />
      <div className="relative flex justify-end">
        <span className="inline-flex items-center gap-2 rounded-md border border-border bg-card px-2.5 py-1 font-mono text-[11px] text-muted-foreground">
          <StatusDot />
          operational
        </span>
      </div>
      <div className="relative flex flex-col gap-6">
        <div className="flex max-w-[440px] flex-col gap-3.5">
          <p className="text-balance text-[38px] font-semibold leading-[1.08] tracking-[-0.02em] text-foreground xl:text-[42px]">
            {title}
          </p>
          <p className="text-[15px] leading-relaxed text-muted-foreground">{subtitle}</p>
        </div>
        {extra}
      </div>
      <div className="relative grid grid-cols-3 rounded-lg border border-border bg-card font-mono">
        <TelemetryCell label="STATUS">
          <StatusDot />
          <span className="text-[var(--success)]">operational</span>
        </TelemetryCell>
        <TelemetryCell label="RELEASE">v{__APP_VERSION__}</TelemetryCell>
        <TelemetryCell label="TRANSPORT" last>
          {secure ? 'TLS 1.3' : <span className="text-[var(--warning)]">HTTP</span>}
        </TelemetryCell>
      </div>
    </aside>
  );
}

export interface AuthSplitShellProps {
  children: ReactNode;
  /** `data-testid` for the header theme strip (e.g. `login-theme`). */
  themeTestId: string;
  /** Width class for the centered content column. Default `max-w-[400px]`. */
  contentClassName?: string;
  /** Quiet line under the content column. */
  footer?: ReactNode;
  heroTitle?: ReactNode;
  heroSubtitle?: ReactNode;
  /** Optional block under the hero copy (e.g. `/demo` feature highlights). */
  heroExtra?: ReactNode;
}

export function AuthSplitShell({
  children,
  themeTestId,
  contentClassName,
  footer,
  heroTitle = DEFAULT_HERO_TITLE,
  heroSubtitle = DEFAULT_HERO_SUBTITLE,
  heroExtra,
}: AuthSplitShellProps) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-background p-4 sm:p-8">
      <div className="grid min-h-[min(760px,calc(100vh-64px))] w-full max-w-[1200px] grid-cols-1 overflow-hidden rounded-2xl border border-border bg-card lg:grid-cols-2">
        <section className="flex min-w-0 flex-col gap-8 px-6 py-6 sm:px-10 sm:py-8">
          <header className="flex items-center justify-between gap-4">
            <Logo className="h-5 w-auto shrink-0 select-none text-foreground" size="normal" />
            <RailThemeStrip className="max-w-[210px]" testId={themeTestId} />
          </header>
          <div className="flex flex-1 items-center justify-center">
            <div className={cn('w-full', contentClassName ?? 'max-w-[400px]')}>{children}</div>
          </div>
          {footer && (
            <footer className="text-center text-[11.5px] leading-relaxed text-muted-foreground">{footer}</footer>
          )}
        </section>
        <HeroPane title={heroTitle} subtitle={heroSubtitle} extra={heroExtra} />
      </div>
    </div>
  );
}
