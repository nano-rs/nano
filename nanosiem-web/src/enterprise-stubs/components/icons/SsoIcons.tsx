// SPDX-License-Identifier: AGPL-3.0-or-later

// Open-edition stubs for SSO provider icons. The real brand marks (Microsoft,
// Google, Okta, JumpCloud) live under `@/enterprise/components/icons/SsoIcons`.
// Render a neutral stroke-only shield icon fallback instead of `null` so no
// button or settings row can ever mount an invisible/empty icon in open builds.

import type { FC } from 'react';

interface IconProps {
  className?: string;
}

export function GenericSsoIcon({ className }: IconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      className={className}
      aria-hidden="true"
      xmlns="http://www.w3.org/2000/svg"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M12 3l7.5 3v5.25c0 4.6-3.15 8.35-7.5 9.75c-4.35-1.4-7.5-5.15-7.5-9.75V6z" />
      <circle cx="12" cy="10.5" r="2" />
      <path d="M12 12.5V16" />
    </svg>
  );
}

export const MicrosoftIcon: FC<IconProps> = GenericSsoIcon;
export const GoogleIcon: FC<IconProps> = GenericSsoIcon;
export const OktaIcon: FC<IconProps> = GenericSsoIcon;
export const JumpCloudIcon: FC<IconProps> = GenericSsoIcon;

export function getSsoIcon(_provider: { name: string; slug: string }): FC<IconProps> {
  return GenericSsoIcon;
}
