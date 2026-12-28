// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';
import { copyText } from './clipboard';

describe('copyText', () => {
  const originalClipboard = navigator.clipboard;
  const originalExecCommand = document.execCommand;
  const originalSecureContext = Object.getOwnPropertyDescriptor(window, 'isSecureContext');

  afterEach(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: originalClipboard,
    });
    document.execCommand = originalExecCommand;
    if (originalSecureContext) {
      Object.defineProperty(window, 'isSecureContext', originalSecureContext);
    }
  });

  it('uses navigator.clipboard.writeText when available in a secure context', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(window, 'isSecureContext', { configurable: true, value: true });
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    await expect(copyText('curl http://localhost:18080/ingest')).resolves.toBe(true);
    expect(writeText).toHaveBeenCalledWith('curl http://localhost:18080/ingest');
  });

  it('falls back to execCommand("copy") when navigator.clipboard.writeText rejects', async () => {
    const writeText = vi.fn().mockRejectedValue(new DOMException('Denied', 'NotAllowedError'));
    Object.defineProperty(window, 'isSecureContext', { configurable: true, value: true });
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });
    const execSpy = vi.fn().mockReturnValue(true);
    document.execCommand = execSpy;

    await expect(copyText('fallback-token-value')).resolves.toBe(true);
    expect(execSpy).toHaveBeenCalledWith('copy');
  });

  it('falls back to execCommand("copy") on non-secure HTTP origins where clipboard API is absent', async () => {
    Object.defineProperty(window, 'isSecureContext', { configurable: true, value: false });
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: undefined,
    });
    const execSpy = vi.fn().mockReturnValue(true);
    document.execCommand = execSpy;

    await expect(copyText('http-lan-snippet')).resolves.toBe(true);
    expect(execSpy).toHaveBeenCalledWith('copy');
  });

  it.each(['dialog', 'alertdialog', 'menu'])('keeps the fallback inside an open %s, which traps focus', async (role) => {
    Object.defineProperty(window, 'isSecureContext', { configurable: true, value: false });
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
    const host = document.createElement('div');
    host.setAttribute('role', role);
    const button = document.createElement('button');
    host.appendChild(button);
    document.body.appendChild(host);
    button.focus();
    let copiedFrom: Element | null = null;
    document.execCommand = vi.fn(() => {
      copiedFrom = document.activeElement;
      return host.contains(copiedFrom);
    });

    await expect(copyText('secret')).resolves.toBe(true);
    expect((copiedFrom as HTMLTextAreaElement | null)?.value).toBe('secret');
    expect(document.activeElement).toBe(button);
    host.remove();
  });

  it('mounts the fallback textarea inside an open dialog when activeElement is document.body', async () => {
    Object.defineProperty(window, 'isSecureContext', { configurable: true, value: false });
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
    const dialog = document.createElement('div');
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('data-state', 'open');
    document.body.appendChild(dialog);
    (document.activeElement as HTMLElement | null)?.blur?.();
    expect(document.activeElement).toBe(document.body);

    let copiedFrom: Element | null = null;
    let parentDuringCopy: Element | null = null;
    document.execCommand = vi.fn(() => {
      copiedFrom = document.activeElement;
      parentDuringCopy = copiedFrom?.parentElement ?? null;
      return dialog.contains(copiedFrom);
    });

    try {
      await expect(copyText('dialog-secret')).resolves.toBe(true);
      expect((copiedFrom as HTMLTextAreaElement | null)?.tagName).toBe('TEXTAREA');
      expect((copiedFrom as HTMLTextAreaElement | null)?.value).toBe('dialog-secret');
      expect(parentDuringCopy).toBe(dialog);
    } finally {
      dialog.remove();
    }
  });

  it('prefers the topmost open overlay and ignores closed overlays when activeElement is document.body', async () => {
    Object.defineProperty(window, 'isSecureContext', { configurable: true, value: false });
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined });
    const baseDialog = document.createElement('div');
    baseDialog.setAttribute('role', 'dialog');
    baseDialog.setAttribute('data-state', 'open');
    const topAlert = document.createElement('div');
    topAlert.setAttribute('role', 'alertdialog');
    topAlert.setAttribute('data-state', 'open');
    const closedMenu = document.createElement('div');
    closedMenu.setAttribute('role', 'menu');
    closedMenu.setAttribute('data-state', 'closed');
    document.body.append(baseDialog, topAlert, closedMenu);
    (document.activeElement as HTMLElement | null)?.blur?.();
    expect(document.activeElement).toBe(document.body);

    let parentDuringCopy: Element | null = null;
    document.execCommand = vi.fn(() => {
      parentDuringCopy = document.activeElement?.parentElement ?? null;
      return topAlert.contains(document.activeElement);
    });

    try {
      await expect(copyText('topmost-secret')).resolves.toBe(true);
      expect(parentDuringCopy).toBe(topAlert);
    } finally {
      baseDialog.remove();
      topAlert.remove();
      closedMenu.remove();
    }
  });
});
