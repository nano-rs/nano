// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Command Palette Component
 *
 * Global command palette for quick navigation and actions (Cmd+K / Ctrl+K).
 * Inspired by Linear's command palette.
 */

import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command';
import {
  Activity,
  AlertTriangle,
  Bell,
  Bot,
  Briefcase,
  Crosshair,
  FileBarChart2,
  FileText,
  GitBranch,
  HeartPulse,
  Home,
  LayoutDashboard,
  Layers,
  List,
  Network,
  Package,
  Plus,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  Table,
  Target,
  User,
  Workflow,
  Zap,
} from 'lucide-react';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities, type Capabilities } from '@/hooks/use-capabilities';
import { ingestionHomeFor } from '@/lib/ingestion-paths';

interface CommandDefinition {
  id: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  action: () => void;
  /** Every permission listed is required (e.g. create actions need both view + create). */
  permission?: string | string[];
  /** At least one of these permissions grants access (matching PermissionRoute anyPermission). */
  anyPermission?: string[];
  /** Build capability the target surface needs (open-core builds drop it). */
  capability?: keyof Capabilities;
  /** Hide from demo users (e.g. AI settings, matching SETTINGS_SECTIONS). */
  demoHidden?: boolean;
  group: 'navigation' | 'actions' | 'settings';
}

export function CommandPalette() {
  const [open, setOpen] = useState(false);
  const navigate = useNavigate();
  const { hasPermission, isDemoUser } = useAuth();
  const { capabilities } = useCapabilities();

  // Toggle command palette with Cmd+K / Ctrl+K (case-insensitive for Caps Lock, ignoring Shift/Alt chords)
  useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setOpen((prev) => !prev);
      }
    };

    document.addEventListener('keydown', down);
    return () => document.removeEventListener('keydown', down);
  }, []);

  const runCommand = useCallback((command: () => void) => {
    setOpen(false);
    command();
  }, []);

  // Define all commands — permissions and capabilities mirror App.tsx routes.
  const commands: CommandDefinition[] = [
    // Navigation
    {
      id: 'home',
      label: 'Go to Home',
      icon: Home,
      action: () => navigate('/'),
      anyPermission: ['dashboards:view', 'search:view'],
      group: 'navigation',
    },
    {
      id: 'dashboards',
      label: 'Go to Dashboards',
      icon: LayoutDashboard,
      action: () => navigate('/dashboards'),
      permission: 'dashboards:view',
      group: 'navigation',
    },
    {
      id: 'search',
      label: 'Go to Search',
      icon: Search,
      action: () => navigate('/search'),
      permission: 'search:view',
      group: 'navigation',
    },
    {
      id: 'reports',
      label: 'Go to Reports',
      icon: FileBarChart2,
      action: () => navigate('/reports'),
      permission: 'search:view',
      group: 'navigation',
    },
    {
      id: 'alerts',
      label: 'Go to Alerts',
      icon: AlertTriangle,
      action: () => navigate('/alerts'),
      permission: 'alerts:view',
      group: 'navigation',
    },
    {
      id: 'observability',
      label: 'Go to Observability',
      icon: Activity,
      action: () => navigate('/observability'),
      permission: 'search:execute',
      group: 'navigation',
    },
    {
      id: 'cases',
      label: 'Go to Cases',
      icon: Briefcase,
      action: () => navigate('/inbox'),
      permission: 'cases:view',
      capability: 'cases',
      group: 'navigation',
    },
    {
      id: 'playbooks',
      label: 'Go to Playbooks',
      icon: List,
      action: () => navigate('/playbooks'),
      permission: 'playbooks:view',
      capability: 'playbooks',
      group: 'navigation',
    },
    {
      id: 'detections',
      label: 'Go to Rules',
      icon: Shield,
      action: () => navigate('/rules'),
      permission: 'detections:view',
      group: 'navigation',
    },
    {
      id: 'mitre-coverage',
      label: 'Go to MITRE Coverage',
      icon: Target,
      action: () => navigate('/rules/coverage'),
      permission: 'detections:view',
      group: 'navigation',
    },
    {
      id: 'lookup-tables',
      label: 'Go to Lookup Tables',
      icon: Table,
      action: () => navigate('/rules/lookup-tables'),
      permission: 'lookup:view',
      group: 'navigation',
    },
    {
      id: 'ioc-lists',
      label: 'Go to IOC Lists',
      icon: ShieldCheck,
      action: () => navigate('/rules/ioc-lists'),
      permission: 'enrichments:view',
      capability: 'iocLists',
      group: 'navigation',
    },
    {
      id: 'ai-tuning',
      label: 'Go to AI Tuning',
      icon: PivtIcon,
      action: () => navigate('/rules/tuning'),
      permission: 'detections:view',
      capability: 'aiTuning',
      group: 'navigation',
    },
    {
      id: 'hunts',
      label: 'Go to Hunts',
      icon: Crosshair,
      action: () => navigate('/hunts'),
      permission: 'hunts:view',
      capability: 'hunts',
      group: 'navigation',
    },
    {
      id: 'notebooks',
      label: 'Go to Notebooks',
      icon: FileText,
      action: () => navigate('/notebooks'),
      permission: 'notebooks:view',
      capability: 'notebooks',
      group: 'navigation',
    },
    {
      id: 'prevalence',
      label: 'Go to Prevalence',
      icon: Network,
      action: () => navigate('/prevalence'),
      permission: 'prevalence:view',
      group: 'navigation',
    },
    {
      id: 'risk',
      label: 'Go to Risk Scoring',
      icon: Zap,
      action: () => navigate('/risk'),
      permission: 'risk:view',
      capability: 'risk',
      group: 'navigation',
    },
    {
      id: 'siem-health',
      label: 'Go to SIEM Health',
      icon: HeartPulse,
      action: () => navigate('/platform/health'),
      permission: 'settings:system',
      group: 'navigation',
    },
    {
      id: 'marketplace',
      label: 'Go to Marketplace',
      icon: Package,
      action: () => navigate('/marketplace'),
      permission: 'enrichments:view',
      group: 'navigation',
    },
    {
      id: 'automation',
      label: 'Go to Automation',
      icon: Workflow,
      action: () => navigate('/automation/runs'),
      permission: 'soar:view',
      capability: 'soar',
      group: 'navigation',
    },
    {
      id: 'log-sources',
      label: 'Go to Log Sources',
      icon: Layers,
      action: () => navigate(ingestionHomeFor(hasPermission)),
      anyPermission: ['log_sources:view', 'source_configs:view', 'credentials:view'],
      group: 'navigation',
    },
    {
      id: 'pipelines',
      label: 'Go to Pipelines',
      icon: GitBranch,
      action: () => navigate('/ingestion/pipelines'),
      permission: 'parsers:view',
      group: 'navigation',
    },

    // Actions
    {
      id: 'open-pivt',
      label: 'Open pivt Assistant',
      icon: PivtIcon,
      action: () => window.dispatchEvent(new CustomEvent('pivt:open-panel')),
      permission: 'melod:chat',
      capability: 'melod',
      group: 'actions',
    },
    {
      id: 'new-case',
      label: 'Create New Case',
      icon: Plus,
      // The Signal Inbox opens its New investigation flyout on this state
      // (/cases is a redirect that drops navigation state, NAN-5864).
      action: () => navigate('/inbox', { state: { openNewCase: true } }),
      permission: ['cases:view', 'cases:create'],
      capability: 'cases',
      group: 'actions',
    },
    {
      id: 'new-detection',
      label: 'Create New Rule',
      icon: Plus,
      action: () => navigate('/rules/editor/new'),
      permission: 'detections:create',
      group: 'actions',
    },
    {
      id: 'new-notebook',
      label: 'Create New Notebook',
      icon: Plus,
      action: () => navigate('/notebooks', { state: { openNewNotebook: true } }),
      permission: ['notebooks:view', 'notebooks:create'],
      capability: 'notebooks',
      group: 'actions',
    },

    // Settings
    {
      id: 'user-settings',
      label: 'User Settings',
      icon: User,
      action: () => navigate('/settings/user'),
      group: 'settings',
    },
    {
      id: 'notifications-settings',
      label: 'Notifications Settings',
      icon: Bell,
      action: () => navigate('/settings/notifications'),
      permission: 'settings:webhooks',
      group: 'settings',
    },
    {
      id: 'case-settings',
      label: 'Case Settings',
      icon: Settings,
      action: () => navigate('/settings/cases'),
      permission: 'settings:system',
      capability: 'cases',
      group: 'settings',
    },
    {
      id: 'ai-settings',
      label: 'AI & pivt Settings',
      icon: Bot,
      action: () => navigate('/settings/ai'),
      anyPermission: ['settings:ai', 'settings:ai_providers', 'settings:agent_models'],
      capability: 'melod',
      demoHidden: true,
      group: 'settings',
    },
    {
      id: 'access-control',
      label: 'Access Control',
      icon: User,
      action: () => navigate('/settings/access-control'),
      anyPermission: ['users:view', 'groups:view', 'roles:view', 'apikeys:view', 'sessions:admin'],
      group: 'settings',
    },
    {
      id: 'storage-settings',
      label: 'Storage Settings',
      icon: Settings,
      action: () => navigate('/settings/storage'),
      permission: 'settings:retention',
      group: 'settings',
    },
  ];

  // Filter commands on permissions, demo restrictions, and build capabilities:
  // an open-core build never offers a command whose surface it does not ship (NAN-5864).
  const filteredCommands = commands.filter((cmd) => {
    if (cmd.capability && !capabilities[cmd.capability]) return false;
    if (cmd.demoHidden && isDemoUser) return false;
    if (cmd.permission && ![cmd.permission].flat().every((p) => hasPermission(p))) return false;
    if (cmd.anyPermission && !cmd.anyPermission.some((p) => hasPermission(p))) return false;
    return true;
  });

  const navigationCommands = filteredCommands.filter((cmd) => cmd.group === 'navigation');
  const actionCommands = filteredCommands.filter((cmd) => cmd.group === 'actions');
  const settingsCommands = filteredCommands.filter((cmd) => cmd.group === 'settings');

  return (
    <CommandDialog open={open} onOpenChange={setOpen}>
      <CommandInput placeholder="Type a command or search..." />
      <CommandList>
        <CommandEmpty>No results found.</CommandEmpty>

        {navigationCommands.length > 0 && (
          <CommandGroup heading="Navigation">
            {navigationCommands.map((cmd) => (
              <CommandItem key={cmd.id} onSelect={() => runCommand(cmd.action)}>
                <cmd.icon className="mr-2 h-4 w-4" />
                <span>{cmd.label}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}

        {actionCommands.length > 0 && (
          <>
            <CommandSeparator />
            <CommandGroup heading="Actions">
              {actionCommands.map((cmd) => (
                <CommandItem key={cmd.id} onSelect={() => runCommand(cmd.action)}>
                  <cmd.icon className="mr-2 h-4 w-4" />
                  <span>{cmd.label}</span>
                  </CommandItem>
              ))}
            </CommandGroup>
          </>
        )}

        {settingsCommands.length > 0 && (
          <>
            <CommandSeparator />
            <CommandGroup heading="Settings">
              {settingsCommands.map((cmd) => (
                <CommandItem key={cmd.id} onSelect={() => runCommand(cmd.action)}>
                  <cmd.icon className="mr-2 h-4 w-4" />
                  <span>{cmd.label}</span>
                  </CommandItem>
              ))}
            </CommandGroup>
          </>
        )}
      </CommandList>
    </CommandDialog>
  );
}
