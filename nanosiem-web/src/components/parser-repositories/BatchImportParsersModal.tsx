// SPDX-License-Identifier: AGPL-3.0-or-later

import { useState, useMemo, useCallback, useEffect } from 'react';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Progress } from '@/components/ui/progress';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Download,
  CircleCheck,
  XCircle,
  CircleAlert,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { api } from '@/lib/api';
import type { RepositoryParser, BatchImportParserItem } from '@/lib/api/parser-repositories';
import { useToast } from '@/hooks/use-toast';
import { PermissionAction } from '@/components/repositories/PermissionAction';
import type { ActionAccess } from '@/components/repositories/repository-action-policy';

interface BatchImportParsersModalProps {
  repositoryId: string;
  parsers: RepositoryParser[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSuccess: () => void;
  getImportAccess: (items: BatchImportParserItem[]) => ActionAccess;
}

interface ParserImportConfig {
  selected: boolean;
  importType: 'linked' | 'forked';
  ingestionMethod: string;
}

export function BatchImportParsersModal({
  repositoryId,
  parsers,
  open,
  onOpenChange,
  onSuccess,
  getImportAccess,
}: BatchImportParsersModalProps) {
  const { toast } = useToast();

  const [configs, setConfigs] = useState<Record<string, ParserImportConfig>>({});
  const [importing, setImporting] = useState(false);
  const [importProgress, setImportProgress] = useState<{
    imported: number;
    skipped: number;
    failed: number;
    total: number;
    failedItems: { path: string; error: string }[];
  }>({ imported: 0, skipped: 0, failed: 0, total: 0, failedItems: [] });

  // Initialize configs when modal opens
  useEffect(() => {
    if (!open) return;
    const initial: Record<string, ParserImportConfig> = {};
    for (const parser of parsers) {
      initial[parser.id] = {
        selected: true,
        importType: 'linked',
        ingestionMethod: 'routed',
      };
    }
    setConfigs(initial);
    setImporting(false);
    setImportProgress({ imported: 0, skipped: 0, failed: 0, total: 0, failedItems: [] });
  }, [open, parsers]);

  const selectedCount = useMemo(
    () => Object.values(configs).filter((c) => c.selected).length,
    [configs]
  );

  const updateConfig = useCallback((parserId: string, updates: Partial<ParserImportConfig>) => {
    setConfigs((prev) => ({
      ...prev,
      [parserId]: { ...prev[parserId], ...updates },
    }));
  }, []);

  const toggleAll = useCallback(
    (selected: boolean) => {
      setConfigs((prev) => {
        const next = { ...prev };
        for (const id of Object.keys(next)) {
          next[id] = { ...next[id], selected };
        }
        return next;
      });
    },
    []
  );

  const setBulkImportType = useCallback((importType: 'linked' | 'forked') => {
    setConfigs((prev) => {
      const next = { ...prev };
      for (const id of Object.keys(next)) {
        if (next[id].selected) {
          next[id] = { ...next[id], importType };
        }
      }
      return next;
    });
  }, []);

  const setBulkIngestionMethod = useCallback((ingestionMethod: string) => {
    setConfigs((prev) => {
      const next = { ...prev };
      for (const id of Object.keys(next)) {
        if (next[id].selected) {
          next[id] = { ...next[id], ingestionMethod };
        }
      }
      return next;
    });
  }, []);

  const getFolder = (filePath: string) => {
    const parts = filePath.split('/');
    return parts.length > 1 ? parts.slice(0, -1).join('/') : '';
  };

  const buildItems = (): BatchImportParserItem[] => {
    const selectedParsers = parsers.filter((p) => configs[p.id]?.selected);
    return selectedParsers.map((parser) => {
      const config = configs[parser.id];
      return {
        path: parser.file_path,
        import_type: config.importType,
        ingestion_method: config.ingestionMethod,
      };
    });
  };

  const plannedItems = buildItems();
  const importAccess = getImportAccess(plannedItems);

  const handleImport = async () => {
    if (plannedItems.length === 0 || !importAccess.allowed) return;

    setImporting(true);

    setImportProgress({ imported: 0, skipped: 0, failed: 0, total: plannedItems.length, failedItems: [] });

    try {
      const result = await api.parserRepositories.batchImport(repositoryId, plannedItems);

      setImportProgress({
        imported: result.imported,
        skipped: result.skipped,
        failed: result.failed.length,
        total: plannedItems.length,
        failedItems: result.failed,
      });

      toast({
        title: 'Batch import complete',
        description: `Imported ${result.imported}, skipped ${result.skipped}${result.failed.length > 0 ? `, ${result.failed.length} failed` : ''}`,
        variant: result.failed.length > 0 ? 'destructive' : 'default',
      });

      if (result.failed.length === 0) {
        onSuccess();
      }
    } catch (err: unknown) {
      toast({
        title: 'Batch import failed',
        description: err instanceof Error ? err.message : 'Failed to import parsers',
        variant: 'destructive',
      });
      setImporting(false);
    }
  };

  const importDone = importing && importProgress.imported + importProgress.skipped + importProgress.failed === importProgress.total && importProgress.total > 0;
  const progressPercent = importProgress.total > 0
    ? ((importProgress.imported + importProgress.skipped + importProgress.failed) / importProgress.total) * 100
    : 0;

  return (
    <DetailSheet
      open={open}
      // An import in flight cannot be cancelled; only Done closes once it starts.
      onOpenChange={(o) => { if (!importing) onOpenChange(o); }}
      size="lg"
      breadcrumb={['Repositories', 'Parsers']}
      icon={<Download className="h-3.5 w-3.5" />}
      title="Batch Import Parsers"
      description="Import multiple parsers at once."
      meta={
        <>
          <span>{parsers.length} available</span>
          <span>{selectedCount} selected</span>
        </>
      }
      bodyClassName="flex flex-col overflow-hidden p-0"
      footer={
        importDone ? (
          <Button size="sm" className="h-8 text-[12px]" onClick={() => { onOpenChange(false); onSuccess(); }}>
            Done
          </Button>
        ) : (
          <>
            <Button variant="outline" size="sm" className="h-8 text-[12px]" onClick={() => onOpenChange(false)} disabled={importing}>
              Cancel
            </Button>
            <PermissionAction access={importAccess}>
              <Button
                size="sm"
                className="h-8 text-[12px] gap-1.5"
                onClick={handleImport}
                disabled={importing || selectedCount === 0 || !importAccess.allowed}
              >
                {importing ? (
                  <LoadingIcon variant="parse" className="h-[11px] w-[11px]" />
                ) : (
                  <Download className="h-[11px] w-[11px]" />
                )}
                Import {selectedCount} Parser{selectedCount !== 1 ? 's' : ''}
              </Button>
            </PermissionAction>
          </>
        )
      }
    >
      {/* Bulk controls */}
      {!importing && (
        <div className="flex shrink-0 flex-wrap items-center gap-3 border-b border-border px-6 py-2">
          <Button variant="ghost" className="h-8 text-[12px]" onClick={() => toggleAll(true)}>
            Select All
          </Button>
          <Button variant="ghost" className="h-8 text-[12px]" onClick={() => toggleAll(false)}>
            Deselect All
          </Button>
          <span className="text-[11.5px] text-muted-foreground">Set selected to:</span>
          <Select onValueChange={(v) => setBulkImportType(v as 'linked' | 'forked')}>
            <SelectTrigger className="h-8 w-32 text-[12px]" aria-label="Set import type for selected">
              <SelectValue placeholder="Import type..." />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="linked">Linked</SelectItem>
              <SelectItem value="forked">Forked</SelectItem>
            </SelectContent>
          </Select>
          <Select onValueChange={setBulkIngestionMethod}>
            <SelectTrigger className="h-8 w-36 text-[12px]" aria-label="Set ingestion for selected">
              <SelectValue placeholder="Ingestion..." />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="routed">HTTP (Routed)</SelectItem>
              <SelectItem value="vector">Vector</SelectItem>
              <SelectItem value="splunk_hec">Splunk HEC</SelectItem>
              <SelectItem value="kafka">Kafka</SelectItem>
              <SelectItem value="aws_s3">AWS S3</SelectItem>
              <SelectItem value="gcp_pubsub">GCP Pub/Sub</SelectItem>
            </SelectContent>
          </Select>
        </div>
      )}

      {/* Progress bar during import */}
      {importing && (
        <div className="space-y-3 px-6 py-4">
          <Progress value={progressPercent} className="h-2" />
          <div className="flex items-center gap-4 text-[11px]">
            <span className="flex items-center gap-1 text-success">
              <CircleCheck className="w-3.5 h-3.5" /> {importProgress.imported} imported
            </span>
            <span className="flex items-center gap-1 text-muted-foreground">
              <CircleAlert className="w-3.5 h-3.5" /> {importProgress.skipped} skipped
            </span>
            {importProgress.failed > 0 && (
              <span className="flex items-center gap-1 text-destructive">
                <XCircle className="w-3.5 h-3.5" /> {importProgress.failed} failed
              </span>
            )}
            <span className="tabular-nums text-muted-foreground">
              {importProgress.imported + importProgress.skipped + importProgress.failed} / {importProgress.total}
            </span>
          </div>
          {importProgress.failedItems.length > 0 && (
            <div
              role="alert"
              data-testid="batch-import-errors"
              className="rounded-md border border-destructive/30 bg-destructive/10 p-3 space-y-1.5 max-h-60 overflow-y-auto"
            >
              <div className="text-[11px] font-medium text-destructive">
                Failed parsers ({importProgress.failedItems.length})
              </div>
              <ul className="space-y-1 text-[11px]">
                {importProgress.failedItems.map((item) => (
                  <li key={item.path} className="font-mono text-foreground/90 break-words">
                    <span className="font-semibold">{item.path}</span>:{' '}
                    <span className="text-destructive">{item.error}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {/* Parsers table */}
      {!importing && (
        <div className="min-h-0 flex-1 overflow-auto">
          <table className="w-full text-[12px]">
            <thead className="sticky top-0 z-10 bg-card">
              <tr className="border-b border-border text-[11.5px] text-muted-foreground">
                <th className="w-10 py-1.5 pl-6 pr-2 text-left">
                  <Checkbox
                    checked={selectedCount === parsers.length && parsers.length > 0}
                    onCheckedChange={(checked) => toggleAll(!!checked)}
                  />
                </th>
                <th className="p-2 text-left font-medium">Parser</th>
                <th className="w-36 p-2 text-left font-medium">Folder</th>
                <th className="w-32 p-2 text-left font-medium">Import Type</th>
                <th className="w-36 p-2 text-left font-medium">Ingestion</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {parsers.map((parser) => {
                const config = configs[parser.id];
                if (!config) return null;
                const folder = getFolder(parser.file_path);

                return (
                  <tr
                    key={parser.id}
                    className={`transition-colors hover:bg-muted/40 ${
                      config.selected ? '' : 'opacity-50'
                    }`}
                  >
                    <td className="py-1.5 pl-6 pr-2">
                      <Checkbox
                        checked={config.selected}
                        onCheckedChange={(checked) =>
                          updateConfig(parser.id, { selected: !!checked })
                        }
                      />
                    </td>
                    <td className="p-2">
                      <div className="font-medium text-[12.5px] leading-snug truncate max-w-[300px]" title={parser.display_name || parser.file_path}>
                        {parser.display_name || parser.name || parser.file_path.split('/').pop()}
                      </div>
                      {parser.description && (
                        <div className="text-[11px] text-muted-foreground truncate max-w-[300px]">
                          {parser.description}
                        </div>
                      )}
                    </td>
                    <td className="p-2">
                      <span className="font-mono text-[11px] text-muted-foreground truncate block max-w-[140px]" title={folder}>
                        {folder}
                      </span>
                    </td>
                    <td className="p-2">
                      <Select
                        value={config.importType}
                        onValueChange={(v) => updateConfig(parser.id, { importType: v as 'linked' | 'forked' })}
                        disabled={!config.selected}
                      >
                        <SelectTrigger className="h-8 text-[12px]">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="linked">Linked</SelectItem>
                          <SelectItem value="forked">Forked</SelectItem>
                        </SelectContent>
                      </Select>
                    </td>
                    <td className="p-2">
                      <Select
                        value={config.ingestionMethod}
                        onValueChange={(v) => updateConfig(parser.id, { ingestionMethod: v })}
                        disabled={!config.selected}
                      >
                        <SelectTrigger className="h-8 text-[12px]">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="routed">HTTP (Routed)</SelectItem>
                          <SelectItem value="vector">Vector</SelectItem>
                          <SelectItem value="splunk_hec">Splunk HEC</SelectItem>
                          <SelectItem value="kafka">Kafka</SelectItem>
                          <SelectItem value="aws_s3">AWS S3</SelectItem>
                          <SelectItem value="gcp_pubsub">GCP Pub/Sub</SelectItem>
                        </SelectContent>
                      </Select>
                    </td>
                  </tr>
                );
              })}
              {parsers.length === 0 && (
                <tr>
                  <td colSpan={5} className="text-center py-8 text-muted-foreground">
                    All parsers have already been imported.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </DetailSheet>
  );
}
