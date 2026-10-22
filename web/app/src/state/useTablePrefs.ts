/* A list's display choices (visible columns, density, rows per page), kept
 * per table in the browser so a list opens the way the operator left it. */
import { useCallback, useState } from 'react';
import type { TableDensity } from '@stratum/ui';

interface TablePrefs {
  columnVisibility: Record<string, boolean>;
  density: TableDensity;
  pageSize: number;
}

const DEFAULTS: TablePrefs = { columnVisibility: {}, density: 'default', pageSize: 20 };

function load(key: string): TablePrefs {
  try {
    const raw = localStorage.getItem(`xtier.table.${key}`);
    if (!raw) return DEFAULTS;
    const parsed = JSON.parse(raw) as Partial<TablePrefs>;
    return {
      columnVisibility: parsed.columnVisibility && typeof parsed.columnVisibility === 'object' ? parsed.columnVisibility : {},
      density: parsed.density === 'compact' || parsed.density === 'comfortable' ? parsed.density : 'default',
      pageSize: typeof parsed.pageSize === 'number' && parsed.pageSize > 0 ? parsed.pageSize : DEFAULTS.pageSize,
    };
  } catch {
    return DEFAULTS;
  }
}

/** Props to spread onto a DataTable. */
export function useTablePrefs(key: string) {
  const [prefs, setPrefs] = useState<TablePrefs>(() => load(key));
  const update = useCallback((patch: Partial<TablePrefs>) => {
    setPrefs((current) => {
      const next = { ...current, ...patch };
      try { localStorage.setItem(`xtier.table.${key}`, JSON.stringify(next)); } catch { /* storage unavailable */ }
      return next;
    });
  }, [key]);
  return {
    columnVisibility: prefs.columnVisibility,
    onColumnVisibilityChange: (columnVisibility: Record<string, boolean>) => update({ columnVisibility }),
    density: prefs.density,
    onDensityChange: (density: TableDensity) => update({ density }),
    pageSize: prefs.pageSize,
    onPageSizeChange: (pageSize: number) => update({ pageSize }),
  };
}
