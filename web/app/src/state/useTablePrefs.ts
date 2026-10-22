/* A list's display choices (hidden columns, density, rows per page), kept
 * per table in the browser so a list opens the way the operator left it. */
import { useCallback, useState } from 'react';
import type { TableDensity } from '@stratum/ui';

interface TablePrefs {
  hiddenColumns: string[];
  density: TableDensity;
  pageSize: number;
}

function load(key: string, fallback: TablePrefs): TablePrefs {
  try {
    const raw = localStorage.getItem(`xtier.table.${key}`);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as Partial<TablePrefs>;
    return {
      hiddenColumns: Array.isArray(parsed.hiddenColumns) ? parsed.hiddenColumns.filter((item) => typeof item === 'string') : fallback.hiddenColumns,
      density: parsed.density === 'compact' || parsed.density === 'comfortable' || parsed.density === 'default' ? parsed.density : fallback.density,
      pageSize: typeof parsed.pageSize === 'number' && parsed.pageSize > 0 ? parsed.pageSize : fallback.pageSize,
    };
  } catch {
    return fallback;
  }
}

/** Props to spread onto a DataTable. */
export function useTablePrefs(key: string, defaults: Partial<TablePrefs> = {}) {
  const [prefs, setPrefs] = useState<TablePrefs>(() =>
    load(key, { hiddenColumns: defaults.hiddenColumns ?? [], density: defaults.density ?? 'default', pageSize: defaults.pageSize ?? 20 }));
  const update = useCallback((patch: Partial<TablePrefs>) => {
    setPrefs((current) => {
      const next = { ...current, ...patch };
      try { localStorage.setItem(`xtier.table.${key}`, JSON.stringify(next)); } catch { /* storage unavailable */ }
      return next;
    });
  }, [key]);
  return {
    hiddenColumns: prefs.hiddenColumns,
    onHiddenColumnsChange: (hiddenColumns: readonly string[]) => update({ hiddenColumns: [...hiddenColumns] }),
    density: prefs.density,
    onDensityChange: (density: TableDensity) => update({ density }),
    pageSize: prefs.pageSize,
    onPageSizeChange: (pageSize: number) => update({ pageSize }),
  };
}
