/* A list's display choices (hidden columns, rows per page), kept
 * per table in the browser so a list opens the way the operator left it. */
import { useCallback, useState } from 'react';
import { TABLE_PREFIX, type TableKey } from './storedPrefs';

interface TablePrefs {
  hiddenColumns: string[];
  pageSize: number;
}

function load(key: TableKey, fallback: TablePrefs): TablePrefs {
  try {
    const raw = localStorage.getItem(`${TABLE_PREFIX}${key}`);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as Partial<TablePrefs>;
    return {
      hiddenColumns: Array.isArray(parsed.hiddenColumns) ? parsed.hiddenColumns.filter((item) => typeof item === 'string') : fallback.hiddenColumns,
      pageSize: typeof parsed.pageSize === 'number' && parsed.pageSize > 0 ? parsed.pageSize : fallback.pageSize,
    };
  } catch {
    return fallback;
  }
}

/** Props to spread onto a DataTable; `key` must be listed in TABLE_KEYS, or the start-up clean-up removes it. */
export function useTablePrefs(key: TableKey, defaults: Partial<TablePrefs> = {}) {
  const [prefs, setPrefs] = useState<TablePrefs>(() =>
    load(key, { hiddenColumns: defaults.hiddenColumns ?? [], pageSize: defaults.pageSize ?? 20 }));
  const update = useCallback((patch: Partial<TablePrefs>) => {
    setPrefs((current) => {
      const next = { ...current, ...patch };
      try { localStorage.setItem(`${TABLE_PREFIX}${key}`, JSON.stringify(next)); } catch { /* storage unavailable */ }
      return next;
    });
  }, [key]);
  return {
    hiddenColumns: prefs.hiddenColumns,
    onHiddenColumnsChange: (hiddenColumns: readonly string[]) => update({ hiddenColumns: [...hiddenColumns] }),
    pageSize: prefs.pageSize,
    onPageSizeChange: (pageSize: number) => update({ pageSize }),
  };
}
