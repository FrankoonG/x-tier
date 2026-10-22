/* ===========================================================================
 * DATA TABLE
 *
 * Table plus what a list page needs around it: sorting, pages, the reader's
 * choice of columns and density, a toolbar for the page's own tools, and a
 * footer with the range, rows per page and page controls. No dependencies.
 *
 * The rows arrive filtered (filtering belongs to whoever owns the rows);
 * DataTable sorts them, then slices a page. Any change of `resetPageKey`
 * (a new search, a facet) returns to the first page, as does a new sort.
 *
 * The options button (columns, density) sits at the end of the toolbar when
 * there is one, otherwise in the corner of the header row — a table never
 * gains a row just to hold that button.
 * ======================================================================== */
import { useEffect, useMemo, useRef, type CSSProperties, type ReactNode } from 'react';
import clsx from 'clsx';
import { useStratumStrings } from '../../providers/StratumStringsProvider';
import { useControllableState } from '../../hooks/useControllableState';
import { useMeasure } from '../../hooks/useMeasure';
import { Button } from '../../components/Button/Button';
import { Pagination } from '../../components/Pagination/Pagination';
import {
  Menu, MenuCheckboxItem, MenuLabel, MenuRadioGroup, MenuRadioItem, MenuSeparator,
} from '../../components/Menu/Menu';
import { IconColumns } from '../../icons/Icon';
import { Table, type TableColumn, type TableDensity, type TableProps, type TableSort } from '../Table/Table';
import { compareSortValues, toSortValue, type SortableValue } from './sortValues';
import './DataTable.css';

export interface DataTableColumn<T> extends TableColumn<T> {
  /** The column's value for sorting; makes the column sortable. */
  value?: (row: T) => SortableValue;
  /** `false` keeps the column out of the column chooser. Default `true`. */
  hideable?: boolean;
}

export interface DataTableProps<T>
  extends Pick<TableProps<T>,
    'rowKey' | 'rowClassName' | 'emptyState' | 'loading' | 'loadingRows' | 'loadingLabel' | 'zebra' | 'stickyHeader'
    | 'onRowClick' | 'selection' | 'labelSelectAll' | 'labelSelectRow' | 'caption' | 'captionHidden' | 'activeRowKey'> {
  data: readonly T[];
  columns: readonly DataTableColumn<T>[];

  sort?: TableSort | null;
  defaultSort?: TableSort | null;
  onSortChange?: (sort: TableSort | null) => void;

  /** Default `true`. */
  pagination?: boolean;
  page?: number;
  defaultPage?: number;
  onPageChange?: (page: number) => void;
  pageSize?: number;
  defaultPageSize?: number;
  onPageSizeChange?: (pageSize: number) => void;
  pageSizeOptions?: number[];
  resetPageKey?: unknown;

  hiddenColumns?: readonly string[];
  defaultHiddenColumns?: readonly string[];
  onHiddenColumnsChange?: (hidden: readonly string[]) => void;

  density?: TableDensity;
  defaultDensity?: TableDensity;
  onDensityChange?: (density: TableDensity) => void;

  /** The columns and density menu. Default `true`. */
  options?: boolean;
  /** The page's own tools (search, filters, actions), at the start of the toolbar. */
  toolbar?: ReactNode;
  /** A short note beside the range in the footer. */
  footerNote?: ReactNode;
  /** Below this container width (px), rows become cards of label / value pairs. */
  stackBelow?: number;
  /** Accessible name for the table when no caption names it. */
  'aria-label'?: string;
  className?: string;
  style?: CSSProperties;
}

const DENSITIES: readonly TableDensity[] = ['compact', 'default', 'comfortable'];

export function DataTable<T>(props: DataTableProps<T>) {
  const strings = useStratumStrings().dataTable;
  const {
    data, columns, rowKey,
    sort: sortProp, defaultSort = null, onSortChange,
    pagination = true,
    page: pageProp, defaultPage = 1, onPageChange,
    pageSize: pageSizeProp, defaultPageSize = 20, onPageSizeChange,
    pageSizeOptions = [10, 20, 50, 100],
    resetPageKey,
    hiddenColumns, defaultHiddenColumns = [], onHiddenColumnsChange,
    density: densityProp, defaultDensity = 'default', onDensityChange,
    options = true, toolbar, footerNote, stackBelow,
    className, style,
    ...tableProps
  } = props;

  const [sort, setSort] = useControllableState<TableSort | null>({ value: sortProp, defaultValue: defaultSort, onChange: onSortChange });
  const [page, setPage] = useControllableState<number>({ value: pageProp, defaultValue: defaultPage, onChange: onPageChange });
  const [pageSize, setPageSize] = useControllableState<number>({ value: pageSizeProp, defaultValue: defaultPageSize, onChange: onPageSizeChange });
  const [hidden, setHidden] = useControllableState<readonly string[]>({ value: hiddenColumns, defaultValue: defaultHiddenColumns, onChange: onHiddenColumnsChange });
  const [density, setDensity] = useControllableState<TableDensity>({ value: densityProp, defaultValue: defaultDensity, onChange: onDensityChange });

  const lastResetKey = useRef(resetPageKey);
  useEffect(() => {
    if (Object.is(lastResetKey.current, resetPageKey)) return;
    lastResetKey.current = resetPageKey;
    setPage(1);
  }, [resetPageKey, setPage]);

  const visible = columns.filter((column) => !hidden.includes(column.key));
  const sorted = useMemo(() => {
    const column = sort ? columns.find((item) => item.key === sort.key) : undefined;
    if (!sort || !column?.value) return data;
    const read = column.value;
    const sign = sort.direction === 'ascending' ? 1 : -1;
    return [...data].sort((a, b) => {
      const left = toSortValue(read(a));
      const right = toSortValue(read(b));
      // Missing values stay last whichever way the column is sorted.
      if (left === undefined || right === undefined) return left === right ? 0 : left === undefined ? 1 : -1;
      return sign * compareSortValues(left, right);
    });
  }, [data, columns, sort]);

  const pageCount = pagination ? Math.max(1, Math.ceil(sorted.length / pageSize)) : 1;
  const currentPage = Math.min(Math.max(1, Math.trunc(page) || 1), pageCount);
  const first = (currentPage - 1) * pageSize;
  const rows = pagination ? sorted.slice(first, first + pageSize) : sorted;

  const { ref: measureRef, size } = useMeasure<HTMLDivElement>();
  const stacked = stackBelow !== undefined && size !== null && size.width < stackBelow;

  const hideable = columns.filter((column) => column.hideable !== false);
  const optionsMenu = options && (
    <Menu
      placement="bottom-end"
      label={strings.options}
      trigger={<Button size="xs" variant="ghost" iconOnly icon={<IconColumns />} aria-label={strings.options} />}
    >
      {hideable.length > 0 && <MenuLabel>{strings.columns}</MenuLabel>}
      {hideable.map((column) => {
        const isVisible = !hidden.includes(column.key);
        return (
          <MenuCheckboxItem
            key={column.key}
            checked={isVisible}
            // The last column left showing stays: a table of no columns is no table.
            disabled={isVisible && visible.length <= 1}
            onCheckedChange={(checked) => setHidden(checked ? hidden.filter((key) => key !== column.key) : [...hidden, column.key])}
          >
            {column.headerLabel ?? (typeof column.header === 'string' ? column.header : column.key)}
          </MenuCheckboxItem>
        );
      })}
      {hideable.length > 0 && <MenuSeparator />}
      <MenuLabel>{strings.density}</MenuLabel>
      <MenuRadioGroup value={density} onValueChange={(value) => setDensity(value as TableDensity)} label={strings.density}>
        {DENSITIES.map((value) => (
          <MenuRadioItem key={value} value={value} closeOnSelect={false}>
            {value === 'compact' ? strings.densityCompact : value === 'default' ? strings.densityDefault : strings.densityComfortable}
          </MenuRadioItem>
        ))}
      </MenuRadioGroup>
    </Menu>
  );

  const showFooter = pagination && !tableProps.loading && sorted.length > Math.min(...pageSizeOptions);

  return (
    <div ref={measureRef} data-stratum="data-table" className={clsx('stratum-data-table', className)} style={style}>
      {toolbar && (
        <div className="stratum-data-table__toolbar">
          <div className="stratum-data-table__tools">{toolbar}</div>
          {optionsMenu}
        </div>
      )}
      <div className="stratum-data-table__surface">
        <Table
          {...tableProps}
          data={rows}
          columns={sortableColumns(visible)}
          rowKey={rowKey}
          density={density}
          stacked={stacked}
          sort={sort}
          onSortChange={(next) => { setSort(next); setPage(1); }}
          headerAccessory={toolbar ? undefined : optionsMenu}
        />
      </div>
      {showFooter && (
        <div className="stratum-data-table__footer">
          {footerNote && <span className="stratum-data-table__note">{footerNote}</span>}
          <Pagination
            size="sm"
            pageCount={pageCount}
            page={currentPage}
            onPageChange={setPage}
            pageSize={pageSize}
            pageSizeOptions={pageSizeOptions}
            onPageSizeChange={(next) => { setPageSize(next); setPage(1); }}
            totalItems={sorted.length}
            renderSummary={(info) => strings.range(info.firstItem ?? 0, info.lastItem ?? 0, sorted.length)}
          />
        </div>
      )}
    </div>
  );
}

/** Columns with a `value` sort; mark them sortable for the table header. */
function sortableColumns<T>(columns: readonly DataTableColumn<T>[]): DataTableColumn<T>[] {
  return columns.map((column) => (column.value && column.sortable === undefined ? { ...column, sortable: true } : column));
}
