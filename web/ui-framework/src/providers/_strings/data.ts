/* Built-in text for the components listed below. English defaults; see
 * StratumStringsProvider. No value imports: this file runs under Node. */

/* Conventions shared by the chart groups: `titled` prefixes a chart's own
 * label to its spoken summary; strings that start with `, ` are clauses the
 * component appends to a summary sentence, and receive `''` when absent.
 * `unobserved` and `noData` are passed back in as the component's own label,
 * since a caller may have overridden it. */
export interface DataStrings {
  barSeries: {
    other: string;
    empty: string;
    unobserved: string;
    tableCaption: string;
    valueColumn: string;
    shareColumn: string;
    item: string;
    titled: (label: string, text: string) => string;
    summary: (items: number, details: string) => string;
    missing: (count: number, unobserved: string) => string;
    summaryLargest: (name: string, value: string) => string;
    foldedMore: (count: number, details: string) => string;
    foldedNote: (count: number, other: string) => string;
  };
  codeBlock: {
    label: string;
    copy: string;
    copied: string;
    copyFailed: string;
    wrap: string;
    highlighted: string;
  };
  dataTable: {
    loading: string;
    empty: string;
    selectAll: string;
    selectRow: string;
    filter: string;
    filterPlaceholder: string;
    clearFilter: string;
    columns: string;
    resizeColumn: (column: string) => string;
    expandRow: string;
    collapseRow: string;
    scrollRegion: string;
    /** `direction` is one of the three `sort*` strings below. */
    sortBy: (column: string, direction: string) => string;
    sortAscending: string;
    sortDescending: string;
    sortNone: string;
    options: string;
    range: (first: number, last: number, total: number) => string;
    selected: (count: number) => string;
    clearSelection: string;
    selectionActions: string;
    facetClear: string;
  };
  diffViewer: {
    label: string;
    before: string;
    after: string;
    unified: string;
    split: string;
    wrap: string;
    expandAll: string;
    collapseAll: string;
    expand: (hidden: number) => string;
    additions: (count: number) => string;
    deletions: (count: number) => string;
    identical: string;
    truncated: string;
    rowAdded: string;
    rowRemoved: string;
    rowUnchanged: string;
    rowAbsent: string;
    columnBeforeLine: string;
    columnAfterLine: string;
    columnMarker: string;
    columnContent: string;
  };
  gauge: {
    unobserved: string;
    tableCaption: string;
    meter: string;
    summaryUnobserved: (name: string, unobserved: string) => string;
    summary: (name: string, value: string, max: string) => string;
    summaryInBand: (name: string, value: string, max: string, band: string) => string;
    band: string;
    statusOk: string;
    statusWarning: string;
    statusDanger: string;
    statusInfo: string;
    statusNeutral: string;
    value: string;
    minimum: string;
    maximum: string;
    bandNumber: (index: number) => string;
    field: string;
    clamped: string;
  };
  heatmap: {
    legend: string;
    low: string;
    high: string;
    statusOk: string;
    statusDegraded: string;
    statusFailed: string;
    noData: string;
    empty: string;
    scrub: string;
    scrubHint: string;
    tableCaption: string;
    rowAxis: string;
    readout: (row: string, column: string, value: string) => string;
    titled: (label: string, text: string) => string;
    summary: (rows: number, columns: number, details: string) => string;
    summaryRange: (low: string, high: string) => string;
    summaryMissing: (count: number, noData: string) => string;
  };
  jsonViewer: {
    label: string;
    search: string;
    searchPlaceholder: string;
    clearSearch: string;
    copyPath: string;
    copyValue: string;
    copied: string;
    copyFailed: string;
    expandAll: string;
    collapseAll: string;
    showMore: (remaining: number) => string;
    truncated: string;
    matchCount: (count: number) => string;
    accessor: string;
    circular: string;
  };
  logViewer: {
    label: string;
    filter: string;
    filterPlaceholder: string;
    clearFilter: string;
    copyLine: string;
    copyAll: string;
    copied: string;
    copyFailed: string;
    wrap: string;
    follow: string;
    jumpToLatest: string;
    newLines: (count: number) => string;
    levelFilter: string;
    invalidPattern: string;
    empty: string;
    noMatches: string;
    unobservedTime: string;
    unobservedLevel: string;
    summaryFollowing: (shown: number, total: number) => string;
    summaryDetached: (shown: number, total: number) => string;
    levelTrace: string;
    levelDebug: string;
    levelInfo: string;
    levelWarn: string;
    levelError: string;
    levelFatal: string;
    columnActions: string;
    columnTime: string;
    columnLevel: string;
    columnMessage: string;
  };
  sparkline: {
    empty: string;
    unobserved: string;
    tableCaption: string;
    tableIndex: string;
    series: (index: number) => string;
    titled: (label: string, text: string) => string;
    seriesSummary: (name: string, text: string) => string;
    samples: (count: number) => string;
    gaps: (count: number, unobserved: string) => string;
    low: (value: string) => string;
    high: (value: string) => string;
    latest: (value: string) => string;
  };
  stat: {
    unobserved: string;
    toneOk: string;
    toneWarn: string;
    toneDanger: string;
    toneInfo: string;
  };
  table: {
    empty: string;
    loading: string;
    selectAll: string;
    selectRow: string;
    /** Shown on a row whose checkbox is disabled, when the caller gives no reason. */
    rowNotSelectable: string;
  };
  timeSeriesChart: {
    legend: string;
    scrub: string;
    scrubHint: string;
    empty: string;
    unobserved: string;
    tableCaption: string;
    time: string;
    titled: (label: string, text: string) => string;
    summary: (series: number, details: string) => string;
    summaryHidden: (count: number) => string;
    summaryRange: (from: string, to: string) => string;
    low: (value: string) => string;
    high: (value: string) => string;
    latest: (value: string) => string;
    gaps: (count: number, unobserved: string) => string;
    truncated: (shown: number, total: number) => string;
  };
  treeTable: {
    empty: string;
    loading: string;
    selectAll: string;
    selectRow: string;
    expand: string;
    collapse: string;
  };
}

export const dataStrings: DataStrings = {
  barSeries: {
    other: 'Other',
    empty: 'No data',
    unobserved: 'not observed',
    tableCaption: 'Bar chart data',
    valueColumn: 'Value',
    shareColumn: 'Share',
    item: 'Item',
    titled: (label, text) => `${label}. ${text}`,
    summary: (items, details) => `Bar chart, ${items} items${details}.`,
    missing: (count, unobserved) => `, ${count} ${unobserved}`,
    summaryLargest: (name, value) => `, largest ${name} at ${value}`,
    foldedMore: (count, details) => `${count} more${details}`,
    foldedNote: (count, other) => `${count} further items are folded into "${other}".`,
  },
  codeBlock: {
    label: 'Code',
    copy: 'Copy',
    copied: 'Copied',
    copyFailed: 'Copy failed',
    wrap: 'Wrap lines',
    highlighted: 'highlighted',
  },
  dataTable: {
    loading: 'Loading rows',
    empty: 'No rows',
    selectAll: 'Select all rows',
    selectRow: 'Select row',
    filter: 'Filter rows',
    filterPlaceholder: 'Filter…',
    clearFilter: 'Clear filter',
    columns: 'Columns',
    resizeColumn: (column) => `Resize ${column}`,
    expandRow: 'Expand row',
    collapseRow: 'Collapse row',
    scrollRegion: 'Table rows',
    sortBy: (column, direction) => `Sort by ${column}, ${direction}`,
    sortAscending: 'ascending',
    sortDescending: 'descending',
    sortNone: 'none',
    options: 'Table options',
    range: (first, last, total) => `${first}–${last} of ${total}`,
    selected: (count) => `${count} selected`,
    clearSelection: 'Clear selection',
    selectionActions: 'Actions on the selected rows',
    facetClear: 'Clear',
  },
  diffViewer: {
    label: 'Difference',
    before: 'Before',
    after: 'After',
    unified: 'Unified view',
    split: 'Split view',
    wrap: 'Wrap lines',
    expandAll: 'Expand all',
    collapseAll: 'Collapse unchanged',
    expand: (hidden) => `Expand ${hidden} unchanged line${hidden === 1 ? '' : 's'}`,
    additions: (count) => `${count} addition${count === 1 ? '' : 's'}`,
    deletions: (count) => `${count} deletion${count === 1 ? '' : 's'}`,
    identical: 'The two inputs are identical.',
    truncated:
      'The two inputs differ too extensively to align line by line; the changed region is shown as a whole-block replacement.',
    rowAdded: 'added',
    rowRemoved: 'removed',
    rowUnchanged: 'unchanged',
    rowAbsent: 'no line',
    columnBeforeLine: 'Before line',
    columnAfterLine: 'After line',
    columnMarker: 'Change',
    columnContent: 'Content',
  },
  gauge: {
    unobserved: 'not observed',
    tableCaption: 'Meter reading',
    meter: 'Meter',
    summaryUnobserved: (name, unobserved) => `${name}: ${unobserved}.`,
    summary: (name, value, max) => `${name}: ${value} of ${max}.`,
    summaryInBand: (name, value, max, band) => `${name}: ${value} of ${max}, ${band}.`,
    band: 'band',
    statusOk: 'ok',
    statusWarning: 'warning',
    statusDanger: 'danger',
    statusInfo: 'info',
    statusNeutral: 'neutral',
    value: 'Value',
    minimum: 'Minimum',
    maximum: 'Maximum',
    bandNumber: (index) => `Band ${index}`,
    field: 'Field',
    clamped: 'The reading fell outside the meter range and is shown clamped.',
  },
  heatmap: {
    legend: 'Value scale',
    low: 'Low',
    high: 'High',
    statusOk: 'OK',
    statusDegraded: 'Degraded',
    statusFailed: 'Failed',
    noData: 'not observed',
    empty: 'No data',
    scrub: 'Grid cursor',
    scrubHint: 'Use the arrow keys to move between cells.',
    tableCaption: 'Grid data',
    rowAxis: 'Row',
    readout: (row, column, value) => `${row}, ${column}: ${value}`,
    titled: (label, text) => `${label}. ${text}`,
    summary: (rows, columns, details) => `Heat map, ${rows} rows by ${columns} columns${details}.`,
    summaryRange: (low, high) => `, values ${low} to ${high}`,
    summaryMissing: (count, noData) => `, ${count} cells ${noData}`,
  },
  jsonViewer: {
    label: 'Data',
    search: 'Search keys and values',
    searchPlaceholder: 'Search…',
    clearSearch: 'Clear search',
    copyPath: 'Copy path',
    copyValue: 'Copy value',
    copied: 'Copied',
    copyFailed: 'Copy failed',
    expandAll: 'Expand',
    collapseAll: 'Collapse',
    showMore: (remaining) => `Show ${remaining} more`,
    truncated: 'truncated',
    matchCount: (count) => `${count} match${count === 1 ? '' : 'es'}`,
    accessor: '(accessor, not read)',
    circular: '[circular reference]',
  },
  logViewer: {
    label: 'Log',
    filter: 'Filter lines',
    filterPlaceholder: 'Filter…',
    clearFilter: 'Clear filter',
    copyLine: 'Copy line',
    copyAll: 'Copy all',
    copied: 'Copied',
    copyFailed: 'Copy failed',
    wrap: 'Wrap lines',
    follow: 'Follow new lines',
    jumpToLatest: 'Jump to latest',
    newLines: (count) => `${count} new line${count === 1 ? '' : 's'}`,
    levelFilter: 'Levels',
    invalidPattern: 'Incomplete pattern',
    empty: 'No log lines.',
    noMatches: 'No lines match the current filter.',
    unobservedTime: 'time not observed',
    unobservedLevel: 'level not observed',
    summaryFollowing: (shown, total) => `${shown} of ${total} lines shown, following new lines.`,
    summaryDetached: (shown, total) => `${shown} of ${total} lines shown, scrolling detached.`,
    levelTrace: 'Trace',
    levelDebug: 'Debug',
    levelInfo: 'Info',
    levelWarn: 'Warn',
    levelError: 'Error',
    levelFatal: 'Fatal',
    columnActions: 'Actions',
    columnTime: 'Time',
    columnLevel: 'Level',
    columnMessage: 'Message',
  },
  sparkline: {
    empty: 'No trend data',
    unobserved: 'not observed',
    tableCaption: 'Trend data',
    tableIndex: 'Sample',
    series: (index) => `Series ${index}`,
    titled: (label, text) => `${label}. ${text}`,
    seriesSummary: (name, text) => `${name}: ${text}`,
    samples: (count) => `${count} samples`,
    gaps: (count, unobserved) => `${count} ${unobserved}`,
    low: (value) => `low ${value}`,
    high: (value) => `high ${value}`,
    latest: (value) => `latest ${value}`,
  },
  stat: {
    unobserved: 'not observed',
    toneOk: 'ok',
    toneWarn: 'warning',
    toneDanger: 'danger',
    toneInfo: 'info',
  },
  table: {
    empty: 'No rows',
    loading: 'Loading rows',
    selectAll: 'Select all rows',
    selectRow: 'Select row',
    rowNotSelectable: 'This row cannot be selected',
  },
  timeSeriesChart: {
    legend: 'Toggle series',
    scrub: 'Chart cursor',
    scrubHint: 'Use the arrow keys to move between samples.',
    empty: 'No data',
    unobserved: 'not observed',
    tableCaption: 'Chart data',
    time: 'Time',
    titled: (label, text) => `${label}. ${text}`,
    summary: (series, details) => `Line chart, ${series} series${details}`,
    summaryHidden: (count) => `, ${count} hidden`,
    summaryRange: (from, to) => `, ${from} to ${to}`,
    low: (value) => `low ${value}`,
    high: (value) => `high ${value}`,
    latest: (value) => `latest ${value}`,
    gaps: (count, unobserved) => `${count} ${unobserved}`,
    truncated: (shown, total) => `Showing the first ${shown} of ${total} samples.`,
  },
  treeTable: {
    empty: 'No rows',
    loading: 'Loading rows',
    selectAll: 'Select all rows',
    selectRow: 'Select row',
    expand: 'Expand',
    collapse: 'Collapse',
  },
};
