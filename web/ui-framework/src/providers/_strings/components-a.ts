/* Built-in text for the components listed below. English defaults; see
 * StratumStringsProvider. No value imports: this file runs under Node. */

export interface ComponentStringsA {
  avatarGroup: {
    overflow: (count: number) => string;
  };
  banner: {
    dismiss: string;
  };
  breadcrumb: {
    label: string;
    expand: string;
  };
  card: {
    scroll: string;
  };
  combobox: {
    loading: string;
    empty: string;
    resultCount: (count: number) => string;
  };
  contextMenu: {
    label: string;
  };
  copyButton: {
    copy: string;
    copied: string;
    error: string;
  };
  dialog: {
    close: string;
  };
  drawer: {
    close: string;
  };
  /* `item` is the row noun as the component uses it: as given for `row`,
   * `added`, `removed`, `duplicated` and `moved`, lower-cased elsewhere.
   * Positions are 1-based. */
  editableList: {
    item: string;
    add: (item: string) => string;
    row: (item: string, position: number, count: number) => string;
    blankRow: string;
    blankRowNoRemove: string;
    remove: (item: string, position: number) => string;
    duplicate: (item: string, position: number) => string;
    reorder: (item: string, position: number) => string;
    moveUp: (item: string, position: number) => string;
    moveDown: (item: string, position: number) => string;
    dropDone: string;
    reorderHint: string;
    added: (item: string, position: number, total: number) => string;
    removed: (item: string, position: number, remaining: number) => string;
    duplicated: (item: string, position: number, total: number) => string;
    moved: (item: string, position: number, total: number) => string;
    atStart: string;
    atEnd: string;
    minReached: (item: string, min: number) => string;
    maxReached: (item: string, max: number) => string;
    errorSummary: (item: string, invalid: number, total: number) => string;
  };
  errorState: {
    details: string;
    retry: string;
    retrying: string;
    copy: string;
    copied: string;
  };
  field: {
    optional: string;
  };
  input: {
    clear: string;
  };
  keyValueEditor: {
    item: string;
    key: string;
    value: string;
    enabled: string;
    keyPlaceholder: string;
    valuePlaceholder: string;
    mode: string;
    formMode: string;
    textMode: string;
    textHint: (separator: string) => string;
    rowField: (field: string, row: string) => string;
    keyRequired: string;
    keyHasSeparator: (separator: string) => string;
    keyHasNewline: string;
    valueHasNewline: string;
    duplicateKey: (key: string) => string;
    missingSeparator: (separator: string) => string;
    lineIssue: (line: number, message: string) => string;
    issueSummary: (count: number) => string;
  };
}

export const componentStringsA: ComponentStringsA = {
  avatarGroup: {
    overflow: (count) => `${count} more`,
  },
  banner: {
    dismiss: 'Dismiss',
  },
  breadcrumb: {
    label: 'Breadcrumb',
    expand: 'Show hidden breadcrumbs',
  },
  card: {
    scroll: 'Content',
  },
  combobox: {
    loading: 'Loading options',
    empty: 'No matches',
    resultCount: (count) => `${count} ${count === 1 ? 'result' : 'results'} available`,
  },
  contextMenu: {
    label: 'Context menu',
  },
  copyButton: {
    copy: 'Copy',
    copied: 'Copied',
    error: 'Copy failed',
  },
  dialog: {
    close: 'Close',
  },
  drawer: {
    close: 'Close',
  },
  editableList: {
    item: 'Row',
    add: (item) => `Add ${item}`,
    row: (item, position, count) => `${item} ${position} of ${count}`,
    blankRow: 'New row',
    blankRowNoRemove: 'This row is empty.',
    remove: (item, position) => `Remove ${item} ${position}`,
    duplicate: (item, position) => `Duplicate ${item} ${position}`,
    reorder: (item, position) => `Reorder ${item} ${position}`,
    moveUp: (item, position) => `Move ${item} ${position} up`,
    moveDown: (item, position) => `Move ${item} ${position} down`,
    dropDone: 'Drop here',
    reorderHint: 'Press Enter to lift, then Arrow Up or Arrow Down to move, Enter to drop, Escape to cancel.',
    added: (item, position, total) => `${item} ${position} added. ${total} total.`,
    removed: (item, position, remaining) => `${item} ${position} removed. ${remaining} remaining.`,
    duplicated: (item, position, total) => `${item} ${position} duplicated. ${total} total.`,
    moved: (item, position, total) => `${item} moved to position ${position} of ${total}.`,
    atStart: 'Already first.',
    atEnd: 'Already last.',
    minReached: (item, min) => `At least ${min} ${item}${min === 1 ? '' : 's'} required.`,
    maxReached: (item, max) => `Cannot add more than ${max} ${item}s.`,
    errorSummary: (item, invalid, total) =>
      `${invalid} of ${total} ${item}${total === 1 ? '' : 's'} need attention.`,
  },
  errorState: {
    details: 'Technical details',
    retry: 'Try again',
    retrying: 'Retrying',
    copy: 'Copy',
    copied: 'Copied',
  },
  field: {
    optional: '(optional)',
  },
  input: {
    clear: 'Clear',
  },
  keyValueEditor: {
    item: 'Entry',
    key: 'Key',
    value: 'Value',
    enabled: 'Enabled',
    keyPlaceholder: 'key',
    valuePlaceholder: 'value',
    mode: 'Editing mode',
    formMode: 'Rows',
    textMode: 'Text',
    textHint: (separator) => `One entry per line, as key${separator}value.`,
    rowField: (field, row) => `${field}, ${row}`,
    keyRequired: 'A key is required.',
    keyHasSeparator: (separator) => `A key cannot contain "${separator}".`,
    keyHasNewline: 'A key cannot contain a line break.',
    valueHasNewline: 'A value cannot contain a line break.',
    duplicateKey: (key) => `"${key}" is already defined above.`,
    missingSeparator: (separator) => `Expected "${separator}" on this line.`,
    lineIssue: (line, message) => `Line ${line}: ${message}`,
    issueSummary: (count) => `${count} line${count === 1 ? '' : 's'} need attention.`,
  },
};
