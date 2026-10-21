/* Built-in text for the components listed below. English defaults; see
 * StratumStringsProvider. No value imports: this file runs under Node. */

export interface ComponentStringsB {
  meter: {
    suboptimal: string;
    poor: string;
  };
  multiSelect: {
    loading: string;
    empty: string;
    remove: (label: string) => string;
    overflow: (count: number) => string;
    resultCount: (count: number) => string;
    selectedCount: (count: number) => string;
  };
  numberInput: {
    increment: string;
    decrement: string;
    emptyValue: string;
  };
  pagination: {
    label: string;
    previous: string;
    next: string;
    first: string;
    last: string;
    page: (page: number) => string;
    currentPage: (page: number) => string;
    ellipsis: string;
    pageSize: string;
  };
  passwordInput: {
    reveal: string;
    generate: string;
  };
  popover: {
    close: string;
  };
  progress: {
    indeterminate: string;
  };
  segmentedControl: {
    label: string;
  };
  select: {
    placeholder: string;
    empty: string;
  };
  slider: {
    minimum: string;
    maximum: string;
    thumb: (label: string, bound: string) => string;
  };
  snippet: {
    copy: string;
    copied: string;
    copyError: string;
    scrollRegion: string;
  };
  steps: {
    label: string;
    complete: string;
    current: string;
    upcoming: string;
    error: string;
    step: (position: number, total: number) => string;
    announcement: (step: string, status: string) => string;
  };
  tag: {
    remove: string;
  };
  tagInput: {
    remove: (token: string) => string;
    help: string;
    count: (count: number) => string;
    added: (count: number) => string;
    duplicate: (token: string) => string;
    duplicatesSkipped: (count: number) => string;
    maxReached: (max: number) => string;
    removed: (token: string, remaining: number) => string;
    editing: (token: string) => string;
    issueSummary: (count: number, total: number) => string;
  };
  toast: {
    dismiss: string;
    notification: string;
    region: string;
    overflow: (count: number) => string;
  };
  transferList: {
    available: string;
    selected: string;
    searchPlaceholder: string;
    searchAvailable: string;
    searchSelected: string;
    moveRight: string;
    moveLeft: string;
    moveAllRight: string;
    moveAllLeft: string;
    selectAll: string;
    clearMarks: string;
    moveUp: string;
    moveDown: string;
    countFiltered: (shown: number, total: number) => string;
    emptyAvailable: string;
    emptySelected: string;
    transferred: (count: number, destination: string, available: number, selected: number) => string;
    reordered: (label: string, position: number, total: number) => string;
    reorderFiltered: string;
    nothingMarked: string;
    help: string;
  };
}

export const componentStringsB: ComponentStringsB = {
  meter: {
    suboptimal: 'above threshold',
    poor: 'critical',
  },
  multiSelect: {
    loading: 'Loading options',
    empty: 'No matches',
    remove: (label) => `Remove ${label}`,
    overflow: (count) => `${count} more selected`,
    resultCount: (count) => `${count} ${count === 1 ? 'result' : 'results'} available`,
    selectedCount: (count) => `${count} selected`,
  },
  numberInput: {
    increment: 'Increase',
    decrement: 'Decrease',
    emptyValue: 'Empty',
  },
  pagination: {
    label: 'Pagination',
    previous: 'Previous page',
    next: 'Next page',
    first: 'First page',
    last: 'Last page',
    page: (page) => `Page ${page}`,
    currentPage: (page) => `Page ${page}, current page`,
    ellipsis: 'More pages',
    pageSize: 'Rows per page',
  },
  passwordInput: {
    reveal: 'Show password',
    generate: 'Generate password',
  },
  popover: {
    close: 'Close',
  },
  progress: {
    indeterminate: 'Working',
  },
  segmentedControl: {
    label: 'Options',
  },
  select: {
    placeholder: 'Select an option',
    empty: 'No options',
  },
  slider: {
    minimum: 'Minimum',
    maximum: 'Maximum',
    thumb: (label, bound) => `${label} ${bound}`,
  },
  snippet: {
    copy: 'Copy',
    copied: 'Copied',
    copyError: 'Copy failed',
    scrollRegion: 'Code block',
  },
  steps: {
    label: 'Progress',
    complete: 'Completed',
    current: 'Current step',
    upcoming: 'Not started',
    error: 'Error',
    step: (position, total) => `Step ${position} of ${total}`,
    announcement: (step, status) => `${step}. ${status}.`,
  },
  tag: {
    remove: 'Remove',
  },
  tagInput: {
    remove: (token) => `Remove ${token}`,
    help: 'Type and press Enter to add. Press Backspace to edit the last item.',
    count: (count) => `${count} item${count === 1 ? '' : 's'}.`,
    added: (count) => `${count} added.`,
    duplicate: (token) => `"${token}" is already added.`,
    duplicatesSkipped: (count) => `${count} duplicates skipped.`,
    maxReached: (max) => `Limit of ${max} reached.`,
    removed: (token, remaining) => `${token} removed. ${remaining} left.`,
    editing: (token) => `Editing ${token}.`,
    issueSummary: (count, total) => `${count} of ${total} need attention.`,
  },
  toast: {
    dismiss: 'Dismiss',
    notification: 'Notification',
    region: 'Notifications',
    overflow: (count) => `+${count} more`,
  },
  transferList: {
    available: 'Available',
    selected: 'Selected',
    searchPlaceholder: 'Search',
    searchAvailable: 'Search available items',
    searchSelected: 'Search selected items',
    moveRight: 'Move marked items to selected',
    moveLeft: 'Move marked items to available',
    moveAllRight: 'Move all shown items to selected',
    moveAllLeft: 'Move all shown items to available',
    selectAll: 'Mark all shown',
    clearMarks: 'Clear marks',
    moveUp: 'Move marked items up',
    moveDown: 'Move marked items down',
    countFiltered: (shown, total) => `${shown} of ${total}`,
    emptyAvailable: 'Nothing available.',
    emptySelected: 'Nothing selected yet.',
    transferred: (count, destination, available, selected) =>
      `${count} moved to ${destination}. ${available} available, ${selected} selected.`,
    reordered: (label, position, total) => `${label} moved to position ${position} of ${total}.`,
    reorderFiltered: 'Clear the search before reordering.',
    nothingMarked: 'Nothing is marked. Use Space to mark an item.',
    help: 'Use the arrow keys to move, Space to mark, Enter to transfer.',
  },
};
