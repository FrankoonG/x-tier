/* Interpolated built-in text for the first half of the framework's components. */
import type { ComponentStringsA } from '../../../../ui-framework/src/providers/_strings/components-a.ts';
import type { FunctionSamples, FunctionStrings, Translate } from './types.ts';

export function componentsAFunctions(t: Translate): FunctionStrings<ComponentStringsA> {
  return {
    avatarGroup: {
      overflow: (count) => t('stratum.avatarGroup.overflow', { count }),
    },
    combobox: {
      resultCount: (count) =>
        count === 1
          ? t('stratum.combobox.resultCount.one', { count })
          : t('stratum.combobox.resultCount.other', { count }),
    },
    editableList: {
      add: (item) => t('stratum.editableList.add', { item }),
      row: (item, position, count) => t('stratum.editableList.row', { item, position, count }),
      remove: (item, position) => t('stratum.editableList.remove', { item, position }),
      duplicate: (item, position) => t('stratum.editableList.duplicate', { item, position }),
      reorder: (item, position) => t('stratum.editableList.reorder', { item, position }),
      moveUp: (item, position) => t('stratum.editableList.moveUp', { item, position }),
      moveDown: (item, position) => t('stratum.editableList.moveDown', { item, position }),
      added: (item, position, total) => t('stratum.editableList.added', { item, position, total }),
      removed: (item, position, remaining) =>
        t('stratum.editableList.removed', { item, position, remaining }),
      duplicated: (item, position, total) =>
        t('stratum.editableList.duplicated', { item, position, total }),
      moved: (item, position, total) => t('stratum.editableList.moved', { item, position, total }),
      minReached: (item, min) =>
        min === 1
          ? t('stratum.editableList.minReached.one', { item, min })
          : t('stratum.editableList.minReached.other', { item, min }),
      maxReached: (item, max) => t('stratum.editableList.maxReached', { item, max }),
      errorSummary: (item, invalid, total) =>
        total === 1
          ? t('stratum.editableList.errorSummary.one', { item, invalid, total })
          : t('stratum.editableList.errorSummary.other', { item, invalid, total }),
    },
    keyValueEditor: {
      textHint: (separator) => t('stratum.keyValueEditor.textHint', { separator }),
      rowField: (field, row) => t('stratum.keyValueEditor.rowField', { field, row }),
      keyHasSeparator: (separator) => t('stratum.keyValueEditor.keyHasSeparator', { separator }),
      duplicateKey: (key) => t('stratum.keyValueEditor.duplicateKey', { key }),
      missingSeparator: (separator) => t('stratum.keyValueEditor.missingSeparator', { separator }),
      lineIssue: (line, message) => t('stratum.keyValueEditor.lineIssue', { line, message }),
      issueSummary: (count) =>
        count === 1
          ? t('stratum.keyValueEditor.issueSummary.one', { count })
          : t('stratum.keyValueEditor.issueSummary.other', { count }),
    },
  };
}

export const componentsASamples: FunctionSamples<ComponentStringsA> = {
  avatarGroup: {
    overflow: [[1], [248]],
  },
  combobox: {
    resultCount: [[0], [1], [3]],
  },
  editableList: {
    add: [['row'], ['entry']],
    row: [['Row', 1, 3], ['Entry', 2, 2]],
    remove: [['row', 1], ['entry', 4]],
    duplicate: [['row', 1], ['entry', 4]],
    reorder: [['row', 1], ['entry', 4]],
    moveUp: [['row', 2], ['entry', 4]],
    moveDown: [['row', 1], ['entry', 3]],
    added: [['Row', 1, 1], ['Entry', 3, 4]],
    removed: [['Row', 1, 0], ['Entry', 2, 3]],
    duplicated: [['Row', 2, 2], ['Entry', 3, 5]],
    moved: [['Row', 1, 3], ['Entry', 4, 4]],
    minReached: [['row', 1], ['entry', 2]],
    maxReached: [['row', 1], ['entry', 10]],
    errorSummary: [['row', 1, 1], ['entry', 1, 3], ['row', 2, 5]],
  },
  keyValueEditor: {
    textHint: [['='], [': ']],
    rowField: [['Key', 'Entry 1 of 3'], ['Enabled', 'New row']],
    keyHasSeparator: [['='], [':']],
    duplicateKey: [['host'], ['X-Forwarded-For']],
    missingSeparator: [['='], [':']],
    lineIssue: [[1, 'A key is required.'], [12, 'Expected "=" on this line.']],
    issueSummary: [[1], [4]],
  },
};
