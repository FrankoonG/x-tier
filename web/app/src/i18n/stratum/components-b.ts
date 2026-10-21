/* Interpolated built-in text for the second half of the framework's components. */
import type { ComponentStringsB } from '../../../../ui-framework/src/providers/_strings/components-b.ts';
import type { FunctionSamples, FunctionStrings, Translate } from './types.ts';

export function componentsBFunctions(t: Translate): FunctionStrings<ComponentStringsB> {
  return {
    multiSelect: {
      remove: (label) => t('stratum.multiSelect.remove', { label }),
      overflow: (count) => t('stratum.multiSelect.overflow', { count }),
      resultCount: (count) =>
        count === 1
          ? t('stratum.multiSelect.resultCount.one', { count })
          : t('stratum.multiSelect.resultCount.other', { count }),
      selectedCount: (count) => t('stratum.multiSelect.selectedCount', { count }),
    },
    pagination: {
      page: (page) => t('stratum.pagination.page', { page }),
      currentPage: (page) => t('stratum.pagination.currentPage', { page }),
    },
    slider: {
      thumb: (label, bound) => t('stratum.slider.thumb', { label, bound }),
    },
    steps: {
      step: (position, total) => t('stratum.steps.step', { position, total }),
      announcement: (step, status) => t('stratum.steps.announcement', { step, status }),
    },
    tagInput: {
      remove: (token) => t('stratum.tagInput.remove', { token }),
      count: (count) =>
        count === 1
          ? t('stratum.tagInput.count.one', { count })
          : t('stratum.tagInput.count.other', { count }),
      added: (count) => t('stratum.tagInput.added', { count }),
      duplicate: (token) => t('stratum.tagInput.duplicate', { token }),
      duplicatesSkipped: (count) => t('stratum.tagInput.duplicatesSkipped', { count }),
      maxReached: (max) => t('stratum.tagInput.maxReached', { max }),
      removed: (token, remaining) => t('stratum.tagInput.removed', { token, remaining }),
      editing: (token) => t('stratum.tagInput.editing', { token }),
      issueSummary: (count, total) => t('stratum.tagInput.issueSummary', { count, total }),
    },
    toast: {
      overflow: (count) => t('stratum.toast.overflow', { count }),
    },
    transferList: {
      countFiltered: (shown, total) => t('stratum.transferList.countFiltered', { shown, total }),
      transferred: (count, destination, available, selected) =>
        t('stratum.transferList.transferred', { count, destination, available, selected }),
      reordered: (label, position, total) =>
        t('stratum.transferList.reordered', { label, position, total }),
    },
  };
}

export const componentsBSamples: FunctionSamples<ComponentStringsB> = {
  multiSelect: {
    remove: [['Alpha'], ['eu-west']],
    overflow: [[1], [4]],
    resultCount: [[0], [1], [3]],
    selectedCount: [[0], [1], [5]],
  },
  pagination: {
    page: [[1], [12]],
    currentPage: [[1], [7]],
  },
  slider: {
    thumb: [['Price', 'Minimum'], ['Latency', 'Maximum']],
  },
  steps: {
    step: [[1, 3], [4, 4]],
    announcement: [['Step 1 of 3', 'Completed'], ['Step 2 of 3', 'Current step']],
  },
  tagInput: {
    remove: [['example.com'], ['10.0.0.1']],
    count: [[0], [1], [3]],
    added: [[1], [4]],
    duplicate: [['example.com'], ['a b']],
    duplicatesSkipped: [[2], [5]],
    maxReached: [[1], [10]],
    removed: [['example.com', 0], ['a', 1], ['b', 4]],
    editing: [['example.com'], ['x']],
    issueSummary: [[1, 1], [2, 5]],
  },
  toast: {
    overflow: [[1], [6]],
  },
  transferList: {
    countFiltered: [[1, 3], [2, 10]],
    transferred: [[1, 'Selected', 4, 2], [3, 'Available', 7, 0]],
    reordered: [['Alpha', 1, 3], ['Beta', 3, 3]],
  },
};
