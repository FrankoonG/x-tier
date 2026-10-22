/* The data components' interpolated strings, built from the dictionary.
 * Plain strings are mapped to `stratum.<group>.<key>` by the caller. */
import type { DataStrings } from '../../../../ui-framework/src/providers/_strings/data.ts';
import type { FunctionSamples, FunctionStrings, Translate } from './types.ts';

export function dataFunctions(t: Translate): FunctionStrings<DataStrings> {
  return {
    barSeries: {
      titled: (label, text) => t('stratum.barSeries.titled', { label, text }),
      summary: (items, details) => t('stratum.barSeries.summary', { items, details }),
      missing: (count, unobserved) => t('stratum.barSeries.missing', { count, unobserved }),
      summaryLargest: (name, value) => t('stratum.barSeries.summaryLargest', { name, value }),
      foldedMore: (count, details) => t('stratum.barSeries.foldedMore', { count, details }),
      foldedNote: (count, other) => t('stratum.barSeries.foldedNote', { count, other }),
    },
    dataTable: {
      resizeColumn: (column) => t('stratum.dataTable.resizeColumn', { column }),
      sortBy: (column, direction) => t('stratum.dataTable.sortBy', { column, direction }),
      range: (first, last, total) => t('stratum.dataTable.range', { first, last, total }),
      selected: (count) => t('stratum.dataTable.selected', { count }),
    },
    diffViewer: {
      expand: (hidden) =>
        hidden === 1
          ? t('stratum.diffViewer.expand.one', { hidden })
          : t('stratum.diffViewer.expand.other', { hidden }),
      additions: (count) =>
        count === 1
          ? t('stratum.diffViewer.additions.one', { count })
          : t('stratum.diffViewer.additions.other', { count }),
      deletions: (count) =>
        count === 1
          ? t('stratum.diffViewer.deletions.one', { count })
          : t('stratum.diffViewer.deletions.other', { count }),
    },
    gauge: {
      summaryUnobserved: (name, unobserved) => t('stratum.gauge.summaryUnobserved', { name, unobserved }),
      summary: (name, value, max) => t('stratum.gauge.summary', { name, value, max }),
      summaryInBand: (name, value, max, band) => t('stratum.gauge.summaryInBand', { name, value, max, band }),
      bandNumber: (index) => t('stratum.gauge.bandNumber', { index }),
    },
    heatmap: {
      readout: (row, column, value) => t('stratum.heatmap.readout', { row, column, value }),
      titled: (label, text) => t('stratum.heatmap.titled', { label, text }),
      summary: (rows, columns, details) => t('stratum.heatmap.summary', { rows, columns, details }),
      summaryRange: (low, high) => t('stratum.heatmap.summaryRange', { low, high }),
      summaryMissing: (count, noData) => t('stratum.heatmap.summaryMissing', { count, noData }),
    },
    jsonViewer: {
      showMore: (remaining) => t('stratum.jsonViewer.showMore', { remaining }),
      matchCount: (count) =>
        count === 1
          ? t('stratum.jsonViewer.matchCount.one', { count })
          : t('stratum.jsonViewer.matchCount.other', { count }),
    },
    logViewer: {
      newLines: (count) =>
        count === 1
          ? t('stratum.logViewer.newLines.one', { count })
          : t('stratum.logViewer.newLines.other', { count }),
      summaryFollowing: (shown, total) => t('stratum.logViewer.summaryFollowing', { shown, total }),
      summaryDetached: (shown, total) => t('stratum.logViewer.summaryDetached', { shown, total }),
    },
    sparkline: {
      series: (index) => t('stratum.sparkline.series', { index }),
      titled: (label, text) => t('stratum.sparkline.titled', { label, text }),
      seriesSummary: (name, text) => t('stratum.sparkline.seriesSummary', { name, text }),
      samples: (count) => t('stratum.sparkline.samples', { count }),
      gaps: (count, unobserved) => t('stratum.sparkline.gaps', { count, unobserved }),
      low: (value) => t('stratum.sparkline.low', { value }),
      high: (value) => t('stratum.sparkline.high', { value }),
      latest: (value) => t('stratum.sparkline.latest', { value }),
    },
    timeSeriesChart: {
      titled: (label, text) => t('stratum.timeSeriesChart.titled', { label, text }),
      summary: (series, details) => t('stratum.timeSeriesChart.summary', { series, details }),
      summaryHidden: (count) => t('stratum.timeSeriesChart.summaryHidden', { count }),
      summaryRange: (from, to) => t('stratum.timeSeriesChart.summaryRange', { from, to }),
      low: (value) => t('stratum.timeSeriesChart.low', { value }),
      high: (value) => t('stratum.timeSeriesChart.high', { value }),
      latest: (value) => t('stratum.timeSeriesChart.latest', { value }),
      gaps: (count, unobserved) => t('stratum.timeSeriesChart.gaps', { count, unobserved }),
      truncated: (shown, total) => t('stratum.timeSeriesChart.truncated', { shown, total }),
    },
  };
}

export const dataSamples: FunctionSamples<DataStrings> = {
  barSeries: {
    titled: [['Top talkers', 'Bar chart, 3 items.']],
    summary: [[1, ''], [12, ', 2 not observed, largest relay-a at 4.2 GB']],
    missing: [[1, 'not observed'], [3, 'unmeasured']],
    summaryLargest: [['relay-a', '4.2 GB']],
    foldedMore: [[1, ''], [7, ', 2 not observed']],
    foldedNote: [[1, 'Other'], [9, 'Rest']],
  },
  dataTable: {
    range: [[1, 20, 57]],
    selected: [[3]],
    resizeColumn: [['Name']],
    sortBy: [['Name', 'ascending'], ['Latency', 'none']],
  },
  diffViewer: {
    expand: [[1], [12]],
    additions: [[0], [1], [3]],
    deletions: [[0], [1], [3]],
  },
  gauge: {
    summaryUnobserved: [['CPU', 'not observed']],
    summary: [['CPU', '42', '100']],
    summaryInBand: [['CPU', '92', '100', 'warning'], ['Latency', '310', '500', 'Slow']],
    bandNumber: [[1], [4]],
  },
  heatmap: {
    readout: [['relay-a', '12:00', '42 ms'], ['relay-b', 'hop 3', 'not observed']],
    titled: [['Hop latency', 'No data']],
    summary: [[1, 1, ''], [4, 24, ', values 3 to 120, 5 cells not observed']],
    summaryRange: [['3', '120']],
    summaryMissing: [[1, 'not observed'], [5, 'not observed']],
  },
  jsonViewer: {
    showMore: [[1], [100]],
    matchCount: [[0], [1], [7]],
  },
  logViewer: {
    newLines: [[1], [25]],
    summaryFollowing: [[1, 1], [40, 120]],
    summaryDetached: [[0, 0], [40, 120]],
  },
  sparkline: {
    series: [[1], [3]],
    titled: [['Throughput', '12 samples, low 3']],
    seriesSummary: [['relay-a', '12 samples, low 3']],
    samples: [[1], [12]],
    gaps: [[1, 'not observed'], [4, 'not observed']],
    low: [['3']],
    high: [['120']],
    latest: [['42']],
  },
  timeSeriesChart: {
    titled: [['Throughput', 'No data']],
    summary: [[1, ''], [3, ', 1 hidden, 12:00 to 13:00']],
    summaryHidden: [[1], [2]],
    summaryRange: [['12:00', '13:00']],
    low: [['3']],
    high: [['120']],
    latest: [['42']],
    gaps: [[1, 'not observed'], [6, 'not observed']],
    truncated: [[200, 1440]],
  },
};
