/* Interpolated built-in text for the network family and the page patterns. */
import type { NetworkStrings } from '../../../../ui-framework/src/providers/_strings/network.ts';
import type { FunctionSamples, FunctionStrings, Translate } from './types.ts';

export function networkFunctions(t: Translate): FunctionStrings<NetworkStrings> {
  return {
    metric: {
      bytesTitle: (bytes) => t('stratum.metric.bytesTitle', { bytes }),
    },
    connectionStateBadge: {
      progress: (position, total) => t('stratum.connectionStateBadge.progress', { position, total }),
    },
    pathChain: {
      subordinated: (hop, status) => t('stratum.pathChain.subordinated', { hop, status }),
      alternates: (count) =>
        count === 1
          ? t('stratum.pathChain.alternates.one', { count })
          : t('stratum.pathChain.alternates.other', { count }),
      moreHops: (count) =>
        count === 1
          ? t('stratum.pathChain.moreHops.one', { count })
          : t('stratum.pathChain.moreHops.other', { count }),
    },
    rowReorder: {
      handle: (position, total) => t('stratum.rowReorder.handle', { position, total }),
      moveUp: (position, total) => t('stratum.rowReorder.moveUp', { position, total }),
      moveDown: (position, total) => t('stratum.rowReorder.moveDown', { position, total }),
      moveTop: (position, total) => t('stratum.rowReorder.moveTop', { position, total }),
      moveBottom: (position, total) => t('stratum.rowReorder.moveBottom', { position, total }),
      moved: (position, total) => t('stratum.rowReorder.moved', { position, total }),
      grabbed: (position, total) => t('stratum.rowReorder.grabbed', { position, total }),
      dropped: (position, total) => t('stratum.rowReorder.dropped', { position, total }),
      cancelled: (position, total) => t('stratum.rowReorder.cancelled', { position, total }),
    },
    chainBuilder: {
      step: (position, total) => t('stratum.chainBuilder.step', { position, total }),
      insert: (position) => t('stratum.chainBuilder.insert', { position }),
      remove: (position) => t('stratum.chainBuilder.remove', { position }),
      invalidStep: (value) => t('stratum.chainBuilder.invalidStep', { value }),
      downstream: (count, position) =>
        count === 1
          ? t('stratum.chainBuilder.downstream.one', { count, position })
          : t('stratum.chainBuilder.downstream.other', { count, position }),
      clearDownstream: (count) =>
        count === 1
          ? t('stratum.chainBuilder.clearDownstream.one', { count })
          : t('stratum.chainBuilder.clearDownstream.other', { count }),
      maxReached: (max) => t('stratum.chainBuilder.maxReached', { max }),
      minReached: (min) =>
        min === 1
          ? t('stratum.chainBuilder.minReached.one', { min })
          : t('stratum.chainBuilder.minReached.other', { min }),
      announceAdded: (position, total) => t('stratum.chainBuilder.announceAdded', { position, total }),
      announceRemoved: (position, total) =>
        total === 1
          ? t('stratum.chainBuilder.announceRemoved.one', { position, total })
          : t('stratum.chainBuilder.announceRemoved.other', { position, total }),
      announceCleared: (count) =>
        count === 1
          ? t('stratum.chainBuilder.announceCleared.one', { count })
          : t('stratum.chainBuilder.announceCleared.other', { count }),
    },
    address: {
      ipv4Count: (found) => t('stratum.address.ipv4Count', { found }),
      ipv4LeadingZero: (octet) => t('stratum.address.ipv4LeadingZero', { octet }),
      ipv4NotDecimal: (octet) => t('stratum.address.ipv4NotDecimal', { octet }),
      ipv4OctetRange: (octet) => t('stratum.address.ipv4OctetRange', { octet }),
      hostnameTooLong: (max, length) => t('stratum.address.hostnameTooLong', { max, length }),
      hostnameLabelLength: (label, length, max) =>
        t('stratum.address.hostnameLabelLength', { label, length, max }),
      hostnameLabelHyphen: (label) => t('stratum.address.hostnameLabelHyphen', { label }),
      hostnameLabelCharset: (label, char) => t('stratum.address.hostnameLabelCharset', { label, char }),
      portRange: (min, max) => t('stratum.address.portRange', { min, max }),
      portLeadingZero: (port) => t('stratum.address.portLeadingZero', { port }),
      portNotNumber: (port) => t('stratum.address.portNotNumber', { port }),
      portAbove: (port, max) => t('stratum.address.portAbove', { port, max }),
      expected: (list) => t('stratum.address.expected', { list }),
      expectedOr: (head, last) => t('stratum.address.expectedOr', { head, last }),
    },
    addressInput: {
      hostBits: (network) => t('stratum.addressInput.hostBits', { network }),
    },
    addressList: {
      row: (position, total) => t('stratum.addressList.row', { position, total }),
      remove: (position, total) => t('stratum.addressList.remove', { position, total }),
      enabled: (position, total) => t('stratum.addressList.enabled', { position, total }),
      makePrimary: (position, total) => t('stratum.addressList.makePrimary', { position, total }),
      duplicate: (position) => t('stratum.addressList.duplicate', { position }),
      summary: (bad, total) => t('stratum.addressList.summary', { bad, total }),
      duplicateSummary: (count) =>
        count === 1
          ? t('stratum.addressList.duplicateSummary.one', { count })
          : t('stratum.addressList.duplicateSummary.other', { count }),
      maxReached: (max) => t('stratum.addressList.maxReached', { max }),
      minReached: (min) =>
        min === 1
          ? t('stratum.addressList.minReached.one', { min })
          : t('stratum.addressList.minReached.other', { min }),
      announceAdded: (total) => t('stratum.addressList.announceAdded', { total }),
      announceRemoved: (position, remaining) =>
        remaining === 1
          ? t('stratum.addressList.announceRemoved.one', { position, remaining })
          : t('stratum.addressList.announceRemoved.other', { position, remaining }),
      announcePasted: (added, invalid) =>
        invalid > 0
          ? t('stratum.addressList.announcePasted.invalid', { added, invalid })
          : t('stratum.addressList.announcePasted.valid', { added }),
      announcePrimary: (position) => t('stratum.addressList.announcePrimary', { position }),
    },
    byteSizeInput: {
      min: (size) => t('stratum.byteSizeInput.min', { size }),
      max: (size) => t('stratum.byteSizeInput.max', { size }),
    },
    credentialField: {
      bits: (bits) => t('stratum.credentialField.bits', { bits }),
    },
    durationInput: {
      min: (ms) => t('stratum.durationInput.min', { ms }),
      max: (ms) => t('stratum.durationInput.max', { ms }),
    },
    portList: {
      tooMany: (max, found) => t('stratum.portList.tooMany', { max, found }),
      notPort: (item) => t('stratum.portList.notPort', { item }),
      portOutside: (port, min, max) => t('stratum.portList.portOutside', { port, min, max }),
      extraDash: (item) => t('stratum.portList.extraDash', { item }),
      dashSides: (item) => t('stratum.portList.dashSides', { item }),
      notRange: (item) => t('stratum.portList.notRange', { item }),
      rangeOutside: (item, min, max) => t('stratum.portList.rangeOutside', { item, min, max }),
      inverted: (item, fixed) => t('stratum.portList.inverted', { item, fixed }),
      duplicate: (range) => t('stratum.portList.duplicate', { range }),
      overlap: (range, other) => t('stratum.portList.overlap', { range, other }),
    },
    portRangeInput: {
      ports: (count, formatted) =>
        count === 1
          ? t('stratum.portRangeInput.ports.one', { count: formatted })
          : t('stratum.portRangeInput.ports.other', { count: formatted }),
      more: (count) => t('stratum.portRangeInput.more', { count }),
    },
    priorityList: {
      hits: (count) => t('stratum.priorityList.hits', { count }),
      enable: (name) => t('stratum.priorityList.enable', { name }),
      remove: (name) => t('stratum.priorityList.remove', { name }),
      maxReached: (max) => t('stratum.priorityList.maxReached', { max }),
      shadowed: (names) => t('stratum.priorityList.shadowed', { names }),
      shadowSummary: (count) =>
        count === 1
          ? t('stratum.priorityList.shadowSummary.one', { count })
          : t('stratum.priorityList.shadowSummary.other', { count }),
      announceRemoved: (name, remaining) =>
        remaining === 1
          ? t('stratum.priorityList.announceRemoved.one', { name, remaining })
          : t('stratum.priorityList.announceRemoved.other', { name, remaining }),
      announceToggled: (name, enabled) =>
        enabled
          ? t('stratum.priorityList.announceToggled.enabled', { name })
          : t('stratum.priorityList.announceToggled.disabled', { name }),
      announceAdded: (total) => t('stratum.priorityList.announceAdded', { total }),
      row: (position, total, name) =>
        name
          ? t('stratum.priorityList.row.named', { name, position, total })
          : t('stratum.priorityList.row.unnamed', { position, total }),
    },
    protocolPicker: {
      fields: (protocol) => t('stratum.protocolPicker.fields', { protocol }),
      requiredMessage: (field) => t('stratum.protocolPicker.requiredMessage', { field }),
    },
    rangeList: {
      row: (position, total) => t('stratum.rangeList.row', { position, total }),
      remove: (position, total) => t('stratum.rangeList.remove', { position, total }),
      overlap: (other, intersection) => t('stratum.rangeList.overlap', { other, intersection }),
      mergeHint: (count) =>
        count === 1
          ? t('stratum.rangeList.mergeHint.one', { count })
          : t('stratum.rangeList.mergeHint.other', { count }),
      total: (covered, ranges) =>
        ranges === 1
          ? t('stratum.rangeList.total.one', { covered, ranges })
          : t('stratum.rangeList.total.other', { covered, ranges }),
      excluded: (count) =>
        count === 1
          ? t('stratum.rangeList.excluded.one', { count })
          : t('stratum.rangeList.excluded.other', { count }),
      summary: (bad, total) => t('stratum.rangeList.summary', { bad, total }),
      maxReached: (max) => t('stratum.rangeList.maxReached', { max }),
      minReached: (min) =>
        min === 1
          ? t('stratum.rangeList.minReached.one', { min })
          : t('stratum.rangeList.minReached.other', { min }),
      entryName: (position) => t('stratum.rangeList.entryName', { position }),
      announceAdded: (total) => t('stratum.rangeList.announceAdded', { total }),
      announceRemoved: (position, remaining) =>
        remaining === 1
          ? t('stratum.rangeList.announceRemoved.one', { position, remaining })
          : t('stratum.rangeList.announceRemoved.other', { position, remaining }),
      announceMerged: (before, after) => t('stratum.rangeList.announceMerged', { before, after }),
      announcePasted: (added) => t('stratum.rangeList.announcePasted', { added }),
    },
    topologyGraph: {
      connections: (count) =>
        count === 1
          ? t('stratum.topologyGraph.connections.one', { count })
          : t('stratum.topologyGraph.connections.other', { count }),
      more: (count) => t('stratum.topologyGraph.more', { count }),
      summary: (nodes, links) => t('stratum.topologyGraph.summary', { nodes, links }),
      nodeCount: (count) =>
        count === 1
          ? t('stratum.topologyGraph.nodeCount.one', { count })
          : t('stratum.topologyGraph.nodeCount.other', { count }),
      linkCount: (count) =>
        count === 1
          ? t('stratum.topologyGraph.linkCount.one', { count })
          : t('stratum.topologyGraph.linkCount.other', { count }),
      path: (hop, total) => t('stratum.topologyGraph.path', { hop, total }),
      throughput: (value) => t('stratum.topologyGraph.throughput', { value }),
      capacity: (value) => t('stratum.topologyGraph.capacity', { value }),
    },
    hierarchyMap: {
      zoomReset: (percent) => t('stratum.hierarchyMap.zoomReset', { percent }),
      zoomMenu: (percent) => t('stratum.hierarchyMap.zoomMenu', { percent }),
      moreItems: (count) => t('stratum.hierarchyMap.moreItems', { count }),
      moreItemsLabel: (count, group) => t('stratum.hierarchyMap.moreItemsLabel', { count, group }),
      showFewerLabel: (group) => t('stratum.hierarchyMap.showFewerLabel', { group }),
      subgroups: (count) =>
        count === 1
          ? t('stratum.hierarchyMap.subgroups.one', { count })
          : t('stratum.hierarchyMap.subgroups.other', { count }),
      collapse: (count, group) =>
        count === 1
          ? t('stratum.hierarchyMap.collapse.one', { count, group })
          : t('stratum.hierarchyMap.collapse.other', { count, group }),
      collapsedSummary: (groups, items) =>
        t('stratum.hierarchyMap.collapsedSummary', {
          groups:
            groups === 1
              ? t('stratum.hierarchyMap.collapsedSummary.groups.one', { count: groups })
              : t('stratum.hierarchyMap.collapsedSummary.groups.other', { count: groups }),
          items:
            items === 1
              ? t('stratum.hierarchyMap.collapsedSummary.items.one', { count: items })
              : t('stratum.hierarchyMap.collapsedSummary.items.other', { count: items }),
        }),
      expand: (summary, group) => t('stratum.hierarchyMap.expand', { summary, group }),
      segment: (from, to, status) => t('stratum.hierarchyMap.segment', { from, to, status }),
    },
  };
}

export const networkSamples: FunctionSamples<NetworkStrings> = {
  metric: {
    bytesTitle: [['0'], ['1048576']],
  },
  connectionStateBadge: {
    progress: [[1, 4], [3, 4]],
  },
  pathChain: {
    subordinated: [['fra-1', 'ok'], ['nrt', 'unknown']],
    alternates: [[1], [3]],
    moreHops: [[1], [4]],
  },
  rowReorder: {
    handle: [[1, 3], [3, 3]],
    moveUp: [[2, 5]],
    moveDown: [[1, 5]],
    moveTop: [[4, 5]],
    moveBottom: [[2, 5]],
    moved: [[1, 2], [7, 9]],
    grabbed: [[2, 4]],
    dropped: [[3, 4]],
    cancelled: [[1, 4]],
  },
  chainBuilder: {
    step: [[1, 1], [2, 5]],
    insert: [[1], [4]],
    remove: [[2]],
    invalidStep: [['relay-b']],
    downstream: [[1, 2], [3, 1]],
    clearDownstream: [[1], [3]],
    maxReached: [[1], [6]],
    minReached: [[1], [2]],
    announceAdded: [[1, 1], [3, 4]],
    announceRemoved: [[2, 1], [1, 3], [1, 0]],
    announceCleared: [[1], [2]],
  },
  address: {
    ipv4Count: [[3], [5]],
    ipv4LeadingZero: [['010']],
    ipv4NotDecimal: [['x1']],
    ipv4OctetRange: [['300']],
    hostnameTooLong: [[253, 260]],
    hostnameLabelLength: [['aaaaaaaaaaaaaaaa', 70, 63]],
    hostnameLabelHyphen: [['-edge']],
    hostnameLabelCharset: [['a!b', '!']],
    portRange: [[1, 65535]],
    portLeadingZero: [['080']],
    portNotNumber: [['8x']],
    portAbove: [[70000, 65535]],
    expected: [['IPv4'], ['IPv4, IPv6 or hostname']],
    expectedOr: [['IPv4', 'IPv6'], ['IPv4, IPv6', 'host:port']],
  },
  addressInput: {
    hostBits: [['10.0.0.0/8']],
  },
  addressList: {
    row: [[1, 3]],
    remove: [[2, 3]],
    enabled: [[1, 1]],
    makePrimary: [[2, 4]],
    duplicate: [[1]],
    summary: [[1, 4], [2, 2]],
    duplicateSummary: [[1], [3]],
    maxReached: [[8]],
    minReached: [[1], [2]],
    announceAdded: [[1], [4]],
    announceRemoved: [[2, 1], [1, 3]],
    announcePasted: [[3, 0], [4, 1]],
    announcePrimary: [[2]],
  },
  byteSizeInput: {
    min: [['1.00 KiB']],
    max: [['4.00 GiB']],
  },
  credentialField: {
    bits: [[0], [128]],
  },
  durationInput: {
    min: [['500']],
    max: [['86,400,000']],
  },
  portList: {
    tooMany: [[2, 3]],
    notPort: [['http']],
    portOutside: [[70000, 1, 65535]],
    extraDash: [['1-2-3']],
    dashSides: [['80-']],
    notRange: [['a-b']],
    rangeOutside: [['1-70000', 1, 65535]],
    inverted: [['8100-8000', '8000-8100']],
    duplicate: [['80']],
    overlap: [['80-90', '85']],
  },
  portRangeInput: {
    ports: [[1, '1'], [103, '103'], [8192, '8,192']],
    more: [[1], [4]],
  },
  priorityList: {
    hits: [['0'], ['12,345']],
    enable: [['block-ads']],
    remove: [['block-ads']],
    maxReached: [[16]],
    shadowed: [['rule 1'], ['rule 1, rule 2']],
    shadowSummary: [[1], [2]],
    announceRemoved: [['block-ads', 1], ['block-ads', 0], ['direct', 4]],
    announceToggled: [['block-ads', true], ['block-ads', false]],
    announceAdded: [[1], [5]],
    row: [[1, 3, 'block-ads'], [2, 3, undefined], [3, 3, '']],
  },
  protocolPicker: {
    fields: [['VLESS']],
    requiredMessage: [['Server address']],
  },
  rangeList: {
    row: [[1, 2]],
    remove: [[2, 2]],
    overlap: [['range 1', '8000-8010']],
    mergeHint: [[1], [2]],
    total: [['103', 1], ['8,192', 3]],
    excluded: [[1], [2]],
    summary: [[1, 3]],
    maxReached: [[10]],
    minReached: [[1], [2]],
    entryName: [[1]],
    announceAdded: [[1], [3]],
    announceRemoved: [[1, 1], [2, 4]],
    announceMerged: [[3, 1]],
    announcePasted: [[2]],
  },
  topologyGraph: {
    connections: [[0], [1], [4]],
    more: [[3]],
    summary: [['1 node', '0 links'], ['5 nodes', '1 link']],
    nodeCount: [[1], [5]],
    linkCount: [[0], [1], [6]],
    path: [[1, 3]],
    throughput: [['not observed']],
    capacity: [['1 Gb/s']],
  },
  hierarchyMap: {
    zoomReset: [[35], [100], [200]],
    zoomMenu: [[59], [100]],
    moreItems: [[9]],
    moreItemsLabel: [[1, 'Home'], [9, 'Clinic']],
    showFewerLabel: [['Clinic']],
    subgroups: [[1], [3]],
    collapse: [[1, 'Home'], [3, 'Clinic']],
    collapsedSummary: [[1, 1], [3, 12], [2, 0]],
    expand: [['3 groups · 12 items', 'Clinic']],
    segment: [['sg-home', 'clinic-gw', 'healthy']],
  },
};
