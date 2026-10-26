/* Built-in text for the components listed below. English defaults; see
 * StratumStringsProvider. No value imports: this file runs under Node.
 *
 * Network family (Metric, StateMatrix, badges, PathChain, DegradationLadder,
 * HealthBar, CapabilityGrid, the row lists, the network inputs and their
 * parsers, TopologyGraph, TopologyLegend) and the page patterns (AppShell,
 * Sidebar). */

import type { AddressMessages } from '../../network/AddressInput/address';
import type { PortListMessages } from '../../network/PortRangeInput/portRange';

export interface NetworkStrings {
  appShell: {
    skipLink: string;
    closeNavigation: string;
    content: string;
    navigation: string;
  };
  sidebar: {
    label: string;
  };
  consoleLayout: {
    collapsePanel: string;
    expandPanel: string;
    content: string;
  };
  metric: {
    bytesTitle: (bytes: string) => string;
    inbound: string;
    outbound: string;
    latencyFailed: string;
    latencyGood: string;
    latencyFair: string;
    latencyPoor: string;
    latencyUnknown: string;
  };
  stateMatrix: {
    unobserved: string;
    explicitTitle: string;
    explicit: string;
  };
  connectionStateBadge: {
    unknown: string;
    progress: (position: number, total: number) => string;
    terminal: string;
    error: string;
  };
  reachabilityBadge: {
    unknown: string;
    direct: string;
    mediated: string;
    qualityUnknown: string;
  };
  pathChain: {
    ok: string;
    degraded: string;
    broken: string;
    unknown: string;
    subordinated: (hop: string, status: string) => string;
    alternates: (count: number) => string;
    moreHops: (count: number) => string;
    /** Name of a handoff joint, read in the summary. */
    handoff: string;
    /** Tooltip on a handoff joint. */
    handoffDetail: string;
  };
  degradationLadder: {
    active: string;
    rejected: string;
    unattempted: string;
    unavailable: string;
    preferred: string;
    explicit: string;
    noneActive: string;
  };
  healthBar: {
    empty: string;
    unaccounted: string;
    unobserved: string;
  };
  capabilityGrid: {
    scrollRegion: string;
    subjectHeader: string;
    legend: string;
    confirmed: string;
    unconfirmed: string;
    unsupported: string;
    notApplicable: string;
    confirmedDescription: string;
    unconfirmedDescription: string;
    unsupportedDescription: string;
    notApplicableDescription: string;
    observed: string;
  };
  rowReorder: {
    handle: (position: number, total: number) => string;
    moveUp: (position: number, total: number) => string;
    moveDown: (position: number, total: number) => string;
    moveTop: (position: number, total: number) => string;
    moveBottom: (position: number, total: number) => string;
    moved: (position: number, total: number) => string;
    atStart: string;
    atEnd: string;
    grabbed: (position: number, total: number) => string;
    dropped: (position: number, total: number) => string;
    cancelled: (position: number, total: number) => string;
    instructions: string;
  };
  chainBuilder: {
    placeholder: string;
    step: (position: number, total: number) => string;
    add: string;
    insert: (position: number) => string;
    remove: (position: number) => string;
    emptyStep: string;
    invalidStep: (value: string) => string;
    unknownStep: string;
    unavailableOption: string;
    downstream: (count: number, position: number) => string;
    clearDownstream: (count: number) => string;
    maxReached: (max: number) => string;
    minReached: (min: number) => string;
    emptyChain: string;
    preview: string;
    announceAdded: (position: number, total: number) => string;
    announceRemoved: (position: number, total: number) => string;
    announceCleared: (count: number) => string;
  };
  address: AddressMessages;
  addressInput: {
    valid: string;
    invalid: string;
    hostBits: (network: string) => string;
  };
  addressList: {
    row: (position: number, total: number) => string;
    add: string;
    remove: (position: number, total: number) => string;
    enabled: (position: number, total: number) => string;
    primary: string;
    makePrimary: (position: number, total: number) => string;
    duplicate: (position: number) => string;
    summary: (bad: number, total: number) => string;
    duplicateSummary: (count: number) => string;
    maxReached: (max: number) => string;
    minReached: (min: number) => string;
    unknownStatus: string;
    announceAdded: (total: number) => string;
    announceRemoved: (position: number, remaining: number) => string;
    announcePasted: (added: number, invalid: number) => string;
    announcePrimary: (position: number) => string;
  };
  byteSizeInput: {
    unit: string;
    unresolved: string;
    required: string;
    notANumber: string;
    negative: string;
    integer: string;
    min: (size: string) => string;
    max: (size: string) => string;
    valid: string;
    invalid: string;
  };
  credentialField: {
    reveal: string;
    hide: string;
    copy: string;
    copied: string;
    copyFailed: string;
    regenerate: string;
    strength: string;
    veryWeak: string;
    weak: string;
    fair: string;
    strong: string;
    veryStrong: string;
    unmeasured: string;
    autoHidden: string;
    redacted: string;
    bits: (bits: number) => string;
  };
  durationInput: {
    unit: string;
    unitSeconds: string;
    unitMinutes: string;
    unitHours: string;
    unitDays: string;
    unresolved: string;
    required: string;
    notANumber: string;
    negative: string;
    integer: string;
    min: (ms: string) => string;
    max: (ms: string) => string;
    valid: string;
    invalid: string;
  };
  portList: PortListMessages;
  portRangeInput: {
    required: string;
    ports: (count: number, formatted: string) => string;
    more: (count: number) => string;
    valid: string;
    invalid: string;
  };
  priorityList: {
    firstMatch: string;
    lastMatch: string;
    allMatch: string;
    matched: string;
    evaluated: string;
    unreachable: string;
    unknownMatch: string;
    hits: (count: string) => string;
    noHits: string;
    enable: (name: string) => string;
    remove: (name: string) => string;
    add: string;
    maxReached: (max: number) => string;
    dirty: string;
    pending: string;
    shadowed: (names: string) => string;
    shadowSummary: (count: number) => string;
    staleAttribution: string;
    announceRemoved: (name: string, remaining: number) => string;
    announceToggled: (name: string, enabled: boolean) => string;
    announceAdded: (total: number) => string;
    row: (position: number, total: number, name: string | undefined) => string;
  };
  protocolPicker: {
    protocol: string;
    placeholder: string;
    fields: (protocol: string) => string;
    required: string;
    requiredMessage: (field: string) => string;
    protocolRequired: string;
  };
  rangeList: {
    row: (position: number, total: number) => string;
    add: string;
    remove: (position: number, total: number) => string;
    inverted: string;
    overlap: (other: string, intersection: string) => string;
    emptyRow: string;
    merge: string;
    mergeHint: (count: number) => string;
    total: (covered: string, ranges: number) => string;
    uncounted: string;
    excluded: (count: number) => string;
    summary: (bad: number, total: number) => string;
    maxReached: (max: number) => string;
    minReached: (min: number) => string;
    entryName: (position: number) => string;
    announceAdded: (total: number) => string;
    announceRemoved: (position: number, remaining: number) => string;
    announceMerged: (before: number, after: number) => string;
    announcePasted: (added: number) => string;
  };
  topologyGraph: {
    label: string;
    roleDescription: string;
    instructions: string;
    roleSelf: string;
    roleReachable: string;
    roleMedium: string;
    roleOffline: string;
    roleNative: string;
    roleNested: string;
    roleDisabled: string;
    statusOk: string;
    statusDegraded: string;
    statusDown: string;
    statusUnknown: string;
    connections: (count: number) => string;
    more: (count: number) => string;
    summary: (nodes: string, links: string) => string;
    nodeCount: (count: number) => string;
    linkCount: (count: number) => string;
    selected: string;
    path: (hop: number, total: number) => string;
    transit: string;
    unobserved: string;
    throughput: (value: string) => string;
    capacity: (value: string) => string;
    empty: string;
    zoomIn: string;
    zoomOut: string;
    resetView: string;
  };
  topologyLegend: {
    roleSelf: string;
    roleReachable: string;
    roleMedium: string;
    roleOffline: string;
    roleNative: string;
    roleNested: string;
    roleDisabled: string;
    statusOk: string;
    statusDegraded: string;
    statusDown: string;
    statusUnknown: string;
    trafficActive: string;
    trafficIdle: string;
    trafficUnobserved: string;
    nodesHeading: string;
    linksHeading: string;
    trafficHeading: string;
    label: string;
  };
  hierarchyMap: {
    label: string;
    roleDescription: string;
    instructions: string;
    zoomIn: string;
    zoomOut: string;
    /** The zoom readout; pressing it returns to 100 %. */
    zoomReset: (percent: number) => string;
    /** The folded zoom controls of a narrow map: the readout opens a menu. */
    zoomMenu: (percent: number) => string;
    fit: string;
    fitLabel: string;
    legend: string;
    loading: string;
    empty: string;
    /** A group that holds no items. */
    emptyGroup: string;
    /** Visible text of the overflow slot. */
    moreItems: (count: number) => string;
    moreItemsLabel: (count: number, group: string) => string;
    showFewer: string;
    showFewerLabel: (group: string) => string;
    /** Count of child groups, shown on the collapse handle. */
    subgroups: (count: number) => string;
    collapse: (count: number, group: string) => string;
    /** A collapsed subtree's placeholder. */
    collapsedSummary: (groups: number, items: number) => string;
    expand: (summary: string, group: string) => string;
    /** Default label beside a cut boundary marker. */
    boundary: string;
    /** Default label of a handoff tail. */
    handoff: string;
    statusOk: string;
    statusDegraded: string;
    statusBroken: string;
    statusUnknown: string;
    /** Accessible name of a clickable overlay segment. */
    segment: (from: string, to: string, status: string) => string;
  };
}

/** Everything but the parser messages (`address`, `portList`): those live in
 * the parser modules so the parsers stay import-free; the provider adds them. */
export const networkStrings: Omit<NetworkStrings, 'address' | 'portList'> = {
  appShell: {
    skipLink: 'Skip to content',
    closeNavigation: 'Close navigation',
    content: 'Main content',
    navigation: 'Navigation',
  },
  sidebar: {
    label: 'Main',
  },
  consoleLayout: {
    collapsePanel: 'Collapse the panel',
    expandPanel: 'Expand the panel',
    content: 'Main content',
  },
  metric: {
    bytesTitle: (bytes) => `${bytes} bytes`,
    inbound: 'inbound',
    outbound: 'outbound',
    latencyFailed: 'failed',
    latencyGood: 'good latency',
    latencyFair: 'fair latency',
    latencyPoor: 'poor latency',
    latencyUnknown: 'unknown latency',
  },
  stateMatrix: {
    unobserved: 'not observed',
    explicitTitle: 'Explicitly configured',
    explicit: 'explicitly configured',
  },
  connectionStateBadge: {
    unknown: 'state not observed',
    progress: (position, total) => `step ${position} of ${total}`,
    terminal: 'terminal state',
    error: 'error state',
  },
  reachabilityBadge: {
    unknown: 'reachability not observed',
    direct: 'direct path',
    mediated: 'via an intermediary',
    qualityUnknown: 'path not determined',
  },
  pathChain: {
    ok: 'ok',
    degraded: 'degraded',
    broken: 'broken',
    unknown: 'unknown',
    subordinated: (hop, status) => `${hop} — reports ${status}, unreachable via this path`,
    alternates: (count) => `${count} alternate path${count === 1 ? '' : 's'}`,
    moreHops: (count) => `${count} more hop${count === 1 ? '' : 's'}`,
    handoff: 'handed off',
    handoffDetail: 'Handed off: the hops after this point are carried by another node and are not observed from here.',
  },
  degradationLadder: {
    active: 'in use',
    rejected: 'tried, rejected',
    unattempted: 'not attempted',
    unavailable: 'unavailable',
    preferred: 'preferred',
    explicit: 'chosen explicitly',
    noneActive: 'no strategy in use',
  },
  healthBar: {
    empty: 'nothing counted',
    unaccounted: 'unaccounted',
    unobserved: 'not observed',
  },
  capabilityGrid: {
    scrollRegion: 'Capability matrix',
    subjectHeader: 'Subject',
    legend: 'Key',
    confirmed: 'confirmed',
    unconfirmed: 'not confirmed',
    unsupported: 'not supported',
    notApplicable: 'not applicable',
    confirmedDescription: 'Observed working.',
    unconfirmedDescription: 'No observation. May be unavailable, unprobed, irrelevant, or simply not reported.',
    unsupportedDescription: 'Reported as not supported.',
    notApplicableDescription: 'Does not apply to this subject.',
    observed: 'observed',
  },
  rowReorder: {
    handle: (position, total) => `Reorder, position ${position} of ${total}`,
    moveUp: (position, total) => `Move up, from position ${position} of ${total}`,
    moveDown: (position, total) => `Move down, from position ${position} of ${total}`,
    moveTop: (position, total) => `Move to top, from position ${position} of ${total}`,
    moveBottom: (position, total) => `Move to bottom, from position ${position} of ${total}`,
    moved: (position, total) => `Moved to position ${position} of ${total}`,
    atStart: 'Already first',
    atEnd: 'Already last',
    grabbed: (position, total) =>
      `Grabbed, position ${position} of ${total}. Use the arrow keys to move, Enter to drop, Escape to cancel.`,
    dropped: (position, total) => `Dropped at position ${position} of ${total}`,
    cancelled: (position, total) => `Reorder cancelled, back at position ${position} of ${total}`,
    instructions:
      'Press Space to pick up, arrow keys to move, Enter to drop, Escape to cancel. ' +
      'Alt with the up and down arrows moves the row without picking it up.',
  },
  chainBuilder: {
    placeholder: 'Choose a step',
    step: (position, total) => `Step ${position} of ${total}`,
    add: 'Add step',
    insert: (position) => `Insert a step after step ${position}`,
    remove: (position) => `Remove step ${position}`,
    emptyStep: 'Not chosen yet.',
    invalidStep: (value) => `"${value}" is not available at this position.`,
    unknownStep: 'Could not be checked — no options are available for this position.',
    unavailableOption: 'Not available here',
    downstream: (count, position) =>
      count === 1
        ? `1 later step depends on step ${position} and may no longer apply.`
        : `${count} later steps depend on step ${position} and may no longer apply.`,
    clearDownstream: (count) => `Clear ${count} later ${count === 1 ? 'step' : 'steps'}`,
    maxReached: (max) => `Limit of ${max} steps reached.`,
    minReached: (min) => `At least ${min} ${min === 1 ? 'step' : 'steps'} required.`,
    emptyChain: 'No steps yet.',
    preview: 'Resulting chain',
    announceAdded: (position, total) => `Step added at position ${position}. ${total} steps.`,
    announceRemoved: (position, total) =>
      `Step ${position} removed. ${total} ${total === 1 ? 'step' : 'steps'} remain.`,
    announceCleared: (count) => `${count} later ${count === 1 ? 'step' : 'steps'} cleared.`,
  },
  addressInput: {
    valid: 'valid',
    invalid: 'invalid',
    hostBits: (network) => `Host bits are set; this describes ${network}.`,
  },
  addressList: {
    row: (position, total) => `Address ${position} of ${total}`,
    add: 'Add address',
    remove: (position, total) => `Remove address ${position} of ${total}`,
    enabled: (position, total) => `Use address ${position} of ${total}`,
    primary: 'Primary',
    makePrimary: (position, total) => `Make address ${position} of ${total} the primary`,
    duplicate: (position) => `Same address as row ${position}.`,
    summary: (bad, total) => `${bad} of ${total} addresses need attention.`,
    duplicateSummary: (count) =>
      count === 1 ? '1 address is repeated.' : `${count} addresses are repeated.`,
    maxReached: (max) => `Limit of ${max} addresses reached.`,
    minReached: (min) => `At least ${min} ${min === 1 ? 'address' : 'addresses'} required.`,
    unknownStatus: 'not probed',
    announceAdded: (total) => `Address added. ${total} addresses.`,
    announceRemoved: (position, remaining) =>
      `Address ${position} removed. ${remaining} ${remaining === 1 ? 'address' : 'addresses'} remain.`,
    announcePasted: (added, invalid) =>
      invalid > 0
        ? `${added} addresses added, ${invalid} need attention.`
        : `${added} addresses added.`,
    announcePrimary: (position) => `Address ${position} is now the primary.`,
  },
  byteSizeInput: {
    unit: 'Unit',
    unresolved: 'not set',
    required: 'Enter a size.',
    notANumber: 'Enter a number.',
    negative: 'A size cannot be negative.',
    integer: 'Must resolve to a whole number of bytes.',
    min: (size) => `Must be at least ${size}.`,
    max: (size) => `Must be at most ${size}.`,
    valid: 'valid',
    invalid: 'invalid',
  },
  credentialField: {
    reveal: 'Show secret',
    hide: 'Hide secret',
    copy: 'Copy secret',
    copied: 'Copied to clipboard',
    copyFailed: 'Could not copy',
    regenerate: 'Generate a new secret',
    strength: 'Strength',
    veryWeak: 'very weak',
    weak: 'weak',
    fair: 'fair',
    strong: 'strong',
    veryStrong: 'very strong',
    unmeasured: 'not measured',
    autoHidden: 'Secret hidden again',
    redacted: 'Hidden. Reveal to edit.',
    bits: (bits) => `~${bits} bits`,
  },
  durationInput: {
    unit: 'Unit',
    unitSeconds: 'sec',
    unitMinutes: 'min',
    unitHours: 'hr',
    unitDays: 'days',
    unresolved: 'not set',
    required: 'Enter a duration.',
    notANumber: 'Enter a number.',
    negative: 'A duration cannot be negative.',
    integer: 'Must resolve to a whole number of milliseconds.',
    min: (ms) => `Must be at least ${ms} ms.`,
    max: (ms) => `Must be at most ${ms} ms.`,
    valid: 'valid',
    invalid: 'invalid',
  },
  portRangeInput: {
    required: 'Enter at least one port.',
    ports: (count, formatted) => (count === 1 ? '1 port' : `${formatted} ports`),
    more: (count) => `(+${count} more)`,
    valid: 'valid',
    invalid: 'invalid',
  },
  priorityList: {
    firstMatch: 'First match wins — evaluated top to bottom.',
    lastMatch: 'Last match wins — evaluated top to bottom, the final match applies.',
    allMatch: 'Every matching entry applies, in order.',
    matched: 'matched',
    evaluated: 'evaluated, no match',
    unreachable: 'never reached',
    unknownMatch: 'not measured',
    hits: (count) => `${count} hits`,
    noHits: 'no hit counter',
    enable: (name) => `Enable ${name}`,
    remove: (name) => `Remove ${name}`,
    add: 'Add entry',
    maxReached: (max) => `Limit of ${max} entries reached.`,
    dirty: 'edited',
    pending: 'not yet applied',
    shadowed: (names) => `Never reached: already matched by ${names}.`,
    shadowSummary: (count) =>
      count === 1 ? '1 entry can never be reached.' : `${count} entries can never be reached.`,
    staleAttribution: 'Match counts are from the previous order and no longer identify these entries.',
    announceRemoved: (name, remaining) =>
      `${name} removed. ${remaining} ${remaining === 1 ? 'entry' : 'entries'} remain.`,
    announceToggled: (name, enabled) => `${name} ${enabled ? 'enabled' : 'disabled'}.`,
    announceAdded: (total) => `Entry added. ${total} entries.`,
    row: (position, total, name) =>
      name ? `${name}, position ${position} of ${total}` : `Entry ${position} of ${total}`,
  },
  protocolPicker: {
    protocol: 'Protocol',
    placeholder: 'Select a protocol…',
    fields: (protocol) => `${protocol} settings`,
    required: '(required)',
    requiredMessage: (field) => `${field} is required.`,
    protocolRequired: 'Select a protocol.',
  },
  rangeList: {
    row: (position, total) => `Range ${position} of ${total}`,
    add: 'Add range',
    remove: (position, total) => `Remove range ${position} of ${total}`,
    inverted: 'This range runs backwards. Write the lower bound first.',
    overlap: (other, intersection) => `Overlaps ${other} at ${intersection}.`,
    emptyRow: 'Enter a range.',
    merge: 'Merge overlapping ranges',
    mergeHint: (count) => (count === 1 ? '1 range can be merged.' : `${count} ranges can be merged.`),
    total: (covered, ranges) => `${covered} covered across ${ranges} ${ranges === 1 ? 'range' : 'ranges'}.`,
    uncounted: 'not counted',
    excluded: (count) =>
      count === 1
        ? '1 entry could not be read and is excluded.'
        : `${count} entries could not be read and are excluded.`,
    summary: (bad, total) => `${bad} of ${total} ranges need attention.`,
    maxReached: (max) => `Limit of ${max} ranges reached.`,
    minReached: (min) => `At least ${min} ${min === 1 ? 'range' : 'ranges'} required.`,
    entryName: (position) => `range ${position}`,
    announceAdded: (total) => `Range added. ${total} ranges.`,
    announceRemoved: (position, remaining) =>
      `Range ${position} removed. ${remaining} ${remaining === 1 ? 'range' : 'ranges'} remain.`,
    announceMerged: (before, after) => `${before} ranges merged into ${after}.`,
    announcePasted: (added) => `${added} ranges added.`,
  },
  topologyGraph: {
    label: 'Network topology',
    roleDescription: 'network topology graph',
    instructions:
      'Interactive topology. Arrow keys move to a connected node. Enter or Space selects the focused node, Escape clears the selection. Hold Shift with an arrow key to move a node. Page Down and Page Up step through every node including unconnected ones. Home jumps to the root node. Plus and minus zoom, and 0 resets the view.',
    roleSelf: 'this node',
    roleReachable: 'reachable',
    roleMedium: 'partially reachable',
    roleOffline: 'offline',
    roleNative: 'native',
    roleNested: 'nested',
    roleDisabled: 'disabled',
    statusOk: 'link healthy',
    statusDegraded: 'link degraded',
    statusDown: 'link down',
    statusUnknown: 'link state not observed',
    connections: (count) => (count === 1 ? '1 connection' : `${count} connections`),
    more: (count) => `and ${count} more`,
    summary: (nodes, links) => `Topology with ${nodes} and ${links}.`,
    nodeCount: (count) => `${count} node${count === 1 ? '' : 's'}`,
    linkCount: (count) => `${count} link${count === 1 ? '' : 's'}`,
    selected: 'selected',
    path: (hop, total) => `hop ${hop} of ${total} on the selected path`,
    transit: 'transit node',
    unobserved: 'not observed',
    throughput: (value) => `throughput ${value}`,
    capacity: (value) => `capacity ${value}`,
    empty: 'No nodes to display',
    zoomIn: 'Zoom in',
    zoomOut: 'Zoom out',
    resetView: 'Reset view',
  },
  topologyLegend: {
    roleSelf: 'This node',
    roleReachable: 'Reachable',
    roleMedium: 'Partially reachable',
    roleOffline: 'Offline',
    roleNative: 'Native',
    roleNested: 'Nested',
    roleDisabled: 'Disabled',
    statusOk: 'Healthy',
    statusDegraded: 'Degraded',
    statusDown: 'Down',
    statusUnknown: 'Not observed',
    trafficActive: 'Carrying traffic',
    trafficIdle: 'Measured, idle',
    trafficUnobserved: 'Throughput not observed',
    nodesHeading: 'Nodes',
    linksHeading: 'Links',
    trafficHeading: 'Traffic',
    label: 'Topology legend',
  },
  hierarchyMap: {
    label: 'Hierarchy map',
    roleDescription: 'hierarchy map',
    instructions:
      'Tab moves through the map in tree order, parents before children. Arrow keys move between the cards of one group, Enter opens the focused card, Escape clears the selection. Plus and minus zoom, 0 fits the map to the view. Drag the background to pan.',
    zoomIn: 'Zoom in',
    zoomOut: 'Zoom out',
    zoomReset: (percent) => `Zoom ${percent}%, reset to 100%`,
    zoomMenu: (percent) => `Zoom ${percent}%, zoom and fit`,
    fit: 'Fit',
    fitLabel: 'Fit the map to the view',
    legend: 'Legend',
    loading: 'Loading map',
    empty: 'Nothing to show yet',
    emptyGroup: 'No items',
    moreItems: (count) => `+${count} more`,
    moreItemsLabel: (count, group) => `Show ${count} more in ${group}`,
    showFewer: 'Show fewer',
    showFewerLabel: (group) => `Show fewer in ${group}`,
    subgroups: (count) => `${count} subgroup${count === 1 ? '' : 's'}`,
    collapse: (count, group) => `Collapse ${count} subgroup${count === 1 ? '' : 's'} of ${group}`,
    collapsedSummary: (groups, items) =>
      `${groups} group${groups === 1 ? '' : 's'} · ${items} item${items === 1 ? '' : 's'}`,
    expand: (summary, group) => `Expand ${group}: ${summary}`,
    boundary: 'Boundary',
    handoff: 'Handed off',
    statusOk: 'healthy',
    statusDegraded: 'degraded',
    statusBroken: 'broken',
    statusUnknown: 'not observed',
    segment: (from, to, status) => `${from} to ${to}, ${status}`,
  },
};
