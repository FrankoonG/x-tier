/* The transit setting as a form (13 §5.9, 16 §6.7): serve, port mapping with
 * its port range, and the kernel backend for TCP mappings. Pure, so the local
 * checks are unit-tested; they mirror configstore.validateTransit and
 * forwarding.ValidateKernelSpec, and the daemon still decides. */
import type { KernelSpec, PortRange, TransitSetting } from '../../api/transit.ts';
import type { MessageKey } from '../../i18n/en.ts';

export interface TransitDraft {
  serve: boolean;
  mapping: boolean;
  /** `first-last`, or empty for the system's ephemeral ports. */
  portRange: string;
  kernel: boolean;
  ingress: string;
  egress: string;
  zone: string;
  mark: string;
  egressPorts: string;
}

/** Mapping ports stay out of the privileged range (configstore.minMappingPort). */
export const MIN_MAPPING_PORT = 1024;
const IFACE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/;

const rangeText = (range: PortRange | null | undefined) => range ? (range.first === range.last ? String(range.first) : `${range.first}-${range.last}`) : '';

export function transitDraft(setting: TransitSetting): TransitDraft {
  return {
    serve: setting.serve,
    mapping: setting.port_mapping.enabled,
    portRange: rangeText(setting.port_mapping.port_range),
    kernel: setting.kernel !== null,
    ingress: setting.kernel?.ingress_interface ?? '',
    egress: setting.kernel?.egress_interface ?? '',
    zone: setting.kernel ? String(setting.kernel.conntrack_zone) : '',
    mark: setting.kernel ? String(setting.kernel.flow_mark) : '',
    egressPorts: rangeText(setting.kernel?.egress_ports),
  };
}

/** One port range written `first-last` or one port; null when it is not one. */
export function parseRange(text: string): PortRange | null {
  const match = /^\s*(\d{1,5})\s*(?:[-–]\s*(\d{1,5}))?\s*$/.exec(text);
  if (!match) return null;
  const first = Number(match[1]);
  const last = match[2] === undefined ? first : Number(match[2]);
  if (first < 1 || last > 65535 || last < first) return null;
  return { first, last };
}

/** A field's problem, as a dictionary key. */
export type TransitIssue = { field: keyof TransitDraft; key: MessageKey };

/** Every problem the form can see on its own. */
export function transitIssues(draft: TransitDraft): TransitIssue[] {
  const issues: TransitIssue[] = [];
  const range = draft.portRange.trim() ? parseRange(draft.portRange) : null;
  if (draft.portRange.trim() && (!range || range.first < MIN_MAPPING_PORT)) issues.push({ field: 'portRange', key: 'transitSettings.err.range' });
  if (!draft.kernel) return issues;
  if (!IFACE.test(draft.ingress)) issues.push({ field: 'ingress', key: 'transitSettings.err.iface' });
  if (!IFACE.test(draft.egress)) issues.push({ field: 'egress', key: 'transitSettings.err.iface' });
  const zone = Number(draft.zone);
  if (!/^\d+$/.test(draft.zone) || zone < 1 || zone > 65535) issues.push({ field: 'zone', key: 'transitSettings.err.zone' });
  const mark = Number(draft.mark);
  if (!/^\d+$/.test(draft.mark) || mark < 1 || mark > 0xffffffff) issues.push({ field: 'mark', key: 'transitSettings.err.mark' });
  const egress = parseRange(draft.egressPorts);
  if (!egress) issues.push({ field: 'egressPorts', key: 'transitSettings.err.egressPorts' });
  else if (range && range.first <= egress.last && egress.first <= range.last) issues.push({ field: 'egressPorts', key: 'transitSettings.err.overlap' });
  return issues;
}

/** The setting the draft describes; call only when transitIssues is empty. */
export function transitSetting(draft: TransitDraft): TransitSetting {
  const kernel: KernelSpec | null = draft.kernel ? {
    ingress_interface: draft.ingress.trim(), egress_interface: draft.egress.trim(),
    conntrack_zone: Number(draft.zone), flow_mark: Number(draft.mark), egress_ports: parseRange(draft.egressPorts)!,
  } : null;
  return {
    serve: draft.serve,
    port_mapping: { enabled: draft.mapping, port_range: draft.portRange.trim() ? parseRange(draft.portRange) : null },
    kernel,
  };
}

/** Whether the draft differs from the setting it was made from. */
export function transitChanged(draft: TransitDraft, base: TransitSetting): boolean {
  return JSON.stringify(transitDraft(base)) !== JSON.stringify(draft);
}
