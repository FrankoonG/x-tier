/* Geodata bindings: named geoip/geosite files that rule targets may reference. */
import { domainMutation, readDomain, type DomainMutation } from './control';

const ROUTES = {
  geodata: '/v1/domain/geodata',
} as const;

export interface GeodataReference {
  rule_id: string;
  enabled: boolean;
  target: string;
}

export interface GeodataBinding {
  name: string;
  /** Content digest the name is bound to. */
  digest: string;
  /** The exact bound content is in the protected inventory. */
  available: boolean;
  /** Known only when available. */
  kind?: string;
  bytes?: number;
  entries?: number;
  /** Every rule target reading this name, enabled or not. */
  references: GeodataReference[];
}

export interface GeodataBlob {
  digest: string;
  kind: string;
  bytes: number;
  entries: number;
  bound_names: string[];
}

export interface GeodataLimits {
  max_bindings: number;
  max_blobs: number;
  max_blob_bytes: number;
  max_total_bytes: number;
}

export interface GeodataResponse {
  ok: true;
  revision: number;
  /** False when the protected inventory could not be opened. */
  inventory_available: boolean;
  bindings: GeodataBinding[];
  blobs: GeodataBlob[];
  limits: GeodataLimits;
}

export function getGeodata(): Promise<GeodataResponse> {
  return readDomain<GeodataResponse>(ROUTES.geodata).then((read) => ({
    ...read,
    bindings: (read.bindings ?? []).map((binding) => ({ ...binding, references: binding.references ?? [] })),
    blobs: (read.blobs ?? []).map((blob) => ({ ...blob, bound_names: blob.bound_names ?? [] })),
  }));
}

export const geodataMutations = {
  /** Removes the name binding. The content stays in the inventory. */
  unbind(name: string): DomainMutation {
    return domainMutation(ROUTES.geodata, 'DELETE', { name });
  },
};
