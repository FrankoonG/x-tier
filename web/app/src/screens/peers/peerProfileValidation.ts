import type { PeerConfig, XrayProfile } from '../../api/types';
import { translate } from '../../i18n/core.ts';
import type { Translate } from '../rules/ruleDraft.ts';

const english: Translate = (key, vars) => translate('en', key, vars);

export type PeerProfileErrors = Partial<Record<'xray_profile_id', string>>;

function credentialGroupID(profile: XrayProfile): string {
  return profile.credential_group_id?.trim() || `profile:${profile.id}`;
}

export function peerCredentialGroupOwners(
  peers: PeerConfig[],
  profiles: XrayProfile[] | null,
  excludedPeerName?: string,
): Map<string, string> {
  const owners = new Map<string, string>();
  if (profiles === null) return owners;
  const profilesByID = new Map(profiles.map((profile) => [profile.id, profile]));
  for (const peer of peers) {
    if (!peer.enabled || peer.name === excludedPeerName || !peer.xray_profile_id) continue;
    const profile = profilesByID.get(peer.xray_profile_id);
    if (!profile || profile.kind !== 'vless') continue;
    owners.set(credentialGroupID(profile), peer.display_name || peer.name);
  }
  return owners;
}

export function peerProfileOwner(
  profileID: string,
  profiles: XrayProfile[] | null,
  owners: ReadonlyMap<string, string>,
): string | undefined {
  const profile = profiles?.find((candidate) => candidate.id === profileID.trim());
  return profile ? owners.get(credentialGroupID(profile)) : undefined;
}

export function peerProfileErrors(
  profileID: string,
  profiles: XrayProfile[] | null,
  required: boolean,
  t: Translate = english,
): PeerProfileErrors {
  const selectedID = profileID.trim();
  if (!selectedID) {
    return required ? { xray_profile_id: t('peers.err.profileRequired') } : {};
  }
  if (profiles === null) {
    return { xray_profile_id: t('peers.err.profilesNotRead') };
  }

  const selected = profiles.find((profile) => profile.id === selectedID);
  if (!selected) {
    return { xray_profile_id: t('peers.err.profileUndefined', { id: selectedID }) };
  }
  if (selected.kind !== 'vless') {
    return {
      xray_profile_id: t('peers.err.profileNotVless', { id: selectedID, kind: selected.kind }),
    };
  }
  return {};
}
