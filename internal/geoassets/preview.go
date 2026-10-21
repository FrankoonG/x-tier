package geoassets

import "context"

// Preview performs the same parsing, content identity, existing-inventory and
// capacity checks as Stage without publishing anything. Changed reports whether
// Stage would add a blob. It does not describe a persisted mutation.
//
// The returned provider freezes mapping with name replaced by the candidate's
// exact digest. Only a newly staged candidate is held in private memory; other
// assets still read and verify protected storage. Build a draft routing policy
// with this provider to verify real geodata tags, attributes and native matcher
// compatibility, not merely the asset's standalone protobuf syntax.
func (m *Manager) Preview(ctx context.Context, name, kind string, data []byte, mapping map[string]string) (Metadata, *FileProvider, error) {
	metadata, candidate, err := m.prepareStage(ctx, name, kind, data)
	if err != nil {
		return metadata, nil, err
	}
	if len(mapping) > MaxBlobs {
		return metadata, nil, ErrLimit
	}
	next := make(map[string]string, len(mapping)+1)
	for name, digest := range mapping {
		next[name] = digest
	}
	next[name] = metadata.Digest
	provider, err := m.Provider(next)
	if err != nil {
		return metadata, nil, err
	}
	if metadata.Changed {
		provider.preview = map[string]blob{metadata.Digest: candidate.Blobs[metadata.Digest]}
	}
	return metadata, provider, nil
}
