package controlserver

import (
	"encoding/json"
	"errors"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/xraynative"
)

func inboundProtocolCatalog() map[string]any {
	return map[string]any{"ok": true, "protocols": xraynative.Protocols()}
}

func nativeInboundInput(input *controlapi.NativeInboundInput) *configstore.NativeInbound {
	if input == nil {
		return nil
	}
	return &configstore.NativeInbound{Settings: append(json.RawMessage(nil), input.Settings...), StreamSettings: append(json.RawMessage(nil), input.StreamSettings...), Sniffing: append(json.RawMessage(nil), input.Sniffing...)}
}

func inboundCreateMutation(request controlapi.InboundCreateRequest) domainMutation {
	return func(cfg *configstore.Config, _ bool, _ *domainMutationEffects) (any, error) {
		if !configstore.ValidInboundID(request.ID) {
			return nil, domainFailure{code: "config.inbound_id_invalid", err: errors.New("a valid inbound ID is required")}
		}
		if _, _, exists := configstore.FindInbound(cfg.NodeInbound, request.ID); exists {
			return nil, domainFailure{code: "config.inbound_duplicate", err: errors.New("the inbound ID already exists")}
		}
		in := configstore.InboundConfig{ID: request.ID, Name: request.Name, Protocol: request.Protocol, Purpose: request.Purpose, Listen: request.Listen, CertificateID: request.CertificateID, ExitPeer: request.ExitPeer, RouteIntentID: request.RouteIntentID, ManagedUsers: request.ManagedUsers, Native: nativeInboundInput(request.Native), Enabled: true}
		cfg.NodeInbound = append(cfg.NodeInbound, in)
		return map[string]any{"inbound": configstore.PublicInboundView(in)}, nil
	}
}

func inboundUpdateMutation(request controlapi.InboundUpdateRequest) domainMutation {
	return func(cfg *configstore.Config, _ bool, _ *domainMutationEffects) (any, error) {
		in, index, exists := configstore.FindInbound(cfg.NodeInbound, request.ID)
		if !exists {
			return nil, domainFailure{code: "config.inbound_unknown", err: errors.New("the inbound does not exist")}
		}
		patch := configstore.InboundPatch{Name: request.Name, Protocol: request.Protocol, Purpose: request.Purpose, Listen: request.Listen, CertificateID: request.CertificateID, ExitPeer: request.ExitPeer, RouteIntentID: request.RouteIntentID, Native: nativeInboundInput(request.Native)}
		in, err := configstore.PatchInbound(in, patch)
		if err != nil {
			return nil, err
		}
		if request.ManagedUsers != nil {
			in.ManagedUsers = *request.ManagedUsers
		}
		cfg.NodeInbound[index] = in
		return map[string]any{"inbound": configstore.PublicInboundView(in)}, nil
	}
}

func inboundRemoveMutation(request controlapi.InboundRemoveRequest) domainMutation {
	return func(cfg *configstore.Config, _ bool, _ *domainMutationEffects) (any, error) {
		_, index, exists := configstore.FindInbound(cfg.NodeInbound, request.ID)
		if !exists {
			return nil, domainFailure{code: "config.inbound_unknown", err: errors.New("the inbound does not exist")}
		}
		cfg.NodeInbound = append(cfg.NodeInbound[:index:index], cfg.NodeInbound[index+1:]...)
		return map[string]any{"removed": request.ID}, nil
	}
}
