package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/xraynative"
)

func localInboundProtocols(g globals, out io.Writer) error {
	return writeOutput(g, out, map[string]any{"ok": true, "protocols": xraynative.Protocols()})
}

func localInboundByID(g globals, args []string, out io.Writer) error {
	invalid := func(code string) error {
		return commandError{code, errors.New("check the inbound operation and fields")}
	}
	if len(args) < 2 || !configstore.ValidInboundID(args[1]) {
		return invalid("config.inbound_id_invalid")
	}
	action, id := args[0], args[1]
	if action == "remove" {
		if len(args) != 2 {
			return invalid("cli.unknown_argument")
		}
		return mutate(g, out, func(cfg *configstore.Config) (any, error) {
			_, index, ok := configstore.FindInbound(cfg.Inbounds, id)
			if !ok {
				return nil, invalid("config.inbound_unknown")
			}
			cfg.Inbounds = append(cfg.Inbounds[:index:index], cfg.Inbounds[index+1:]...)
			return map[string]any{"removed": id}, nil
		})
	}
	flags := flag.NewFlagSet("inbound "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	name := flags.String("name", "", "")
	protocol := flags.String("protocol", "", "")
	purpose := flags.String("purpose", "", "")
	listen := flags.String("listen", "", "")
	managed := flags.Bool("managed-users", false, "")
	certificate := flags.String("certificate", "", "")
	nativeFile := flags.String("native-file", "", "")
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 {
		return invalid("cli.unknown_argument")
	}
	visited := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	var native *configstore.NativeInbound
	if visited["native-file"] {
		payload, err := configstore.ReadProtectedFile(*nativeFile, 768<<10)
		if err != nil {
			return invalid("config.inbound_native_file_invalid")
		}
		defer clear(payload)
		if err := configstore.ValidateInboundJSON(payload); err != nil {
			return invalid("config.inbound_native_invalid")
		}
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		native = &configstore.NativeInbound{}
		if decoder.Decode(native) != nil || decoder.Decode(new(any)) != io.EOF {
			return invalid("config.inbound_native_invalid")
		}
	}
	// Node and both inbounds get their own server material (11 §8.2):
	// REALITY key and short ID, or a TLS certificate stored before the
	// configuration commits.
	generated := &configstore.GeneratedCertificates{}
	g.generated = generated
	return mutate(g, out, func(cfg *configstore.Config) (any, error) {
		generated.Reset()
		in, index, exists := configstore.FindInbound(cfg.Inbounds, id)
		if action == "add" {
			if exists {
				return nil, invalid("config.inbound_duplicate")
			}
			in = configstore.InboundConfig{ID: id, Name: *name, Protocol: *protocol, Purpose: *purpose, Listen: *listen, CertificateID: *certificate, Native: native, Enabled: true}
			in.ManagedUsers = *managed
			var err error
			if in, err = configstore.ProvisionNodeServerMaterial(in, nil, generated); err != nil {
				return nil, err
			}
			cfg.Inbounds = append(cfg.Inbounds, in)
		} else {
			if !exists {
				return nil, invalid("config.inbound_unknown")
			}
			if visited["managed-users"] {
				in.ManagedUsers = *managed
			}
			patch := configstore.InboundPatch{Native: native}
			if visited["name"] {
				patch.Name = name
			}
			if visited["protocol"] {
				patch.Protocol = protocol
			}
			if visited["purpose"] {
				patch.Purpose = purpose
			}
			if visited["listen"] {
				patch.Listen = listen
			}
			if visited["certificate"] {
				patch.CertificateID = certificate
			}
			previous := in
			var err error
			in, err = configstore.PatchInbound(in, patch)
			if err != nil {
				return nil, err
			}
			if in, err = configstore.ProvisionNodeServerMaterial(in, &previous, generated); err != nil {
				return nil, err
			}
			cfg.Inbounds[index] = in
		}
		return map[string]any{"inbound": configstore.PublicInboundView(in)}, nil
	})
}
