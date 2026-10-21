package remotecontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/controlapi"
)

const MaxRequestBytes = 1 << 20
const MaxResponseBytes = controlapi.MaxResponseBytes
const DefaultTimeout = 30 * time.Second

var ErrTransport = errors.New("remotecontrol: SSH stdio exchange failed")
var ErrIndeterminate = errors.New("remotecontrol: remote mutation may have executed; reconcile its request ID")
var ErrClosed = errors.New("remotecontrol: SSH client is closed")
var ErrBusy = errors.New("remotecontrol: SSH client already owns an exchange")
var ErrShutdownIncomplete = errors.New("remotecontrol: SSH process shutdown is incomplete")

func encodeFrame(value any, max int) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > max {
		return nil, ErrProtocol
	}
	return append(raw, '\n'), nil
}
func readFrame(in io.Reader, max int, value any) error {
	raw, err := io.ReadAll(io.LimitReader(in, int64(max)+2))
	if err != nil || len(raw) < 2 || len(raw) > max+1 || raw[len(raw)-1] != '\n' || bytes.Count(raw, []byte{'\n'}) != 1 {
		return ErrProtocol
	}
	raw = raw[:len(raw)-1]
	if err := strictJSON(raw, value); err != nil {
		return err
	}
	return nil
}
func strictJSON(raw []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := 0
	var scan func(int) error
	scan = func(depth int) error {
		nodes++
		if depth > 8 || nodes > 1024 {
			return ErrProtocol
		}
		token, err := decoder.Token()
		if err != nil {
			return ErrProtocol
		}
		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{':
				seen := map[string]bool{}
				for decoder.More() {
					token, err := decoder.Token()
					if err != nil {
						return ErrProtocol
					}
					name, ok := token.(string)
					if !ok || seen[name] {
						return ErrProtocol
					}
					seen[name] = true
					if err := scan(depth + 1); err != nil {
						return err
					}
				}
				if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
					return ErrProtocol
				}
			case '[':
				for decoder.More() {
					if err := scan(depth + 1); err != nil {
						return err
					}
				}
				if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
					return ErrProtocol
				}
			default:
				return ErrProtocol
			}
		}
		return nil
	}
	if len(raw) == 0 || raw[0] != '{' {
		return ErrProtocol
	}
	if err := scan(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrProtocol
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil {
		return ErrProtocol
	}
	// Fixed-field canonical encoders detect missing/null/type-coerced fields,
	// duplicate encodings, invalid Unicode replacement and unsolicited banners.
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, raw) {
		return ErrProtocol
	}
	return nil
}
func ValidateResponse(response controlapi.Response, operation Operation, dryRun bool) error {
	if response.ExitCode < 0 || response.ExitCode > 255 {
		return ErrProtocol
	}
	if response.Applied && response.Outcome != controlapi.MutationOutcomeApplied {
		return ErrProtocol
	}
	switch response.Outcome {
	case "", controlapi.MutationOutcomeApplied, controlapi.MutationOutcomeNotApplied, controlapi.MutationOutcomeIndeterminate:
	default:
		return ErrProtocol
	}
	if operation.Mutation && !dryRun && response.Outcome == "" {
		return ErrProtocol
	}
	if response.Outcome == controlapi.MutationOutcomeIndeterminate && response.ExitCode != controlapi.IndeterminateExitCode {
		return ErrProtocol
	}
	return nil
}
func fixedFailure(operation Operation, request controlapi.Request, err error) controlapi.Response {
	if operation.Mutation && !request.DryRun && (controlapi.CommandMayHaveApplied(err) || errors.Is(err, ErrIndeterminate)) {
		return controlapi.Response{ExitCode: controlapi.IndeterminateExitCode, Outcome: controlapi.MutationOutcomeIndeterminate, Stderr: "remote mutation outcome is unknown; reconcile request ID\n"}
	}
	return controlapi.Response{ExitCode: 1, Outcome: controlapi.MutationOutcomeNotApplied, Stderr: "remote node command failed\n"}
}

// ServeStdio owns exactly one request/response and closes its inherited pipes.
// It never executes CLI argv itself. execute forwards through the target's
// existing authenticated local daemon API after target-local scope validation.
func ServeStdio(parent context.Context, in io.ReadCloser, out io.WriteCloser, allow []string, execute func(context.Context, controlapi.Request) (controlapi.Response, error)) error {
	if parent == nil || in == nil || out == nil || execute == nil || ValidateScopes(allow) != nil {
		return ErrProtocol
	}
	ctx, cancel := context.WithTimeout(parent, DefaultTimeout)
	defer cancel()
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); _ = in.Close(); _ = out.Close() })
	defer func() {
		if stop() {
			close(done)
		}
		<-done
		_ = in.Close()
		_ = out.Close()
	}()
	var request controlapi.Request
	if err := readFrame(in, MaxRequestBytes, &request); err != nil {
		return err
	}
	operation, err := ValidateCommand(request, allow)
	if err != nil {
		return err
	}
	request.OperatorScopes, err = EffectiveScopes(allow, request.OperatorScopes)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	response, err := execute(ctx, request)
	if err != nil {
		response = fixedFailure(operation, request, err)
	}
	if ValidateResponse(response, operation, request.DryRun) != nil {
		return ErrProtocol
	}
	frame, err := encodeFrame(response, MaxResponseBytes)
	if err != nil {
		return err
	}
	for len(frame) > 0 {
		n, err := out.Write(frame)
		if err != nil {
			return ErrTransport
		}
		if n <= 0 {
			return ErrTransport
		}
		frame = frame[n:]
	}
	return nil
}

type boundedWriter struct {
	mu       sync.Mutex
	buffer   bytes.Buffer
	limit    int
	overflow bool
	cancel   context.CancelFunc
	discard  bool
}

func (w *boundedWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	remaining := w.limit - w.buffer.Len()
	if w.discard {
		remaining = w.limit
	}
	if len(data) > remaining {
		w.overflow = true
		w.cancel()
		return 0, ErrProtocol
	}
	if w.discard {
		w.limit -= len(data)
		return len(data), nil
	}
	return w.buffer.Write(data)
}
