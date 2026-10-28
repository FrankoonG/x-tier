package controlapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/x-tier/internal/statestore"
)

const (
	DefaultAddr = "127.0.0.1:19090"

	CommandPath = "/v1/command"
	HealthPath  = "/v1/health"
	StatusPath  = "/v1/status"

	APIVersion      = 1
	maxRequestBytes = 1 << 20
	// MaxResponseBytes is shared by the authenticated server response buffer
	// and client reader. It includes JSON escaping/envelope overhead, while
	// individual command stdout/stderr retain their own smaller limits.
	MaxResponseBytes  = 4 << 20
	maxChallengeBytes = 16 << 10
)

type DaemonState string

const (
	DaemonStateStarting DaemonState = "starting"
	DaemonStateRunning  DaemonState = "running"
	DaemonStateDegraded DaemonState = "degraded"
	DaemonStateStopping DaemonState = "stopping"
	DaemonStateStopped  DaemonState = "stopped"
)

type RuntimeState string

const (
	RuntimeStateUnavailable RuntimeState = "unavailable"
	RuntimeStateStarting    RuntimeState = "starting"
	RuntimeStateRunning     RuntimeState = "running"
	RuntimeStateStopping    RuntimeState = "stopping"
	RuntimeStateStopped     RuntimeState = "stopped"
	RuntimeStateFailed      RuntimeState = "failed"
)

// RuntimeStatus describes observed runtime state. InstanceID is omitted until
// a runtime provider supplies an ID from a live instance.
type RuntimeStatus struct {
	State            RuntimeState `json:"state"`
	InstanceID       string       `json:"instance_id,omitempty"`
	InstanceIDSource string       `json:"instance_id_source,omitempty"`
	ActiveClient     int64        `json:"active_client_sessions,omitempty"`
	ActiveAccepted   int64        `json:"active_accepted_sessions,omitempty"`
	ReservedAccepted int64        `json:"reserved_accepted_sessions"`
	PendingCleanup   int64        `json:"pending_cleanup_tasks"`
	AcceptedFlowIDs  int          `json:"accepted_flow_ids,omitempty"`
	TotalClient      uint64       `json:"total_client_sessions,omitempty"`
	TotalAccepted    uint64       `json:"total_accepted_sessions,omitempty"`
	RejectedClient   uint64       `json:"rejected_client_sessions"`
	RejectedAccepted uint64       `json:"rejected_accepted_sessions"`
	LastError        string       `json:"last_error,omitempty"`
	ObservedAt       time.Time    `json:"observed_at,omitempty"`
	StreamFactory    string       `json:"stream_factory,omitempty"`
	StreamCarrier    string       `json:"stream_carrier,omitempty"`
	MobilityMode     string       `json:"mobility_mode,omitempty"`
	EndpointOwned    bool         `json:"endpoint_owned"`
	PacketSupported  bool         `json:"packet_supported"`
	PacketMaxPayload int          `json:"packet_max_payload,omitempty"`

	// PacketsDroppedOversizeUpload and PacketsDroppedOversizeDownload count
	// the datagrams above PacketMaxPayload the runtime dropped whole since
	// it started: a user's toward its destination, a destination's reply
	// (13 §9.6). Counts only; the sessions carried on.
	PacketsDroppedOversizeUpload   uint64 `json:"packets_dropped_oversize_upload,omitempty"`
	PacketsDroppedOversizeDownload uint64 `json:"packets_dropped_oversize_download,omitempty"`
}

type ReconcileState string

const (
	ReconcileStatePending ReconcileState = "pending"
	ReconcileStateApplied ReconcileState = "applied"
	ReconcileStateFailed  ReconcileState = "failed"
)

type ReconcileStatus struct {
	State                  ReconcileState `json:"state"`
	AppliedRevision        int64          `json:"applied_revision"`
	AttemptedRevision      int64          `json:"attempted_revision"`
	ConfigurationPublished bool           `json:"configuration_published"`
	LastError              string         `json:"last_error,omitempty"`
	LastErrorCode          string         `json:"last_error_code,omitempty"`
	ObservedAt             time.Time      `json:"observed_at"`
	ObservationFresh       bool           `json:"observation_fresh"`
	ConsecutiveFailures    int            `json:"consecutive_failures,omitempty"`
	FirstFailureAt         *time.Time     `json:"first_failure_at,omitempty"`
	NextRetryAt            *time.Time     `json:"next_retry_at,omitempty"`
}

type XrayGenerationStatus struct {
	Generation   uint64 `json:"generation"`
	RefCount     int64  `json:"ref_count"`
	Draining     bool   `json:"draining"`
	CleanupError string `json:"cleanup_error,omitempty"`
}

type XrayInboundStatus struct {
	Tag    string `json:"tag"`
	Listen string `json:"listen,omitempty"`
	State  string `json:"state"`
}

type XrayStatus struct {
	State                       RuntimeState           `json:"state"`
	FailStopped                 bool                   `json:"fail_stopped"`
	Current                     *XrayGenerationStatus  `json:"current,omitempty"`
	Draining                    []XrayGenerationStatus `json:"draining"`
	StrictStreamOutbound        bool                   `json:"strict_stream_outbound"`
	StrictPacketOutbound        bool                   `json:"strict_packet_outbound"`
	EgressAuthorizationRevision int64                  `json:"egress_authorization_revision"`
	EgressAuthorizationDigest   string                 `json:"egress_authorization_digest"`
	EgressAuthorizationSources  int                    `json:"egress_authorization_sources"`
	EgressAuthorizationDenials  uint64                 `json:"egress_authorization_denials"`
	// NodeRefusals are the requests the node-inbound bridge refused, by
	// inbound and fixed reason (12 §10.3, 15 §10): what a refusal proof
	// names as the refuser's reason. They name no account, source or target.
	NodeRefusals []NodeRefusal `json:"node_refusals"`
	// NodePrincipals count what node accounts did on this node's inbounds
	// since start, by inbound and principal (12 §9.4, 15 §10): realm,
	// class, grantee and tier, never a node, address or account handle.
	NodePrincipals []NodePrincipalCount `json:"node_principals"`
	// AuthFailures count the connections Xray refused since start because
	// the credential presented matched no account, by protocol (15 §10).
	AuthFailures []XrayAuthFailure   `json:"auth_failures"`
	Inbounds     []XrayInboundStatus `json:"inbounds"`
}

// XrayAuthFailure is one protocol's count of refused credentials.
type XrayAuthFailure struct {
	Protocol string `json:"protocol"`
	Count    uint64 `json:"count"`
}

// NodePrincipalCount is one inbound's counts for one principal: the rendr
// carriers and realm-channel connections admitted, and the requests
// refused after Xray authenticated the account (a service its class may
// not use, an admission limit).
type NodePrincipalCount struct {
	Inbound     string `json:"inbound"`
	Tree        string `json:"tree"`
	Realm       string `json:"realm"`
	Class       string `json:"class"`
	Grantee     string `json:"grantee,omitempty"`
	Tier        string `json:"tier,omitempty"`
	Carriers    uint64 `json:"carriers"`
	Connections uint64 `json:"connections"`
	Refused     uint64 `json:"refused"`
	// Handoffs counts the sessions this node handed off for the account
	// along a via-forward hand-off (13 §8.2).
	Handoffs uint64 `json:"handoffs"`
}

// NodeRefusal counts the requests refused on one inbound for one reason
// (unknown_principal, service_refused, target_refused, ...).
type NodeRefusal struct {
	Inbound string `json:"inbound"`
	Reason  string `json:"reason"`
	Count   uint64 `json:"count"`
}

type StartupRollbackStatus struct {
	ConfiguredRevision int64  `json:"configured_revision"`
	AppliedRevision    int64  `json:"applied_revision"`
	ErrorCode          string `json:"error_code"`
}

type IdempotencyScope string

const IdempotencyScopeProcessMemory IdempotencyScope = "process_memory"

type IdempotencyStatus struct {
	Scope             IdempotencyScope `json:"scope"`
	RestartPersistent bool             `json:"restart_persistent"`
	Provisional       bool             `json:"provisional"`
}

type ControlStatus struct {
	CommandIngress    uint64 `json:"command_ingress"`
	CommandExecutions uint64 `json:"command_executions"`
	DomainIngress     uint64 `json:"domain_ingress"`
	DomainExecutions  uint64 `json:"domain_executions"`
}

type ConfigurationStatus struct {
	SchemaVersion     int  `json:"schema_version"`
	MigratedAtStartup bool `json:"migrated_at_startup"`
	// RetiredStateObjects names state files of removed features that this
	// start moved into the state directory's legacy-v2 folder, unloaded.
	RetiredStateObjects   []string               `json:"retired_state_objects,omitempty"`
	LastKnownGoodRevision int64                  `json:"last_known_good_revision"`
	LastKnownGoodError    string                 `json:"last_known_good_error,omitempty"`
	StartupRollback       *StartupRollbackStatus `json:"startup_rollback,omitempty"`
}

const (
	LastKnownGoodPersistFailed          = "lastgood.persist_failed"
	LastKnownGoodRevisionAheadOfApplied = "lastgood.revision_ahead_of_applied"
)

type DaemonStatus struct {
	VPN           []ServiceStatus     `json:"vpn,omitempty"`
	Forwarding    []ServiceStatus     `json:"forwarding,omitempty"`
	APIVersion    int                 `json:"api_version"`
	BootID        string              `json:"boot_id"`
	State         DaemonState         `json:"state"`
	Revision      int64               `json:"revision"`
	Reconcile     ReconcileStatus     `json:"reconcile"`
	ConfigPath    string              `json:"config_path"`
	ControlAddr   string              `json:"control_addr"`
	WebAddr       string              `json:"web_addr,omitempty"`
	StartedAt     time.Time           `json:"started_at"`
	Idempotency   IdempotencyStatus   `json:"idempotency"`
	Control       ControlStatus       `json:"control"`
	Configuration ConfigurationStatus `json:"configuration"`
	Rendr         RuntimeStatus       `json:"rendr"`
	Xray          XrayStatus          `json:"xray"`
}

type ServiceStatus struct {
	ID       string `json:"id"`
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Failure  string `json:"failure,omitempty"`
	Sessions int    `json:"sessions"`
	// Backend and Attempts are a forwarding lease's: the backend it runs
	// on and every backend tried for it, in order.
	Backend  string           `json:"backend,omitempty"`
	Attempts []BackendAttempt `json:"attempts,omitempty"`
}

// BackendAttempt is one backend tried for a forwarding lease: Reason says
// why it was not used (kernel_egress_ports_ephemeral,
// kernel_egress_port_in_use, kernel_reservation_held, ...); Selected marks
// the backend the lease runs on. It names no address and no secret.
type BackendAttempt struct {
	Backend  string `json:"backend"`
	Reason   string `json:"reason,omitempty"`
	Selected bool   `json:"selected,omitempty"`
}

type StatusProvider interface {
	Status(context.Context) (DaemonStatus, error)
}

type StatusProviderFunc func(context.Context) (DaemonStatus, error)

func (f StatusProviderFunc) Status(ctx context.Context) (DaemonStatus, error) {
	return f(ctx)
}

type Request struct {
	Args           []string `json:"args"`
	JSON           bool     `json:"json"`
	DryRun         bool     `json:"dry_run"`
	Revision       int64    `json:"revision"`
	RequestID      string   `json:"request_id,omitempty"`
	OperatorScopes []string `json:"operator_scopes,omitempty"`
}

type MutationOutcome string

const (
	MutationOutcomeApplied       MutationOutcome = "applied"
	MutationOutcomeNotApplied    MutationOutcome = "not_applied"
	MutationOutcomeIndeterminate MutationOutcome = "indeterminate"
	IndeterminateExitCode                        = 3
)

type Response struct {
	ExitCode int             `json:"exit_code"`
	Stdout   string          `json:"stdout,omitempty"`
	Stderr   string          `json:"stderr,omitempty"`
	Applied  bool            `json:"applied"`
	Outcome  MutationOutcome `json:"outcome,omitempty"`
}

type requestDeliveryError struct {
	err error
}

func (e requestDeliveryError) Error() string { return e.err.Error() }
func (e requestDeliveryError) Unwrap() error { return e.err }

// CommandMayHaveApplied reports whether a command exchange failed after the
// authenticated request may have reached the daemon. Absence of this marker
// means the request was rejected or failed before delivery.
func CommandMayHaveApplied(err error) bool {
	var delivered requestDeliveryError
	return errors.As(err, &delivered)
}

func URL(addr string) string {
	if addr == "" {
		addr = DefaultAddr
	}
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return strings.TrimRight(addr, "/")
	}
	return "http://" + addr
}

func Execute(addr, tokenPath string, req Request) (Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), MutationClientBudget)
	defer cancel()
	return ExecuteContext(ctx, addr, tokenPath, req)
}

func ExecuteContext(ctx context.Context, addr, tokenPath string, req Request) (Response, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	status, body, err := AuthenticatedRequestContext(ctx, addr, tokenPath, http.MethodPost, CommandPath, b)
	if err != nil {
		return Response{}, err
	}
	return decodeCommandResponse(status, body)
}

func ExecuteToken(addr, token string, req Request) (Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), MutationClientBudget)
	defer cancel()
	return ExecuteTokenContext(ctx, addr, token, req)
}

func ExecuteTokenContext(ctx context.Context, addr, token string, req Request) (Response, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	status, body, err := AuthenticatedRequestTokenContext(ctx, addr, token, http.MethodPost, CommandPath, b)
	if err != nil {
		return Response{}, err
	}
	return decodeCommandResponse(status, body)
}

func decodeCommandResponse(status int, body []byte) (Response, error) {
	if status != http.StatusOK {
		err := fmt.Errorf("control.http_status: %d %s", status, strings.TrimSpace(string(body)))
		if commandHTTPStatusMayHaveExecuted(status) {
			return Response{}, requestDeliveryError{err: err}
		}
		return Response{}, err
	}
	var out Response
	if err := decodeStrictResponse(body, &out); err != nil {
		return Response{}, requestDeliveryError{err: err}
	}
	return out, nil
}

func commandHTTPStatusMayHaveExecuted(status int) bool {
	switch status {
	case http.StatusBadRequest,
		http.StatusUnauthorized,
		http.StatusMethodNotAllowed,
		http.StatusConflict,
		http.StatusRequestEntityTooLarge,
		http.StatusServiceUnavailable:
		return false
	default:
		return true
	}
}

func GetStatus(addr, tokenPath string) (DaemonStatus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), ReadRequestBudget)
	defer cancel()
	return GetStatusContext(ctx, addr, tokenPath)
}

func GetStatusContext(ctx context.Context, addr, tokenPath string) (DaemonStatus, error) {
	statusCode, body, err := AuthenticatedRequestContext(ctx, addr, tokenPath, http.MethodGet, StatusPath, nil)
	if err != nil {
		return DaemonStatus{}, err
	}
	return decodeDaemonStatus(statusCode, body)
}

func GetStatusToken(addr, token string) (DaemonStatus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), ReadRequestBudget)
	defer cancel()
	return GetStatusTokenContext(ctx, addr, token)
}

func GetStatusTokenContext(ctx context.Context, addr, token string) (DaemonStatus, error) {
	statusCode, body, err := AuthenticatedRequestTokenContext(ctx, addr, token, http.MethodGet, StatusPath, nil)
	if err != nil {
		return DaemonStatus{}, err
	}
	return decodeDaemonStatus(statusCode, body)
}

func decodeDaemonStatus(statusCode int, body []byte) (DaemonStatus, error) {
	if statusCode != http.StatusOK {
		return DaemonStatus{}, fmt.Errorf("control.http_status: %d %s", statusCode, strings.TrimSpace(string(body)))
	}
	var status DaemonStatus
	if err := decodeStrictJSON(body, &status); err != nil {
		return DaemonStatus{}, fmt.Errorf("control.status_invalid: %w", err)
	}
	return status, nil
}

// AuthenticatedRequestContext performs the complete challenge/request/response
// exchange. It is also the supported helper for callers that need a raw status
// and body while retaining all transport authentication checks.
func AuthenticatedRequestContext(ctx context.Context, addr, tokenPath, method, path string, body []byte) (int, []byte, error) {
	if _, err := authenticatedRequestEndpoint(ctx, addr, path, body); err != nil {
		return 0, nil, err
	}
	token, err := ReadToken(tokenPath)
	if err != nil {
		return 0, nil, fmt.Errorf("control.token_unavailable: %w", err)
	}
	return AuthenticatedRequestTokenContext(ctx, addr, token, method, path, body)
}

func AuthenticatedRequestTokenContext(ctx context.Context, addr, token, method, path string, body []byte) (int, []byte, error) {
	return authenticatedRequest(ctx, addr, token, method, path, "", body)
}

func authenticatedRequest(ctx context.Context, addr, token, method, path, target string, body []byte) (int, []byte, error) {
	endpoint, err := authenticatedRequestEndpoint(ctx, addr, path, body)
	if err != nil {
		return 0, nil, err
	}
	if err := validateToken(token); err != nil {
		return 0, nil, fmt.Errorf("control.token_unavailable: %w", err)
	}
	requestBody := append([]byte(nil), body...)
	client := localHTTPClient()
	defer client.CloseIdleConnections()
	challenge, err := fetchChallenge(ctx, client, endpoint, token)
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint+path, bytes.NewReader(requestBody))
	if err != nil {
		return 0, nil, err
	}
	if len(requestBody) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	if target != "" {
		request.Header.Set(TargetNodeHeader, target)
	}
	if err := AuthenticateRequest(request, token, challenge, requestBody); err != nil {
		return 0, nil, err
	}
	response, err := doTrackedAuthenticatedRequest(client, request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	responseBody, err := readBoundedResponse(response.Body)
	if err != nil {
		return 0, nil, requestDeliveryError{err: err}
	}
	if !VerifyResponseAuthentication(response.Header, token, request, requestBody, response.StatusCode, responseBody) {
		return 0, nil, requestDeliveryError{err: fmt.Errorf("control.response_auth_invalid")}
	}
	return response.StatusCode, responseBody, nil
}

func authenticatedRequestEndpoint(ctx context.Context, addr, path string, body []byte) (string, error) {
	if ctx == nil {
		return "", fmt.Errorf("control.context_nil")
	}
	endpoint, err := localControlURL(addr)
	if err != nil {
		return "", err
	}
	if path == "" || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") {
		return "", fmt.Errorf("control.path_invalid")
	}
	if len(body) > maxRequestBytes {
		return "", fmt.Errorf("control.request_too_large")
	}
	return endpoint, nil
}

func doTrackedAuthenticatedRequest(client *http.Client, request *http.Request) (*http.Response, error) {
	var requestWriteStarted atomic.Bool
	trace := &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) {
			// net/http may report this before its buffered writer flushes. That is
			// still a "may have arrived" boundary: a write error can be partial,
			// so treating it as definitely not applied would be unsafe.
			requestWriteStarted.Store(true)
		},
	}
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), trace))
	response, err := client.Do(request)
	if err == nil {
		return response, nil
	}
	unavailable := fmt.Errorf("control.unavailable: %w", err)
	if requestWriteStarted.Load() {
		return nil, requestDeliveryError{err: unavailable}
	}
	return nil, unavailable
}

func decodeStrictResponse(body []byte, response *Response) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return err
	}
	if _, ok := fields["exit_code"]; !ok {
		return fmt.Errorf("control.response_exit_code_missing")
	}
	if err := decodeStrictJSON(body, response); err != nil {
		return err
	}
	switch response.Outcome {
	case "":
		if response.Applied {
			return fmt.Errorf("control.response_outcome_missing")
		}
	case MutationOutcomeApplied:
		if !response.Applied {
			return fmt.Errorf("control.response_applied_invalid")
		}
		if response.ExitCode != 0 {
			return fmt.Errorf("control.response_exit_code_invalid")
		}
	case MutationOutcomeNotApplied:
		if response.Applied {
			return fmt.Errorf("control.response_applied_invalid")
		}
		if response.ExitCode == 0 {
			return fmt.Errorf("control.response_exit_code_invalid")
		}
	case MutationOutcomeIndeterminate:
		if response.Applied {
			return fmt.Errorf("control.response_applied_invalid")
		}
		if response.ExitCode != IndeterminateExitCode {
			return fmt.Errorf("control.response_exit_code_invalid")
		}
	default:
		return fmt.Errorf("control.response_outcome_invalid")
	}
	return nil
}

func decodeStrictJSON(body []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	return requireJSONEOF(decoder)
}

func fetchChallenge(ctx context.Context, client *http.Client, endpoint, token string) (Challenge, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+ChallengePath, nil)
	if err != nil {
		return Challenge{}, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return Challenge{}, fmt.Errorf("control.unavailable: %w", err)
	}
	defer response.Body.Close()
	body, err := readBounded(response.Body, maxChallengeBytes, "control.challenge_response_too_large")
	if err != nil {
		return Challenge{}, err
	}
	if response.StatusCode != http.StatusOK {
		return Challenge{}, fmt.Errorf("control.challenge_http_status: %d", response.StatusCode)
	}
	var challenge Challenge
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&challenge); err != nil {
		return Challenge{}, fmt.Errorf("control.challenge_invalid: %w", err)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return Challenge{}, fmt.Errorf("control.challenge_invalid: %w", err)
	}
	if !VerifyChallenge(token, challenge, time.Now()) {
		return Challenge{}, fmt.Errorf("control.challenge_auth_invalid")
	}
	return challenge, nil
}

func localControlURL(addr string) (string, error) {
	endpoint := URL(addr)
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "http" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("control.addr_invalid: %s", addr)
	}
	host := parsed.Hostname()
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("control.non_loopback_forbidden: %s", addr)
	}
	if parsed.Port() == "" {
		return "", fmt.Errorf("control.addr_port_required: %s", addr)
	}
	return strings.TrimRight(endpoint, "/"), nil
}

func localHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy:                  nil,
		MaxResponseHeaderBytes: 16 << 10,
		IdleConnTimeout:        30 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("control.addr_invalid: %w", err)
			}
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return nil, fmt.Errorf("control.non_loopback_forbidden: %s", address)
			}
			return (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		},
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("control.redirect_forbidden")
		},
	}
}

func readBoundedResponse(reader io.Reader) ([]byte, error) {
	return readBounded(reader, MaxResponseBytes, "control.response_too_large")
}

func readBounded(reader io.Reader, limit int64, tooLarge string) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%s", tooLarge)
	}
	return body, nil
}

func requireJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON")
		}
		return err
	}
	return nil
}

func TokenPath(configPath string) string {
	return configPath + ".control-token"
}

func NewRequestID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func CreateToken(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("empty token path")
	}
	if token, err := ReadToken(path); err == nil {
		return token, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw[:])
	f, err := createSecretFile(path)
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err := io.WriteString(f, token+"\n"); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	ok = true
	return token, nil
}

func CreateStoreToken(store *statestore.Store, object statestore.Object) (string, error) {
	if store == nil || (object != statestore.ControlToken && object != statestore.WebToken) {
		return "", fmt.Errorf("invalid token store object")
	}
	if token, err := ReadStoreToken(store, object); err == nil {
		return token, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw[:])
	if err := store.CreateExclusive(object, []byte(token+"\n")); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ReadStoreToken(store, object)
		}
		return "", err
	}
	return token, nil
}

func ReadStoreToken(store *statestore.Store, object statestore.Object) (string, error) {
	if store == nil || (object != statestore.ControlToken && object != statestore.WebToken) {
		return "", fmt.Errorf("invalid token store object")
	}
	payload, err := store.Read(object, 256)
	if err != nil {
		return "", err
	}
	return parseToken(payload)
}

func ReadToken(path string) (string, error) {
	b, err := readSecretFile(path)
	if err != nil {
		return "", err
	}
	return parseToken(b)
}

func parseToken(payload []byte) (string, error) {
	token := strings.TrimSpace(string(payload))
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return "", fmt.Errorf("invalid control token")
	}
	return token, nil
}

func validateToken(token string) error {
	if token == "" || strings.TrimSpace(token) != token {
		return fmt.Errorf("invalid control token")
	}
	parsed, err := parseToken([]byte(token))
	if err != nil || parsed != token {
		return fmt.Errorf("invalid control token")
	}
	return nil
}
