// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"time"
)

// LogoutRequest is a logout request which is ready to be made.
//
// The URL and the FormFields may have an ID Token and a 'state', so this is redacted when it is formatted or is itself the
// value which is logged. A struct, slice or map which has one must not be logged with a JSON handler.
type LogoutRequest struct {
	// URL is the URL to redirect the browser of the end user to.
	URL string

	// FormAction and FormFields are the same request as a form, for a page which posts it instead of the redirect: its
	// 'action', and the name and value of each hidden field. The page must escape them for HTML, as html/template does.
	FormAction string
	FormFields url.Values

	// State is what the caller must store to check the return of the browser. It is nil without a redirect URI, see
	// [WithPostLogoutRedirect], as the browser does not return then.
	State *LogoutState
}

// Format implements [fmt.Formatter], writing the output of [LogoutRequest.String] for every verb.
func (r LogoutRequest) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, r.String())
}

// LogValue implements [slog.LogValuer] with the output of [LogoutRequest.String].
func (r LogoutRequest) LogValue() slog.Value {
	return slog.StringValue(r.String())
}

// String implements [fmt.Stringer]. The URL is without its query, so that it is safe to log.
func (r LogoutRequest) String() string {
	state := noValue
	if r.State != nil {
		state = r.State.String()
	}

	return "LogoutRequest{url: " + SanitizeServerText(redactURL(r.URL)) + ", state: " + state + "}"
}

// GoString implements [fmt.GoStringer] with the output of [LogoutRequest.String].
func (r LogoutRequest) GoString() string {
	return r.String()
}

// LogoutState is what must be known about a logout request to check the return of the browser. The caller stores it after
// [Client.EndSession] and gives it to [Client.EndSessionCallback], which may be in another process, so its JSON form is
// stable. The application has ended its own session by then, so it needs a place of its own, such as a short-lived
// cookie.
//
// Warning: a LogoutState marshals its state to JSON, so that it can be stored. It is redacted when it is formatted or is
// itself the value which is logged, but a struct, slice or map which has one must not be logged with a JSON handler.
type LogoutState struct {
	// Version is the version of this format, which is 1. A state with another is refused.
	Version int `json:"version"`

	// Issuer is the issuer identifier of the authorization server which the request was made to.
	Issuer string `json:"issuer"`

	// ClientID is the identifier of the client which made the request.
	ClientID string `json:"client_id"`

	// State is the value of the 'state' parameter.
	State string `json:"state"`

	// ExpiresAt is when the return is no longer accepted.
	ExpiresAt time.Time `json:"expires_at"`
}

// Format implements [fmt.Formatter], writing the output of [LogoutState.String] for every verb, so that no verb prints
// the state.
func (s LogoutState) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, s.String())
}

// LogValue implements [slog.LogValuer] with the output of [LogoutState.String]. A JSON handler would otherwise write
// every field.
func (s LogoutState) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// String implements [fmt.Stringer]. It has only the issuer, client ID and expiry, so that it is safe to log.
func (s LogoutState) String() string {
	return "LogoutState{issuer: " + SanitizeServerText(s.Issuer) + ", client_id: " + SanitizeServerText(s.ClientID) +
		", expires_at: " + s.ExpiresAt.Format(time.RFC3339) + "}"
}

// GoString implements [fmt.GoStringer] with the output of [LogoutState.String].
func (s LogoutState) GoString() string {
	return s.String()
}

// EndSessionOption changes one logout request of [Client.EndSession]. For one parameter the last option wins.
type EndSessionOption interface {
	applyEndSession(o *endSessionOptions) error
}

type endSessionOption func(*endSessionOptions) error

func (f endSessionOption) applyEndSession(o *endSessionOptions) error {
	return f(o)
}

type endSessionOptions struct {
	idTokenHint string
	redirectURI string

	parameters map[string]string
}

// WithPostLogoutRedirect asks the server to send the browser to this URI after the logout, with the
// 'post_logout_redirect_uri' parameter. It must be absolute, have no fragment and be registered with the server. For
// a client with [NoClientSecret] it must not use the 'http' scheme, except with a loopback host, unless
// [Config.AllowInsecureRedirectURI] is set. It also sends a 'state' parameter, and LogoutRequest.State is then what checks the return, see [Client.EndSessionCallback].
func WithPostLogoutRedirect(uri string) EndSessionOption {
	return endSessionOption(func(o *endSessionOptions) error {
		if !isAbsoluteURI(uri) {
			return fmt.Errorf("%w: the post logout redirect uri must be an absolute uri without a fragment", ErrOptionInvalid)
		}

		o.redirectURI = uri

		return nil
	})
}

// EndSession returns the request which logs the end user out at the server, OpenID Connect RP-Initiated Logout 1.0. The
// caller ends the session of the application first, whatever happens next, and then redirects the browser to the URL of
// the result. With [WithPostLogoutRedirect] it also stores the State of the result for the return of the browser.
//
// The URL is the 'end_session_endpoint' of the metadata with its query kept, except for the parameters which are sent
// here. It always has 'client_id'. An endpoint which is not known is [ErrEndpointMissing], and a discovered one which is
// not secure is [ErrURLInsecure], which does not stop a login.
//
// A server also accepts the parameters in a form which is posted, which keeps the hint out of the URL and has no limit on
// its length. LogoutRequest.FormAction and LogoutRequest.FormFields are what a page needs for one. A browser does not send a cookie with 'SameSite=Lax' with a form which another site posts, so the
// server may then not find its session.
func (c *Client) EndSession(ctx context.Context, opts ...EndSessionOption) (*LogoutRequest, error) {
	options := &endSessionOptions{parameters: map[string]string{}}

	for _, opt := range opts {
		if err := opt.applyEndSession(options); err != nil {
			return nil, err
		}
	}

	// OpenID Connect RP-Initiated Logout 1.0 Section 2: only a confidential client may use an 'http' URI for the return.
	if slices.Contains(c.config.Auth.Methods(), methodNone) && !c.config.AllowInsecureRedirectURI && !isProtectedRedirect(options.redirectURI) {
		return nil, fmt.Errorf("%w: the post logout redirect uri of a public client must not use the http scheme, except with a loopback host, without Config.AllowInsecureRedirectURI",
			ErrOptionInvalid)
	}

	resolved, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}

	value := resolved.endpoint(EndpointEndSession)
	// OpenID Connect RP-Initiated Logout 1.0 Section 2.1: the end session endpoint must use the https scheme.
	if err = c.checkEndpoint(EndpointEndSession, value); err != nil {
		return nil, err
	}

	endpoint, query, err := parseEndpoint(EndpointEndSession, value)
	if err != nil {
		return nil, err
	}

	var state *LogoutState

	parameters := maps.Clone(options.parameters)
	// OpenID Connect RP-Initiated Logout 1.0 Section 2: the client is named, also for a request without a hint.
	parameters[paramClientID] = c.config.ClientID
	// ASVS v5.0.0-10.6.2: the server can validate the logout by the hint.
	// OpenID Connect RP-Initiated Logout 1.0 Section 2: the ID Token which was given is sent as the recommended hint.
	parameters[paramIDTokenHint] = options.idTokenHint

	if options.redirectURI != "" {
		if state, err = c.newLogoutState(); err != nil {
			return nil, err
		}

		parameters[paramPostLogoutRedirectURI] = options.redirectURI
		// OpenID Connect RP-Initiated Logout 1.0 Section 2: a 'state' ties the return of the browser to this request.
		parameters[paramState] = state.State
	}

	fields := url.Values{}
	addParameters(fields, parameters)

	// The action keeps the other parameters of the endpoint, which the server may read from the query only.
	maps.DeleteFunc(query, func(name string, _ []string) bool { return fields.Has(name) })

	action := *endpoint
	action.RawQuery = query.Encode()

	// OpenID Connect RP-Initiated Logout 1.0 Section 2.1: the query which the endpoint has of its own is kept.
	maps.Copy(query, fields)
	endpoint.RawQuery = query.Encode()

	// OpenID Connect RP-Initiated Logout 1.0 Section 2: the request can be sent with a GET, by the URL, or with a POST,
	// by the form.
	return &LogoutRequest{URL: endpoint.String(), FormAction: action.String(), FormFields: fields, State: state}, nil
}

func (c *Client) newLogoutState() (*LogoutState, error) {
	value, err := c.randomValue()
	if err != nil {
		return nil, err
	}

	return &LogoutState{
		Version:  logoutStateVersion,
		Issuer:   c.config.Issuer,
		ClientID: c.config.ClientID,
		State:    value,
		// The time is made UTC, which also removes the monotonic reading, so that a stored one is equal to the original.
		ExpiresAt: c.config.Clock().UTC().Add(c.config.StateLifetime),
	}, nil
}

// EndSessionCallbackOption changes one call of [Client.EndSessionCallback]. There are none yet.
type EndSessionCallbackOption func(*endSessionCallbackOptions) error

type endSessionCallbackOptions struct{}

// EndSessionCallback checks the parameters with which the browser returned to the redirect URI of a logout. The state is
// that of the request. Parameters other than 'state' are ignored.
//
// These checks are made in order: the state is complete and is that of this client and issuer, else [ErrStateInvalid];
// it has not expired, else [ErrStateExpired]; there is no more than one 'state' parameter, else [ErrParameterRepeated];
// and it is that of the state, else [ErrStateMismatch].
//
// A success proves that the browser came back from the request of the state. It does not prove that the server ended its
// session, and an error does not mean that anyone is still logged in to the application. So the page is the same after
// an error, and an application which does nothing with the answer need not call this.
func (c *Client) EndSessionCallback(state LogoutState, parameters url.Values, opts ...EndSessionCallbackOption) error {
	options := &endSessionCallbackOptions{}

	for _, opt := range opts {
		if err := opt(options); err != nil {
			return err
		}
	}

	if err := c.checkLogoutState(state); err != nil {
		return err
	}

	if len(parameters[paramState]) > 1 {
		return fmt.Errorf("%w: %s", ErrParameterRepeated, paramState)
	}

	// OpenID Connect RP-Initiated Logout 1.0 Section 2: the server returns the 'state' of the request, so any other
	// value is refused.
	if subtle.ConstantTimeCompare([]byte(parameters.Get(paramState)), []byte(state.State)) != 1 {
		return ErrStateMismatch
	}

	return nil
}

func (c *Client) checkLogoutState(state LogoutState) error {
	var reason string

	switch {
	case state.Version != logoutStateVersion:
		reason = reasonVersion
	case state.Issuer != c.config.Issuer:
		reason = reasonIssuer
	case state.ClientID != c.config.ClientID:
		reason = reasonClient
	case state.State == "":
		// A response without a state would otherwise match it.
		reason = reasonValue
	case state.ExpiresAt.IsZero():
		reason = reasonTime
	case !c.config.Clock().Before(state.ExpiresAt):
		return ErrStateExpired
	default:
		return nil
	}

	return fmt.Errorf("%w: %s", ErrStateInvalid, reason)
}
