// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/jose"
)

// RegistrationConfig is the authorization server which [Register] registers a client with.
type RegistrationConfig struct {
	// Issuer is the issuer identifier of the authorization server.
	Issuer string

	// HTTPClient makes the requests. A client with a timeout of 10 seconds is used when it is nil.
	HTTPClient *http.Client

	// FetchClient makes the request for the metadata of the server, as [Config.FetchClient] does.
	FetchClient HTTPDoer

	// Discovery selects how the metadata of the server is obtained. [DiscoveryAuto] is [DiscoveryOpenID] here, so a server
	// with only the metadata of RFC 8414 needs [DiscoveryOAuth2].
	Discovery DiscoveryMode

	// Metadata overrides the discovered values. Only the RegistrationEndpoint is used, and nothing is discovered when it is
	// set. All of it must still be valid for [NewClient], so that no client is registered which cannot be used.
	Metadata Metadata

	// AllowInsecureRedirectURI permits a redirect URI with the 'http' scheme and a host which is not a loopback one, as
	// [Config.AllowInsecureRedirectURI] does.
	AllowInsecureRedirectURI bool

	// AllowUnsignedRequestObjects permits the algorithm 'none' for ClientMetadata.RequestObjectSigningAlg, which registers a
	// client for [NewUnsignedRequestObjects].
	AllowUnsignedRequestObjects bool

	// AllowInsecureLoopback permits 'http' URLs whose host is a loopback address, for development and tests.
	AllowInsecureLoopback bool
}

// Registration is a client which was registered with an authorization server, the response of [Register].
//
// Warning: a Registration marshals its secrets to JSON, so that it can be stored. It is redacted when it is formatted or
// is itself the value which is logged, but a struct, slice or map which has one must not be logged with a JSON handler.
type Registration struct {
	// Issuer is the issuer identifier of the authorization server.
	Issuer string `json:"issuer"`

	// ClientID is the identifier which the server gave the client.
	ClientID string `json:"client_id"`

	// ClientSecret is the secret of the client. It is empty when the server issued none.
	ClientSecret string `json:"client_secret,omitempty"`

	// ClientIDIssuedAt is when the client was registered. It is zero when the server did not say.
	ClientIDIssuedAt time.Time `json:"client_id_issued_at,omitzero"`

	// ClientSecretExpiresAt is when the secret expires. It is zero when it does not, and when the server did not say.
	ClientSecretExpiresAt time.Time `json:"client_secret_expires_at,omitzero"`

	// RegistrationAccessToken is the token which reads, changes and deletes the registration at the RegistrationClientURI,
	// RFC 7592. This package does not do that. Both are empty when the server does not support it.
	RegistrationAccessToken string `json:"registration_access_token,omitempty"`

	// RegistrationClientURI is the URL of the registration, for the RegistrationAccessToken.
	RegistrationClientURI string `json:"registration_client_uri,omitempty"`

	// Metadata is what the server registered, which may not be what was requested.
	Metadata ClientMetadata `json:"metadata"`

	// Replaced are the sorted names of the members of the request which the server registered with another value, such as
	// 'token_endpoint_auth_method'. It also has a request for one of these which the server left out or turned off:
	// 'tls_client_certificate_bound_access_tokens', 'dpop_bound_access_tokens', 'require_pushed_authorization_requests' and
	// 'require_signed_request_object'. The same is so for 'token_endpoint_auth_method' and for the signing algorithm and
	// the encryption of a response, unless what was requested is the default of the specification for a member which is absent,
	// such as 'client_secret_basic', and 'RS256' for ID Tokens.
	//
	// [Registration.Apply] refuses those which weaken the client. An application which accepts one removes its name.
	Replaced []string `json:"replaced,omitempty"`
}

// Format implements [fmt.Formatter], writing the output of [Registration.String] for every verb, so that no verb prints a
// secret.
func (r Registration) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, r.String())
}

// LogValue implements [slog.LogValuer] with the output of [Registration.String]. A JSON handler would otherwise write every
// field.
func (r Registration) LogValue() slog.Value {
	return slog.StringValue(r.String())
}

// String implements [fmt.Stringer]. It has only the issuer and the client ID, so that it is safe to log.
func (r Registration) String() string {
	return "Registration{issuer: " + SanitizeServerText(r.Issuer) + ", client_id: " + SanitizeServerText(r.ClientID) + "}"
}

// GoString implements [fmt.GoStringer] with the output of [Registration.String].
func (r Registration) GoString() string {
	return r.String()
}

// RegisterOption changes one call of [Register].
type RegisterOption func(*registerOptions) error

type registerOptions struct {
	accessToken string
}

// WithInitialAccessToken sends an initial access token, RFC 7591 Section 3, with which the server knows who may register a
// client. The server says how to obtain one.
func WithInitialAccessToken(token string) RegisterOption {
	return func(o *registerOptions) error {
		if token == "" {
			return fmt.Errorf("%w: the initial access token is empty", ErrOptionInvalid)
		}

		o.accessToken = token

		return nil
	}
}

// Register registers a new client with an authorization server, following RFC 7591 and OpenID Connect Dynamic Client
// Registration 1.0. [Registration.Apply] then gives the [Config] for [NewClient].
//
// Each success is another client at the server, so the application must store the [Registration] and use it again. A
// request which failed may have registered one too, such as when the response was lost or is [ErrResponseInvalid].
//
// Metadata which the specifications forbid is [ErrConfigInvalid] and is not sent. A server without a registration endpoint
// is [ErrEndpointMissing], and one which refuses the client is a [ServerError], whose Code is 'invalid_redirect_uri',
// 'invalid_client_metadata', 'invalid_software_statement' or 'unapproved_software_statement'. The server may also change
// what was requested, see Registration.Replaced.
func Register(ctx context.Context, config RegistrationConfig, metadata ClientMetadata, opts ...RegisterOption) (*Registration, error) {
	options := &registerOptions{}

	for _, opt := range opts {
		if err := opt(options); err != nil {
			return nil, err
		}
	}

	client, err := newRegistrar(config)
	if err != nil {
		return nil, err
	}

	if err = metadata.check(config); err != nil {
		return nil, err
	}

	// The error is not included as it may quote a value.
	body, err := json.Marshal(metadata, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("%w: the client metadata cannot be marshaled", ErrConfigInvalid)
	}

	endpoint, err := client.registrationEndpoint(ctx)
	if err != nil {
		return nil, err
	}

	response, err := client.postRegistration(ctx, endpoint, body, options.accessToken)
	if err != nil {
		return nil, err
	}

	return client.readRegistration(body, response)
}

func newRegistrar(config RegistrationConfig) (*Client, error) {
	settings := withDefaults(Config{
		Issuer: config.Issuer, Metadata: config.Metadata, Discovery: cmp.Or(config.Discovery, DiscoveryOpenID),
		AllowInsecureLoopback: config.AllowInsecureLoopback,
	})

	switch {
	case settings.Issuer == "":
		return nil, fmt.Errorf("%w: the issuer is required", ErrConfigInvalid)
	case settings.Discovery < DiscoveryAuto || settings.Discovery > DiscoveryDisabled:
		return nil, fmt.Errorf("%w: the discovery mode is unknown", ErrConfigInvalid)
	}

	if err := validateURLs(settings); err != nil {
		return nil, err
	}

	fetching := config.FetchClient
	if fetching == nil {
		fetching = config.HTTPClient
	}

	return &Client{
		config:   settings,
		http:     newHTTPClients(config.HTTPClient, config.AllowInsecureLoopback),
		fetching: newFetchingClient(fetching, config.AllowInsecureLoopback),
	}, nil
}

func (c *Client) registrationEndpoint(ctx context.Context) (string, error) {
	endpoint := c.config.Metadata.RegistrationEndpoint

	if endpoint == "" && c.config.Discovery != DiscoveryDisabled {
		response, err := c.fetchMetadata(ctx)
		if err != nil {
			return "", err
		}

		discovered, err := c.parseMetadata(response.Body)
		if err != nil {
			return "", err
		}

		endpoint = discovered.RegistrationEndpoint
	}

	// ASVS v5.0.0-12.2.1: the registration endpoint must use TLS.
	// RFC 7591 Section 5: the requests and responses have credentials, so the endpoint must use TLS.
	return endpoint, c.checkEndpoint(EndpointRegistration, endpoint)
}

func (c *Client) postRegistration(ctx context.Context, endpoint string, body []byte, accessToken string) (*httpResponse, error) {
	// RFC 7591 Section 3.1: the metadata is a JSON object in the body of a POST request.
	// OpenID Connect Dynamic Client Registration 1.0 Section 3.1: as RFC 7591 Section 3.1.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create the %s endpoint request: %w", EndpointRegistration, redactRequestError(err))
	}

	req.Header.Set(headerAccept, contentTypeJSON)
	req.Header.Set(headerContentType, contentTypeJSON)

	if accessToken != "" {
		req.Header.Set(headerAuthorization, tokenTypeBearer+" "+accessToken)
	}

	response, err := doRequest(c.http.credentialed, req, limitRegistration, true)
	if err != nil {
		return nil, fmt.Errorf("the %s endpoint request failed: %w", EndpointRegistration, err)
	}

	return response, nil
}

func (c *Client) readRegistration(request []byte, response *httpResponse) (*Registration, error) {
	members, err := parseMembers(response)

	// RFC 7591 Section 3.2.1: a success has the status 201. Some servers send 200.
	if (response.Status != http.StatusCreated && response.Status != http.StatusOK) || members[paramError] != nil {
		return nil, withUnread(newBearerError(EndpointRegistration, response, false), response)
	}

	// The reasons are not included as they may quote the body.
	if err != nil {
		return nil, fmt.Errorf("%w: the registration response cannot be parsed", ErrResponseInvalid)
	}

	registration := &Registration{Issuer: c.config.Issuer}

	if err = registration.apply(members); err != nil {
		return nil, err
	}

	if err = json.Unmarshal(response.Body, &registration.Metadata); err != nil {
		return nil, fmt.Errorf("%w: the client metadata of the registration response is invalid", ErrResponseInvalid)
	}

	// An error member which is null is not one of the Extra members.
	delete(registration.Metadata.Extra, paramError)

	for _, name := range registrationMembers {
		delete(registration.Metadata.Extra, name)
	}

	if len(registration.Metadata.Extra) == 0 {
		registration.Metadata.Extra = nil
	}

	if registration.RegistrationClientURI != "" {
		// OpenID Connect Dynamic Client Registration 1.0 Section 3.2: the 'registration_client_uri' must use https.
		if err = checkURL(paramRegistrationClientURI, registration.RegistrationClientURI, c.config.AllowInsecureLoopback); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrResponseInvalid, err)
		}
	}

	registration.Replaced, err = replacedMetadata(request, members)

	return registration, err
}

func (r *Registration) apply(members map[string]any) error {
	for name, value := range map[string]*string{
		paramClientID: &r.ClientID, paramClientSecret: &r.ClientSecret,
		paramRegistrationAccessToken: &r.RegistrationAccessToken, paramRegistrationClientURI: &r.RegistrationClientURI,
	} {
		var ok bool

		if *value, ok = members[name].(string); !ok && members[name] != nil {
			return fmt.Errorf("%w: the %s of the registration response is invalid", ErrResponseInvalid, name)
		}
	}

	// RFC 7591 Section 3.2.1: the 'client_id' is required.
	if r.ClientID == "" {
		return fmt.Errorf("%w: the registration response has no client_id", ErrResponseInvalid)
	}

	for name, value := range map[string]*time.Time{
		paramClientIDIssuedAt: &r.ClientIDIssuedAt, paramClientSecretExpiresAt: &r.ClientSecretExpiresAt,
	} {
		// RFC 7591 Section 3.2.1: a secret with the time 0 does not expire.
		if members[name] == nil || members[name] == float64(0) {
			continue
		}

		var ok bool

		if *value, ok = Claims(members).Time(name); !ok {
			return fmt.Errorf("%w: the %s of the registration response is invalid", ErrResponseInvalid, name)
		}

		*value = value.UTC()
	}

	return nil
}

func replacedMetadata(request []byte, registered map[string]any) (replaced []string, err error) {
	var requested map[string]any

	if err = json.Unmarshal(request, &requested); err != nil {
		return nil, fmt.Errorf("%w: the client metadata cannot be compared", ErrConfigInvalid)
	}

	for name, value := range requested {
		actual := registered[name]

		switch {
		case actual == nil:
			// RFC 7591 Section 3.2.1: the server must return all which it registered.
			if isWeakenedWithout(name, value) {
				replaced = append(replaced, name)
			}
		case !sameMetadata(name, value, actual):
			replaced = append(replaced, name)
		}
	}

	slices.Sort(replaced)

	return replaced, nil
}

func isWeakenedWithout(name string, requested any) bool {
	absent, ok := clientMetadataDefaults[name]

	return ok && requested != absent || slices.Contains(clientMetadataProtections, name)
}

func sameMetadata(name string, requested, registered any) bool {
	switch {
	case name == clientMetadataJWKS:
		return sameKeys(requested, registered)
	case name == paramScope:
		// RFC 6749 Section 3.3: the order of the values of a scope does not matter.
		a, _ := requested.(string)
		b, ok := registered.(string)

		return ok && slices.Equal(slices.Sorted(strings.FieldsSeq(a)), slices.Sorted(strings.FieldsSeq(b)))
	case slices.Contains(clientMetadataUnordered, name):
		return slices.Equal(sortedStrings(requested), sortedStrings(registered))
	default:
		return reflect.DeepEqual(requested, registered)
	}
}

func sortedStrings(value any) (values []string) {
	list, _ := value.([]any)

	for _, item := range list {
		text, _ := item.(string)
		values = append(values, text)
	}

	slices.Sort(values)

	return values
}

func sameKeys(requested, registered any) bool {
	a, err := keyThumbprints(requested)
	if err != nil {
		return false
	}

	b, err := keyThumbprints(registered)

	return err == nil && slices.Equal(a, b)
}

func keyThumbprints(value any) (thumbprints []string, err error) {
	var set struct {
		Keys []jose.JSONWebKey `json:"keys"`
	}

	data, err := json.Marshal(value)
	if err == nil {
		err = json.Unmarshal(data, &set)
	}

	if err != nil {
		return nil, err
	}

	for _, key := range set.Keys {
		// RFC 7638 Section 3: the thumbprint has only the members which make the key, however the server writes it.
		thumbprint, err := key.Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, err
		}

		thumbprints = append(thumbprints, string(thumbprint))
	}

	slices.Sort(thumbprints)

	return thumbprints, nil
}
