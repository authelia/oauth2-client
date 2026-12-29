// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type resolvedMetadata struct {
	metadata Metadata

	mutualTLS bool

	idTokenAlg    SigningAlg
	idTokenAlgErr error

	authorizationAlg    SigningAlg
	authorizationAlgErr error

	keysErr error

	idTokenKeysErr error

	tokenAuthErr error
}

type knownMetadata struct {
	resolved *resolvedMetadata

	document []byte

	expires time.Time
}

func (k *knownMetadata) current(now time.Time) bool {
	return k != nil && (k.expires.IsZero() || now.Before(k.expires))
}

func (r *resolvedMetadata) endpoint(endpoint Endpoint) string {
	var value, alias string

	metadata, aliases := &r.metadata, &r.metadata.MTLSEndpointAliases

	switch endpoint {
	case EndpointAuthorization:
		// The end user is sent there, so it has no alias.
		value = metadata.AuthorizationEndpoint
	case EndpointEndSession:
		// As the authorization endpoint.
		value = metadata.EndSessionEndpoint
	case EndpointRegistration:
		value = metadata.RegistrationEndpoint
	case EndpointPAR:
		value, alias = metadata.PushedAuthorizationRequestEndpoint, aliases.PushedAuthorizationRequestEndpoint
	case EndpointToken:
		value, alias = metadata.TokenEndpoint, aliases.TokenEndpoint
	case EndpointUserInfo:
		value, alias = metadata.UserInfoEndpoint, aliases.UserInfoEndpoint
	case EndpointDeviceAuthorization:
		value, alias = metadata.DeviceAuthorizationEndpoint, aliases.DeviceAuthorizationEndpoint
	case EndpointRevocation:
		value, alias = metadata.RevocationEndpoint, aliases.RevocationEndpoint
	case EndpointIntrospection:
		value, alias = metadata.IntrospectionEndpoint, aliases.IntrospectionEndpoint
	}

	if r.mutualTLS {
		return cmp.Or(alias, value)
	}

	return value
}

// Resolve returns a copy of the metadata of the authorization server, obtaining it first if necessary. A success is kept
// for [Config.MetadataLifetime], and the first failure is tried again by the next call. The first call after the lifetime
// has passed still returns the known metadata, and starts to obtain it again in the background. Its failure is not
// returned, and the known metadata is then used for longer: [Client.RefreshMetadata] waits, and returns the failure.
//
// A discovered member of the wrong JSON type only matters when the client needs it. An endpoint is then absent. A list, or
// an alias for mutual TLS, has the value '<malformed>', which no check accepts. A list which the configuration is checked
// against fails every operation, see "Checks of the metadata" in the package documentation, as do the aliases of the
// token, pushed authorization request and UserInfo endpoints with mutual TLS. It is [ErrDiscoveryFailed] when the member
// is the issuer, or one of the booleans, which all are requirements, unless [Config.Metadata] has that boolean.
func (c *Client) Resolve(ctx context.Context) (*Metadata, error) {
	resolved, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}

	metadata := resolved.metadata.clone()

	return &metadata, nil
}

// RefreshMetadata obtains the metadata again before its lifetime has passed. The metadata which is already known is kept
// when it fails, and when the document has not changed, which only begins its lifetime again.
//
// It joins a discovery which is already running, which may have read the document before this call. A caller which knows
// that the document has just changed should call it again.
func (c *Client) RefreshMetadata(ctx context.Context) error {
	_, err := c.sharedDiscovery(ctx, c.config.Clock(), nil)

	return err
}

func (c *Client) resolve(ctx context.Context) (*resolvedMetadata, error) {
	now := c.config.Clock()

	cached := func() (*knownMetadata, bool) {
		known := c.resolved.Load()

		return known, known.current(now)
	}

	if known, ok := cached(); ok {
		return known.resolved, nil
	} else if known != nil {
		// A server which is slow or cannot be reached must not delay or stop what worked before, so nothing waits for
		// this. It has no values of the context, as the caller may use them again once its operation has returned.
		work, settle := c.discoveryWork(now)
		c.discovery.join(context.Background(), cached, work, settle)

		return known.resolved, nil
	}

	latest, err := c.sharedDiscovery(ctx, now, cached)
	if err != nil {
		return nil, err
	}

	return latest.resolved, nil
}

func (c *Client) sharedDiscovery(ctx context.Context, now time.Time, cached func() (*knownMetadata, bool)) (*knownMetadata, error) {
	work, settle := c.discoveryWork(now)

	known, err := c.discovery.do(ctx, cached, work, settle)

	// A panic of the transport supplied by the caller is also a failure of the discovery.
	if errors.Is(err, errFlightAborted) {
		return nil, fmt.Errorf("%w: %w", ErrDiscoveryFailed, err)
	}

	return known, err
}

func (c *Client) discoveryWork(now time.Time) (work func(context.Context) (*knownMetadata, error), settle func(*knownMetadata, error)) {
	started := time.Now()

	work = func(ctx context.Context) (*knownMetadata, error) {
		return c.discover(ctx, now)
	}

	settle = func(latest *knownMetadata, err error) {
		// OpenID Connect Discovery 1.0 Section 4.3: a document which fails a check is not used, and what was known
		// before is kept.
		if err == nil {
			c.resolved.Store(latest)

			return
		}

		if known := c.resolved.Load(); known != nil && !known.current(now) {
			// The interval begins at the end of the attempt. The clock is not read here, as it may panic.
			expires := now.Add(time.Since(started) + metadataRetryInterval)

			c.resolved.Store(&knownMetadata{resolved: known.resolved, document: known.document, expires: expires})
		}
	}

	return work, settle
}

func (c *Client) discover(ctx context.Context, now time.Time) (*knownMetadata, error) {
	if c.config.Discovery == DiscoveryDisabled {
		resolved, err := c.resolveMetadata(Metadata{})

		return &knownMetadata{resolved: resolved}, err
	}

	response, err := c.fetchMetadata(ctx)
	if err != nil {
		return nil, err
	}

	latest := &knownMetadata{document: response.Body}

	if c.config.MetadataLifetime > 0 {
		latest.expires = now.Add(metadataLifetime(response.Header, now, c.config.MetadataLifetime))
	}

	if known := c.resolved.Load(); known != nil && bytes.Equal(known.document, response.Body) {
		latest.resolved = known.resolved

		return latest, nil
	}

	discovered, err := c.parseMetadata(response.Body)
	if err != nil {
		return nil, err
	}

	latest.resolved, err = c.resolveMetadata(discovered)

	return latest, err
}

func (c *Client) resolveMetadata(discovered Metadata) (*resolvedMetadata, error) {
	metadata := mergeMetadata(discovered, c.config.Metadata)
	metadata.Issuer = c.config.Issuer

	// The configured URLs were checked by NewClient, so one which fails here was discovered.
	// ASVS v5.0.0-12.2.1: a discovered URL must use TLS too.
	if err := metadata.checkURLs(c.config.AllowInsecureLoopback); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDiscoveryFailed, err)
	}

	if c.config.MutualTLS {
		if err := metadata.MTLSEndpointAliases.checkURLs(c.config.AllowInsecureLoopback); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrDiscoveryFailed, err)
		}
	}

	return c.checkMetadata(metadata)
}

func (c *Client) fetchMetadata(ctx context.Context) (*httpResponse, error) {
	mode := c.config.Discovery
	if mode == DiscoveryAuto {
		mode = DiscoveryOAuth2

		if c.openID() {
			mode = DiscoveryOpenID
		}
	}

	location, err := discoveryURL(c.config.Issuer, mode)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDiscoveryFailed, err)
	}

	// OpenID Connect Discovery 1.0 Section 4.1: the document is requested with a GET at the well-known path.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDiscoveryFailed, redactRequestError(err))
	}

	req.Header.Set(headerAccept, contentTypeJSON)
	// The lifetime is kept here, so a cache on the way must check that its copy is current.
	req.Header.Set(headerCacheControl, cacheNoCache)

	// RFC 9700 Section 2.6: the client configures itself with the metadata of the server.
	response, err := doRequest(c.fetching, req, limitDiscovery, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDiscoveryFailed, err)
	}

	// OpenID Connect Discovery 1.0 Section 4.2: only a response with the status 200 is a successful one.
	if response.Status != http.StatusOK {
		return nil, fmt.Errorf("%w: %w", ErrDiscoveryFailed, &ServerError{Endpoint: EndpointDiscovery, StatusCode: response.Status})
	}

	return response, nil
}

func (c *Client) parseMetadata(document []byte) (metadata Metadata, err error) {
	metadata, malformed, err := decodeMetadata(document)
	if err != nil {
		return metadata, fmt.Errorf("%w: %w: the document is not valid metadata", ErrDiscoveryFailed, ErrResponseInvalid)
	}

	// ASVS v5.0.0-10.5.3: the issuer of the metadata must be exactly the configured one.
	// OpenID Connect Discovery 1.0 Section 4.3: the issuer of the document must be identical to the one it was
	// requested for.
	if metadata.Issuer != c.config.Issuer {
		return metadata, fmt.Errorf("%w: %w: the discovery document is for another issuer", ErrDiscoveryFailed, ErrIssuerMismatch)
	}

	configured := c.config.Metadata

	for _, requirement := range []struct {
		name  string
		value *bool
	}{
		{metadataRequirePushedAuthorizationRequests, configured.RequirePushedAuthorizationRequests},
		{metadataAuthorizationResponseIssParameterSupported, configured.AuthorizationResponseIssParameterSupported},
		{metadataRequireSignedRequestObject, configured.RequireSignedRequestObject},
	} {
		if requirement.value == nil && slices.Contains(malformed, requirement.name) {
			return metadata, fmt.Errorf("%w: %w: the %s member is not a boolean", ErrDiscoveryFailed, ErrResponseInvalid, requirement.name)
		}
	}

	return metadata, nil
}

func decodeMetadata(document []byte) (metadata Metadata, booleans []string, err error) {
	aliases := json.WithUnmarshalers(json.UnmarshalFromFunc(func(decoder *jsontext.Decoder, value *string) error {
		return decodeMember(decoder, value, malformedValue)
	}))

	members := json.WithUnmarshalers(json.JoinUnmarshalers(
		json.UnmarshalFromFunc(func(decoder *jsontext.Decoder, value *string) error {
			return decodeMember(decoder, value, "")
		}),
		json.UnmarshalFromFunc(func(decoder *jsontext.Decoder, value *[]string) error {
			return decodeMember(decoder, value, []string{malformedValue})
		}),
		json.UnmarshalFromFunc(func(decoder *jsontext.Decoder, value *EndpointAliases) error {
			return decodeMember(decoder, value, EndpointAliases{
				TokenEndpoint:                      malformedValue,
				PushedAuthorizationRequestEndpoint: malformedValue,
				DeviceAuthorizationEndpoint:        malformedValue,
				RevocationEndpoint:                 malformedValue,
				IntrospectionEndpoint:              malformedValue,
				UserInfoEndpoint:                   malformedValue,
			}, aliases)
		}),
		json.UnmarshalFromFunc(func(decoder *jsontext.Decoder, value *bool) error {
			name := decoder.StackPointer().LastToken()

			if raw, err := decoder.ReadValue(); err != nil {
				return err
			} else if json.Unmarshal(raw, value) != nil {
				booleans = append(booleans, name)
			}

			return nil
		}),
	))

	// The error is not kept as it may quote the document.
	// OpenID Connect Discovery 1.0 Section 5: member names are compared by code points, without normalization or
	// folding of case.
	plain, extra, err := unmarshalWithExtra[plainMetadata](document, members)
	if err != nil {
		return Metadata{}, nil, ErrResponseInvalid
	}

	plain.Extra = extra

	return Metadata(plain), booleans, nil
}

func decodeMember[T any](decoder *jsontext.Decoder, value *T, malformed T, opts ...json.Options) error {
	raw, err := decoder.ReadValue()
	if err != nil {
		return err
	}

	var read T

	if json.Unmarshal(raw, &read, opts...) != nil {
		read = malformed
	}

	*value = read

	return nil
}

func metadataLifetime(header http.Header, now time.Time, limit time.Duration) time.Duration {
	lifetime, ok := freshnessLifetime(header, now)
	if !ok {
		return limit
	}

	lifetime = max(lifetime, 0)

	// An age which cannot be read is that of a response straight from the server.
	if age, ok := parseHeaderSeconds(header.Get(headerAge)); ok {
		lifetime -= age
	}

	return min(max(lifetime, minimumMetadataLifetime), limit)
}

func freshnessLifetime(header http.Header, now time.Time) (lifetime time.Duration, ok bool) {
	for directive := range strings.SplitSeq(strings.Join(header.Values(headerCacheControl), ","), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")

		switch strings.ToLower(name) {
		case cacheNoStore, cacheNoCache:
			return 0, true
		case cacheMaxAge:
			ok = true
			lifetime, _ = parseHeaderSeconds(strings.Trim(value, `"`))
		}
	}

	if ok || len(header.Values(headerExpires)) == 0 {
		return lifetime, ok
	}

	expires, err := http.ParseTime(header.Get(headerExpires))
	if err != nil {
		return 0, true
	}

	if date, err := http.ParseTime(header.Get(headerDate)); err == nil {
		now = date
	}

	return expires.Sub(now), true
}

func parseHeaderSeconds(value string) (seconds time.Duration, ok bool) {
	number, err := strconv.ParseUint(value, 10, 32)
	if errors.Is(err, strconv.ErrRange) {
		number, err = math.MaxUint32, nil
	}

	if err != nil {
		return 0, false
	}

	return time.Duration(number) * time.Second, true
}

func discoveryURL(issuer string, mode DiscoveryMode) (string, error) {
	if mode == DiscoveryOpenID {
		// OpenID Connect Discovery 1.0 Section 4.1: a terminating '/' of the issuer is removed before the well-known
		// path is appended.
		return strings.TrimSuffix(issuer, "/") + wellKnownOpenID, nil
	}

	parsed, err := url.Parse(issuer)
	if err != nil {
		return "", redactRequestError(err)
	}

	return parsed.Scheme + "://" + parsed.Host + wellKnownOAuth2 + strings.TrimSuffix(parsed.EscapedPath(), "/"), nil
}

func mergeMetadata(discovered, overrides Metadata) Metadata {
	o := overrides.clone()
	m := discovered

	m.Issuer = cmp.Or(o.Issuer, m.Issuer)
	m.AuthorizationEndpoint = cmp.Or(o.AuthorizationEndpoint, m.AuthorizationEndpoint)
	m.TokenEndpoint = cmp.Or(o.TokenEndpoint, m.TokenEndpoint)
	m.UserInfoEndpoint = cmp.Or(o.UserInfoEndpoint, m.UserInfoEndpoint)
	m.JWKSURI = cmp.Or(o.JWKSURI, m.JWKSURI)
	m.PushedAuthorizationRequestEndpoint = cmp.Or(o.PushedAuthorizationRequestEndpoint, m.PushedAuthorizationRequestEndpoint)

	m.DeviceAuthorizationEndpoint = cmp.Or(o.DeviceAuthorizationEndpoint, m.DeviceAuthorizationEndpoint)
	m.RevocationEndpoint = cmp.Or(o.RevocationEndpoint, m.RevocationEndpoint)
	m.IntrospectionEndpoint = cmp.Or(o.IntrospectionEndpoint, m.IntrospectionEndpoint)
	m.EndSessionEndpoint = cmp.Or(o.EndSessionEndpoint, m.EndSessionEndpoint)
	m.CheckSessionIframe = cmp.Or(o.CheckSessionIframe, m.CheckSessionIframe)
	m.RegistrationEndpoint = cmp.Or(o.RegistrationEndpoint, m.RegistrationEndpoint)

	aliases, oa := &m.MTLSEndpointAliases, o.MTLSEndpointAliases
	aliases.TokenEndpoint = cmp.Or(oa.TokenEndpoint, aliases.TokenEndpoint)
	aliases.PushedAuthorizationRequestEndpoint = cmp.Or(oa.PushedAuthorizationRequestEndpoint, aliases.PushedAuthorizationRequestEndpoint)
	aliases.DeviceAuthorizationEndpoint = cmp.Or(oa.DeviceAuthorizationEndpoint, aliases.DeviceAuthorizationEndpoint)
	aliases.RevocationEndpoint = cmp.Or(oa.RevocationEndpoint, aliases.RevocationEndpoint)
	aliases.IntrospectionEndpoint = cmp.Or(oa.IntrospectionEndpoint, aliases.IntrospectionEndpoint)
	aliases.UserInfoEndpoint = cmp.Or(oa.UserInfoEndpoint, aliases.UserInfoEndpoint)

	m.RequirePushedAuthorizationRequests = cmp.Or(o.RequirePushedAuthorizationRequests, m.RequirePushedAuthorizationRequests)
	m.AuthorizationResponseIssParameterSupported = cmp.Or(o.AuthorizationResponseIssParameterSupported, m.AuthorizationResponseIssParameterSupported)
	m.RequireSignedRequestObject = cmp.Or(o.RequireSignedRequestObject, m.RequireSignedRequestObject)
	m.ClaimsParameterSupported = cmp.Or(o.ClaimsParameterSupported, m.ClaimsParameterSupported)
	m.RequestURIParameterSupported = cmp.Or(o.RequestURIParameterSupported, m.RequestURIParameterSupported)

	m.RequestObjectSigningAlgValuesSupported = overrideList(m.RequestObjectSigningAlgValuesSupported, o.RequestObjectSigningAlgValuesSupported)
	m.RequestObjectEncryptionAlgValuesSupported = overrideList(m.RequestObjectEncryptionAlgValuesSupported, o.RequestObjectEncryptionAlgValuesSupported)
	m.RequestObjectEncryptionEncValuesSupported = overrideList(m.RequestObjectEncryptionEncValuesSupported, o.RequestObjectEncryptionEncValuesSupported)
	m.ScopesSupported = overrideList(m.ScopesSupported, o.ScopesSupported)
	m.ResponseTypesSupported = overrideList(m.ResponseTypesSupported, o.ResponseTypesSupported)
	m.ResponseModesSupported = overrideList(m.ResponseModesSupported, o.ResponseModesSupported)
	m.CodeChallengeMethodsSupported = overrideList(m.CodeChallengeMethodsSupported, o.CodeChallengeMethodsSupported)
	m.TokenEndpointAuthMethodsSupported = overrideList(m.TokenEndpointAuthMethodsSupported, o.TokenEndpointAuthMethodsSupported)
	m.TokenEndpointAuthSigningAlgValuesSupported = overrideList(m.TokenEndpointAuthSigningAlgValuesSupported, o.TokenEndpointAuthSigningAlgValuesSupported)
	m.RevocationEndpointAuthMethodsSupported = overrideList(m.RevocationEndpointAuthMethodsSupported, o.RevocationEndpointAuthMethodsSupported)
	m.RevocationEndpointAuthSigningAlgValuesSupported = overrideList(m.RevocationEndpointAuthSigningAlgValuesSupported, o.RevocationEndpointAuthSigningAlgValuesSupported)
	m.IntrospectionEndpointAuthMethodsSupported = overrideList(m.IntrospectionEndpointAuthMethodsSupported, o.IntrospectionEndpointAuthMethodsSupported)
	m.IntrospectionEndpointAuthSigningAlgValuesSupported = overrideList(m.IntrospectionEndpointAuthSigningAlgValuesSupported, o.IntrospectionEndpointAuthSigningAlgValuesSupported)
	m.IDTokenSigningAlgValuesSupported = overrideList(m.IDTokenSigningAlgValuesSupported, o.IDTokenSigningAlgValuesSupported)
	m.UserInfoSigningAlgValuesSupported = overrideList(m.UserInfoSigningAlgValuesSupported, o.UserInfoSigningAlgValuesSupported)
	m.IntrospectionSigningAlgValuesSupported = overrideList(m.IntrospectionSigningAlgValuesSupported, o.IntrospectionSigningAlgValuesSupported)
	m.IDTokenEncryptionAlgValuesSupported = overrideList(m.IDTokenEncryptionAlgValuesSupported, o.IDTokenEncryptionAlgValuesSupported)
	m.IDTokenEncryptionEncValuesSupported = overrideList(m.IDTokenEncryptionEncValuesSupported, o.IDTokenEncryptionEncValuesSupported)
	m.UserInfoEncryptionAlgValuesSupported = overrideList(m.UserInfoEncryptionAlgValuesSupported, o.UserInfoEncryptionAlgValuesSupported)
	m.UserInfoEncryptionEncValuesSupported = overrideList(m.UserInfoEncryptionEncValuesSupported, o.UserInfoEncryptionEncValuesSupported)
	m.IntrospectionEncryptionAlgValuesSupported = overrideList(m.IntrospectionEncryptionAlgValuesSupported, o.IntrospectionEncryptionAlgValuesSupported)
	m.IntrospectionEncryptionEncValuesSupported = overrideList(m.IntrospectionEncryptionEncValuesSupported, o.IntrospectionEncryptionEncValuesSupported)
	m.AuthorizationSigningAlgValuesSupported = overrideList(m.AuthorizationSigningAlgValuesSupported, o.AuthorizationSigningAlgValuesSupported)
	m.AuthorizationEncryptionAlgValuesSupported = overrideList(m.AuthorizationEncryptionAlgValuesSupported, o.AuthorizationEncryptionAlgValuesSupported)
	m.AuthorizationEncryptionEncValuesSupported = overrideList(m.AuthorizationEncryptionEncValuesSupported, o.AuthorizationEncryptionEncValuesSupported)
	m.PromptValuesSupported = overrideList(m.PromptValuesSupported, o.PromptValuesSupported)
	m.AuthorizationDetailsTypesSupported = overrideList(m.AuthorizationDetailsTypesSupported, o.AuthorizationDetailsTypesSupported)
	m.ACRValuesSupported = overrideList(m.ACRValuesSupported, o.ACRValuesSupported)
	m.DPoPSigningAlgValuesSupported = overrideList(m.DPoPSigningAlgValuesSupported, o.DPoPSigningAlgValuesSupported)
	m.RefreshTokenExpirationTypesSupported = overrideList(m.RefreshTokenExpirationTypesSupported, o.RefreshTokenExpirationTypesSupported)

	if len(o.Extra) > 0 {
		extra := maps.Clone(m.Extra)
		if extra == nil {
			extra = make(map[string]any, len(o.Extra))
		}

		maps.Copy(extra, o.Extra)
		m.Extra = extra
	}

	return m
}

func overrideList(discovered, override []string) []string {
	if override != nil {
		return override
	}

	return discovered
}

func (c *Client) openID() bool {
	return slices.Contains(c.config.Scopes, ScopeOpenID)
}

func (c *Client) checkMetadata(metadata Metadata) (*resolvedMetadata, error) {
	resolved := &resolvedMetadata{metadata: metadata, mutualTLS: c.config.MutualTLS}

	resolved.idTokenAlg, resolved.idTokenAlgErr = selectSigningAlg("id token",
		c.config.idTokenAlg(), c.config.PermittedSigningAlgs, metadata.IDTokenSigningAlgValuesSupported)
	// Its error does not stop resolution, as only a request in a signed response mode needs the algorithm.
	resolved.authorizationAlg, resolved.authorizationAlgErr = selectSigningAlg("authorization response",
		c.config.AuthorizationSigningAlg, c.config.PermittedSigningAlgs, metadata.AuthorizationSigningAlgValuesSupported)

	if metadata.JWKSURI == "" && c.config.Keys == nil {
		resolved.keysErr = fmt.Errorf("%w: there is no jwks_uri and no keys are configured", ErrEndpointMissing)
	}

	if c.config.IDTokenMAC == nil {
		resolved.idTokenKeysErr = resolved.keysErr
	}

	if c.openID() {
		if err := cmp.Or(resolved.idTokenAlgErr, resolved.idTokenKeysErr); err != nil {
			return nil, err
		}
	}

	if err := c.checkCapabilities(metadata); err != nil {
		return nil, err
	}

	// A resource server may only have a method which the introspection endpoint accepts.
	if resolved.tokenAuthErr = c.checkClientAuth(metadata, EndpointToken); resolved.tokenAuthErr != nil {
		revocation := len(metadata.RevocationEndpointAuthMethodsSupported) > 0 && c.checkClientAuth(metadata, EndpointRevocation) == nil
		introspection := len(metadata.IntrospectionEndpointAuthMethodsSupported) > 0 && c.checkClientAuth(metadata, EndpointIntrospection) == nil

		if !revocation && !introspection {
			return nil, resolved.tokenAuthErr
		}
	}

	if (c.config.RequirePAR || isTrue(metadata.RequirePushedAuthorizationRequests)) && resolved.endpoint(EndpointPAR) == "" {
		return nil, fmt.Errorf("%w: pushed authorization requests are required and there is no endpoint for them", ErrEndpointMissing)
	}

	return resolved, nil
}

func (c *Client) checkCapabilities(metadata Metadata) error {
	var responseMode string

	// Every server supports the query response mode for the code flow.
	if c.config.ResponseMode != ResponseModeQuery {
		responseMode = string(c.config.ResponseMode)
	}

	for _, capability := range []struct {
		name       string
		advertised []string
		required   []string
	}{
		// RFC 7636 Section 7.2, OAuth 2.1 Section 7.10: a server which lists methods without 'S256' is refused, and no
		// weaker one is used.
		{"code challenge method", metadata.CodeChallengeMethodsSupported, []string{challengeMethodS256}},
		{"userinfo signing algorithm", metadata.UserInfoSigningAlgValuesSupported, nonEmpty(string(c.config.UserInfoSigningAlg))},
		{"response mode", metadata.ResponseModesSupported, nonEmpty(responseMode)},
	} {
		// The required values are alternatives, and none means that there is no requirement.
		if len(capability.required) > 0 && !advertises(capability.advertised, capability.required...) {
			return notAdvertised(capability.name, capability.advertised, capability.required...)
		}
	}

	return nil
}

func (c *Client) checkClientAuth(metadata Metadata, endpoint Endpoint) error {
	methods, algs := metadata.TokenEndpointAuthMethodsSupported, metadata.TokenEndpointAuthSigningAlgValuesSupported

	switch {
	case endpoint == EndpointRevocation && len(metadata.RevocationEndpointAuthMethodsSupported) > 0:
		methods, algs = metadata.RevocationEndpointAuthMethodsSupported, metadata.RevocationEndpointAuthSigningAlgValuesSupported
	case endpoint == EndpointIntrospection && len(metadata.IntrospectionEndpointAuthMethodsSupported) > 0:
		methods, algs = metadata.IntrospectionEndpointAuthMethodsSupported, metadata.IntrospectionEndpointAuthSigningAlgValuesSupported
	}

	// The methods are alternatives, and none means that there is no requirement.
	if required := c.config.Auth.Methods(); len(required) > 0 && !advertises(methods, required...) {
		return notAdvertised("client authentication method", methods, required...)
	}

	if alg := string(c.config.Auth.SigningAlg()); alg != "" && !advertises(algs, alg) {
		return notAdvertised("client authentication signing algorithm", algs, alg)
	}

	return nil
}

func nonEmpty(value string) []string {
	if value == "" {
		return nil
	}

	return []string{value}
}

func notAdvertised(name string, advertised []string, required ...string) error {
	return fmt.Errorf("%w: the %s %s is not advertised, only %s", ErrMetadataUnsupported, name, quoteList(required, " or "), quoteList(advertised, ", "))
}

func quoteList(values []string, separator string) string {
	return SanitizeServerText("'" + strings.Join(values, "'"+separator+"'") + "'")
}

func advertises(advertised []string, values ...string) bool {
	return len(advertised) == 0 || slices.ContainsFunc(values, func(value string) bool {
		return slices.Contains(advertised, value)
	})
}

func selectSigningAlg(purpose string, configured SigningAlg, permitted []SigningAlg, advertised []string) (SigningAlg, error) {
	switch {
	case configured != "":
		if advertises(advertised, string(configured)) {
			return configured, nil
		}

		return "", notAdvertised(purpose+" signing algorithm", advertised, string(configured))
	// OpenID Connect Dynamic Client Registration 1.0 Section 2: 'RS256' is the default algorithm of ID Tokens, so it is
	// preferred when none is configured.
	case slices.Contains(permitted, SigningAlgRS256) && advertises(advertised, string(SigningAlgRS256)):
		return SigningAlgRS256, nil
	default:
		for _, alg := range advertised {
			if slices.Contains(permitted, SigningAlg(alg)) {
				return SigningAlg(alg), nil
			}
		}
	}

	if len(advertised) == 0 {
		return "", fmt.Errorf("%w: there is no usable %s signing algorithm", ErrMetadataUnsupported, purpose)
	}

	return "", fmt.Errorf("%w: there is no usable %s signing algorithm, only %s", ErrMetadataUnsupported, purpose, quoteList(advertised, ", "))
}
