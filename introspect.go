// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// Introspection is what an authorization server says about a token, which may be personal data of the end user.
//
// Warning: it is redacted when it is formatted or is itself the value which is logged, but a struct, slice or map which
// has one must not be logged with a JSON handler, and neither must its Claims.
type Introspection struct {
	// Active reports whether the token is active.
	Active bool `json:"active"`

	// RefreshTokenExpiry and AuthorizationExpiry are as those of [Token], for an active refresh token. They are zero when
	// the server did not say. Claims has the members which they were read from.
	RefreshTokenExpiry  time.Time `json:"refresh_token_expiry,omitzero"`
	AuthorizationExpiry time.Time `json:"authorization_expiry,omitzero"`

	// AuthorizationDetails are the authorization details which the token has, RFC 9396 Section 9.2, as the server gives them to
	// this client. It is nil when the server did not say. Claims has the member which they were read from.
	AuthorizationDetails []AuthorizationDetail `json:"authorization_details,omitzero"`

	// Claims are every other member of the response. It is nil when the token is not active.
	Claims Claims `json:"claims,omitzero"`
}

// Scopes returns the scopes of the 'scope' claim, as [Token.Scopes] has them. It is nil when the claim is absent or cannot
// be read.
func (i Introspection) Scopes() []string {
	scopes, _ := parseScopes(i.Claims[paramScope])

	return scopes
}

// Format implements [fmt.Formatter], writing the output of [Introspection.String] for every verb, so that no verb prints a
// claim.
func (i Introspection) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, i.String())
}

// LogValue implements [slog.LogValuer] with the output of [Introspection.String]. A JSON handler would otherwise write
// every claim.
func (i Introspection) LogValue() slog.Value {
	return slog.StringValue(i.String())
}

// String implements [fmt.Stringer]. It has only whether the token is active, so that it is safe to log.
func (i Introspection) String() string {
	return "Introspection{active: " + strconv.FormatBool(i.Active) + "}"
}

// GoString implements [fmt.GoStringer] with the output of [Introspection.String].
func (i Introspection) GoString() string {
	return i.String()
}

// IntrospectOption changes one call of [Client.Introspect]. There are none yet.
type IntrospectOption func(*introspectOptions) error

type introspectOptions struct{}

// Introspect asks the introspection endpoint about a token, following RFC 7662. A token which is not active is not an
// error. The response is not cached.
//
// The library reports what the server says, and does not check the 'exp', 'aud' or 'scope' of the token. A resource server
// must check them itself.
//
// The response must be plain JSON, or when [Config.IntrospectionSigningAlg] is set a JWT of RFC 9701 signed with that
// algorithm. With [Config.IntrospectionEncryption] that JWT must also be encrypted, and otherwise it must not be. A signed
// response does not name the token which was asked about, so a replay of one which is no older than the leeway cannot be
// detected.
//
// A resource server which authenticates with a bearer token of its own implements [ClientAuth] without any
// [ClientAuth.Methods], as those are compared with the methods of the metadata. As a ClientAuth is used at every
// endpoint, such a Client is for introspection only.
//
// The method of [Config.Auth] is compared with those which the metadata lists for this endpoint, else with those of the
// token endpoint, and one which is not listed is [ErrMetadataUnsupported]. The lists can be corrected in Config.Metadata,
// where both lists empty but not nil turn this check off. The metadata has
// other requirements which stop this method, although it does not need them: see "Checks of the metadata" in the
// documentation of the package.
//
// An empty token is [ErrOptionInvalid]. An authorization server without an introspection endpoint is
// [ErrEndpointMissing], one which is not secure is [ErrURLInsecure], and one which does not advertise the signing or
// encryption algorithms is [ErrMetadataUnsupported]. A response whose status is not 200, or one which is not signed and
// has an 'error' member, is a [ServerError]. A status 200 whose body is over 512 KiB is [ErrResponseTooLarge], and any
// other unusable response is [ErrResponseInvalid]. One which cannot be decrypted is also [ErrDecryptionFailed]. Keys
// for a signed or encrypted response which cannot be obtained are [ErrKeysUnavailable]; the decryption keys are
// obtained before the token is sent.
func (c *Client) Introspect(ctx context.Context, token string, hint TokenTypeHint, opts ...IntrospectOption) (*Introspection, error) {
	options := &introspectOptions{}

	for _, opt := range opts {
		if err := opt(options); err != nil {
			return nil, err
		}
	}

	form, err := tokenForm(token, hint)
	if err != nil {
		return nil, err
	}

	resolved, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}

	endpoint := resolved.endpoint(EndpointIntrospection)
	if err = c.checkEndpoint(EndpointIntrospection, endpoint); err != nil {
		return nil, err
	}

	if err = c.checkSignedIntrospectionSupport(resolved); err != nil {
		return nil, err
	}

	if err = c.prepareDecryption(ctx, c.config.IntrospectionEncryption); err != nil {
		return nil, err
	}

	requested := c.config.Clock()

	response, err := c.postForm(ctx, resolved, EndpointIntrospection, endpoint, form, limitIntrospection, nil)
	if err != nil {
		return nil, err
	}

	return c.readIntrospection(ctx, resolved, response, requested)
}

func (c *Client) checkSignedIntrospectionSupport(resolved *resolvedMetadata) error {
	alg := c.config.IntrospectionSigningAlg

	switch {
	case alg == "":
		return nil
	case !advertises(resolved.metadata.IntrospectionSigningAlgValuesSupported, string(alg)):
		return fmt.Errorf("%w: the introspection signing algorithm is not advertised", ErrMetadataUnsupported)
	}

	if err := checkEncryptionSupport("introspection", c.config.IntrospectionEncryption,
		resolved.metadata.IntrospectionEncryptionAlgValuesSupported, resolved.metadata.IntrospectionEncryptionEncValuesSupported); err != nil {
		return err
	}

	return resolved.keysErr
}

func (c *Client) readIntrospection(ctx context.Context, resolved *resolvedMetadata, response *httpResponse, requested time.Time) (*Introspection, error) {
	// An error response is JSON even when a signed response was asked for.
	if response.Status != http.StatusOK {
		return nil, withUnread(newServerError(EndpointIntrospection, response), response)
	}

	// A status 200 with an error is an error response, as it is for [parseTokenResponse], whatever else is wrong with it. This
	// comes before the content type, so that the error is the same for every configuration and method. A signed response is
	// judged by its 'token_introspection' claim alone.
	if response.mediaType() != contentTypeIntrospectionJWT {
		// A body which cannot be parsed has no members.
		if members, _ := parseMembers(response); members[paramError] != nil {
			return nil, newServerError(EndpointIntrospection, response)
		}
	}

	alg := c.config.IntrospectionSigningAlg

	expected := contentTypeJSON
	if alg != "" {
		expected = contentTypeIntrospectionJWT
	}

	payload, typ, err := c.openResponse(ctx, resolved, EndpointIntrospection, response, expected, c.config.IntrospectionEncryption, alg)
	if err != nil {
		return nil, err
	}

	var members Claims

	// This package refuses duplicate members and trailing data. The error is not included as it may quote the response. A
	// null leaves no members, so it is refused for what it lacks.
	if err := json.Unmarshal(payload, &members); err != nil {
		return nil, fmt.Errorf("%w: the introspection response is not a json object", ErrResponseInvalid)
	}

	if alg != "" {
		var err error

		if members, err = c.checkSignedIntrospection(typ, members, requested); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrResponseInvalid, err)
		}
	}

	introspection, err := newIntrospection(members, requested)
	if err != nil || !introspection.Active {
		return introspection, err
	}

	// A resource server decides by these, so it is not told that there are none when they cannot be read.
	details, ok := introspectionAuthorizationDetails(payload, alg != "")
	if !ok {
		return nil, fmt.Errorf("%w: the '%s' member of the introspection response is invalid", ErrResponseInvalid, paramAuthorizationDetails)
	}

	introspection.AuthorizationDetails = details

	return introspection, nil
}

func introspectionAuthorizationDetails(payload jsontext.Value, signed bool) ([]AuthorizationDetail, bool) {
	var response struct {
		Token jsontext.Value `json:"token_introspection"`
	}

	if signed {
		if json.Unmarshal(payload, &response) != nil {
			return nil, false
		}

		payload = response.Token
	}

	return memberAuthorizationDetails(payload)
}

func newIntrospection(members Claims, requested time.Time) (*Introspection, error) {
	active, ok := members[claimActive].(bool)

	switch {
	case !ok:
		return nil, fmt.Errorf("%w: the 'active' member of the introspection response is not a boolean", ErrResponseInvalid)
	case !active:
		// The server should not say more about such a token (RFC 7662 Section 2.2), and what it does say is not passed on.
		return &Introspection{}, nil
	}

	delete(members, claimActive)

	requested = requested.UTC()

	// ASVS v5.0.0-10.3.1, v5.0.0-10.3.2: the resource server must check the audience and scope of the token itself.
	return &Introspection{
		Active:              true,
		RefreshTokenExpiry:  parseDeadline(members[paramRefreshTokenTimeout], requested),
		AuthorizationExpiry: parseDeadline(members[paramAuthorizationExpiresIn], requested),
		Claims:              members,
	}, nil
}

func (c *Client) checkSignedIntrospection(typ string, claims Claims, requested time.Time) (Claims, error) {
	if typ != jwtTypeIntrospection {
		return nil, fmt.Errorf("%w: the 'typ' header is not that of an introspection response", ErrClaimInvalid)
	}

	if claims.Issuer() != c.config.Issuer {
		return nil, claimError(claimIssuer, "is not the issuer")
	}

	// An audience which cannot be read has no values. There is no 'azp' to require when there are several.
	// ASVS v5.0.0-9.2.3: the response must be for this client.
	if audience, _ := claims.Audience(); !slices.Contains(audience, cmp.Or(c.config.IntrospectionAudience, c.config.ClientID)) {
		return nil, claimError(claimAudience, "does not contain the expected audience")
	}

	now := c.config.Clock()

	issued, err := checkIssuedAt(claims, now, c.config.Leeway)
	if err != nil {
		return nil, err
	}

	// Each of these has a boolean 'active', so that a claim which is not an object has none.
	members, _ := claims[claimTokenIntrospection].(map[string]any)
	if _, ok := members[claimActive].(bool); !ok {
		return nil, claimError(claimTokenIntrospection, "is not an object with a boolean 'active'")
	}

	// An answer from before the request may have been true then and be false now, after a revocation. The claim normally has
	// whole seconds, so the second of the request counts as a whole.
	if issued.Before(requested.Truncate(time.Second).Add(-c.config.Leeway)) {
		return nil, claimError(claimIssuedAt, "is from before the request")
	}

	// RFC 9701 Section 5 says that there SHOULD be no 'exp', and it does not mention 'nbf'.
	if _, present := claims[claimExpiry]; present {
		if err = checkExpiry(claims, now, c.config.Leeway); err != nil {
			return nil, err
		}
	}

	return members, checkNotBefore(claims, now, c.config.Leeway)
}
