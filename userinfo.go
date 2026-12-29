// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// UserInfo is a response of the UserInfo endpoint, which is personal data of the end user.
//
// Warning: it is redacted when it is formatted or is itself the value which is logged, but a struct, slice or map which
// has one must not be logged with a JSON handler, and neither must its Claims.
type UserInfo struct {
	// Claims are the claims of the response.
	Claims Claims `json:"claims"`
}

// Format implements [fmt.Formatter], writing the output of [UserInfo.String] for every verb, so that no verb prints a
// claim.
func (u UserInfo) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, u.String())
}

// LogValue implements [slog.LogValuer] with the output of [UserInfo.String]. A JSON handler would otherwise write every
// claim.
func (u UserInfo) LogValue() slog.Value {
	return slog.StringValue(u.String())
}

// String implements [fmt.Stringer]. It has only the number of claims, so that it is safe to log.
func (u UserInfo) String() string {
	return "UserInfo{claims: " + strconv.Itoa(len(u.Claims)) + "}"
}

// GoString implements [fmt.GoStringer] with the output of [UserInfo.String].
func (u UserInfo) GoString() string {
	return u.String()
}

// UserInfoOption changes one call of [Client.UserInfo]. There are none yet.
type UserInfoOption func(*userInfoOptions) error

type userInfoOptions struct{}

// UserInfo requests the claims of the end user of a result from the UserInfo endpoint, following
// OpenID Connect Core 1.0 Section 5.3. The 'sub' claim of the response must be that of the ID Token of the result.
//
// The response must be plain JSON, or when [Config.UserInfoSigningAlg] is set a JWT signed with that algorithm. With
// [Config.UserInfoEncryption] that JWT must also be encrypted, and otherwise it must not be. A JWT which is explicitly of
// another kind, such as a logout token or a JWT access token, is refused.
//
// A signed response must have the 'iss' and 'aud' claims, as Section 5.3.2 requires, which name the issuer and the client.
// [Config.AllowIncompleteUserInfo] accepts one without them. One whose 'exp' has passed or whose 'nbf' is in the future is
// refused, with [Config.Leeway], and neither is required.
//
// An access token of type 'DPoP' is sent with a proof of the key of Token.DPoPThumbprint, which is obtained from
// [Config.DPoP] after the check of the metadata and before the other keys, RFC 9449 Section 7. A missing or other key
// is [ErrDPoPKeyMissing], and a failure to obtain it is [ErrKeysUnavailable]. The algorithms which the metadata
// advertises for proofs are those of the token endpoint, and are not checked here. When the server asks for a nonce, as
// [NewHTTPClient] describes, the request is repeated once with it, and these nonces are kept apart from those of the
// token endpoint. Any other token is sent as a Bearer one, without a proof. For what a Transport which repeats requests
// does to proofs, see [NewHTTPClient].
//
// A result which is not one of this client is [ErrResultInvalid], as is one without an access token, with one of
// another type than 'Bearer' or 'DPoP', or with a 'DPoP' token which has no thumbprint. One without an ID Token is
// [ErrIDTokenMissing], and one with a 'DPoP' token when there is no [Config.DPoP] is [ErrDPoPKeyMissing]. These make no
// request. An authorization server without a UserInfo endpoint is [ErrEndpointMissing], and one which does not
// advertise the encryption algorithms is [ErrMetadataUnsupported]. A response which is not successful is a
// [ServerError], of the 'WWW-Authenticate' header or else of the body. When the endpoint requires another authentication
// of the end user that is [ErrAuthenticationUnmet], and ServerError.StepUp has what [WithStepUp] can request. One for another subject is [ErrUserInfoSubjectMismatch], and any other unusable response is
// [ErrResponseInvalid]. One which cannot be decrypted is also [ErrDecryptionFailed]. Keys for a signed or encrypted
// response which cannot be obtained are [ErrKeysUnavailable] too; the decryption keys are obtained before the access token
// is sent.
func (c *Client) UserInfo(ctx context.Context, result *Result, opts ...UserInfoOption) (*UserInfo, error) {
	options := &userInfoOptions{}

	for _, opt := range opts {
		if err := opt(options); err != nil {
			return nil, err
		}
	}

	if err := c.checkResult(result); err != nil {
		return nil, err
	}

	if result.IDToken == nil {
		return nil, fmt.Errorf("%w: the result has none to compare the subject with", ErrIDTokenMissing)
	}

	if err := c.checkAccessToken(result.Token); err != nil {
		return nil, err
	}

	resolved, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}

	response, err := c.requestUserInfo(ctx, resolved, result.Token)
	if err != nil {
		return nil, err
	}

	claims, err := c.userInfoClaims(ctx, resolved, response)
	if err != nil {
		return nil, err
	}

	// OpenID Connect Core 1.0 Section 5.3.2 requires an exact match, else the response must not be used.
	switch subject := claims.Subject(); {
	case subject == "":
		return nil, fmt.Errorf("%w: the userinfo response has no subject", ErrResponseInvalid)
	// ASVS v5.0.0-10.5.2: the claims must be about the end user of the ID Token.
	case subject != result.IDToken.Claims.Subject():
		return nil, ErrUserInfoSubjectMismatch
	}

	return &UserInfo{Claims: claims}, nil
}

func isDPoPToken(token Token) bool {
	return strings.EqualFold(token.TokenType, tokenTypeDPoP)
}

func (c *Client) checkAccessToken(token Token) error {
	switch {
	case token.AccessToken == "":
		return fmt.Errorf("%w: there is no access token", ErrResultInvalid)
	case isDPoPToken(token):
		return c.checkDPoPConfigured(token.DPoPThumbprint)
	// OAuth 2.0 Section 7.1: a token of a type which is not known is not used.
	case token.TokenType != "" && !strings.EqualFold(token.TokenType, tokenTypeBearer):
		return fmt.Errorf("%w: the access token type is not supported", ErrResultInvalid)
	default:
		return nil
	}
}

func (c *Client) requestUserInfo(ctx context.Context, resolved *resolvedMetadata, token Token) (*httpResponse, error) {
	endpoint := resolved.endpoint(EndpointUserInfo)
	if endpoint == "" {
		return nil, fmt.Errorf("%w: there is no userinfo endpoint", ErrEndpointMissing)
	}

	signed := c.config.UserInfoSigningAlg != ""

	// The token is not sent when the response could not be decrypted or verified.
	if signed {
		if err := checkEncryptionSupport("userinfo", c.config.UserInfoEncryption,
			resolved.metadata.UserInfoEncryptionAlgValuesSupported, resolved.metadata.UserInfoEncryptionEncValuesSupported); err != nil {
			return nil, err
		}
	}

	var key *DPoPKey

	if isDPoPToken(token) {
		var err error

		if key, err = dpopKey(ctx, c.config.DPoP, settingConfigDPoP, token.DPoPThumbprint); err != nil {
			return nil, err
		}
	}

	accept := contentTypeJSON

	if signed {
		if resolved.keysErr != nil {
			return nil, resolved.keysErr
		}

		if err := c.prepareDecryption(ctx, c.config.UserInfoEncryption); err != nil {
			return nil, err
		}

		accept = contentTypeJWT
	}

	response, err := c.sendUserInfo(ctx, endpoint, accept, token.AccessToken, key, "")
	if err == nil && key != nil {
		// The retry has the nonce of this response, not the one which is kept by now.
		if nonce := nonceToRepeatWith(response.Status, response.Header); nonce != "" {
			response, err = c.sendUserInfo(ctx, endpoint, accept, token.AccessToken, key, nonce)
		}
	}

	if err != nil {
		return nil, err
	}

	if response.Status != http.StatusOK {
		return nil, newBearerError(EndpointUserInfo, response, key != nil)
	}

	return response, nil
}

func newBearerError(endpoint Endpoint, response *httpResponse, dpop bool) *ServerError {
	serverError := newServerError(endpoint, response)

	// OpenID Connect Core 1.0 Section 5.3.3: an error is read from the WWW-Authenticate header as for a Bearer token.
	failed, ok := errorChallenge(response.Header, dpop)
	if !ok {
		return serverError
	}

	text := func(name string) string { return SanitizeServerText(strings.Join(failed.params[name], "")) }

	if code := text(paramError); code != serverError.Code {
		serverError = &ServerError{Endpoint: serverError.Endpoint, StatusCode: serverError.StatusCode, Code: code}
	}

	serverError.Description = cmp.Or(text(paramErrorDescription), serverError.Description)
	serverError.URI = cmp.Or(text(paramErrorURI), serverError.URI)
	serverError.StepUp = failed.stepUp()

	return serverError
}

func (c *Client) sendUserInfo(ctx context.Context, endpoint, accept, accessToken string, key *DPoPKey, nonce string) (*httpResponse, error) {
	// OpenID Connect Core 1.0 Section 5.3.1: the request uses the recommended GET method.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create the %s endpoint request: %w", EndpointUserInfo, redactRequestError(err))
	}

	req.Header.Set(headerAccept, accept)

	if key == nil {
		// OpenID Connect Core 1.0 Section 5.3.1: the access token is sent as a Bearer token in the Authorization
		// header.
		// OAuth 2.0 Bearer Section 2.1, OAuth 2.1 Section 5.1.1: the token is sent in the 'Authorization' header, and
		// never in the URL.
		req.Header.Set(headerAuthorization, tokenTypeBearer+" "+accessToken)
	} else if err = proveRequest(req, key, c.userInfoNonces, c.config.Clock(), c.config.Rand, accessToken, nonce); err != nil {
		return nil, fmt.Errorf("failed to prove the %s endpoint request: %w", EndpointUserInfo, err)
	}

	response, err := doRequest(c.http.credentialed, req, limitUserInfo, true)
	if err != nil {
		return nil, fmt.Errorf("the %s endpoint request failed: %w", EndpointUserInfo, err)
	}

	if key != nil {
		c.userInfoNonces.keep(req.URL, response.Header)
	}

	return response, nil
}

func (c *Client) userInfoClaims(ctx context.Context, resolved *resolvedMetadata, response *httpResponse) (Claims, error) {
	alg := c.config.UserInfoSigningAlg

	expected := contentTypeJSON
	if alg != "" {
		// OpenID Connect Core 1.0 Section 5.3.2: a signed response must have the content type application/jwt.
		expected = contentTypeJWT
	}

	payload, typ, err := c.openResponse(ctx, resolved, EndpointUserInfo, response, expected, c.config.UserInfoEncryption, alg)
	if err != nil {
		return nil, err
	}

	var claims Claims

	// This package refuses duplicate members and trailing data. The error is not included as it may quote the response. A
	// null leaves no claims, so it is refused for having no subject.
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("%w: the userinfo response is not a json object", ErrResponseInvalid)
	}

	if alg != "" {
		if err := c.checkSignedUserInfo(typ, claims); err != nil {
			return nil, err
		}
	}

	return claims, nil
}

func (c *Client) checkSignedUserInfo(typ string, claims Claims) error {
	if err := checkTokenKind(typ, claims); err != nil {
		return fmt.Errorf("%w: %w", ErrResponseInvalid, err)
	}

	issuer, hasIssuer := claims[claimIssuer]
	_, hasAudience := claims[claimAudience]

	// OpenID Connect Core 1.0 Section 5.3.2: a signed response must have both the 'iss' and 'aud' claims.
	if !c.config.AllowIncompleteUserInfo && (!hasIssuer || !hasAudience) {
		return fmt.Errorf("%w: the signed userinfo response does not have both an 'iss' and an 'aud' claim", ErrResponseInvalid)
	}

	// OpenID Connect Core 1.0 Section 5.3.2: the 'iss' claim must be the issuer of the server.
	if hasIssuer && issuer != c.config.Issuer {
		return fmt.Errorf("%w: the userinfo response is of another issuer", ErrResponseInvalid)
	}

	if hasAudience {
		// An audience which cannot be read has no values.
		// ASVS v5.0.0-9.2.3: the response must be for this client.
		// OpenID Connect Core 1.0 Section 5.3.2: the 'aud' claim must contain the client ID.
		if audience, _ := claims.Audience(); !slices.Contains(audience, c.config.ClientID) {
			return fmt.Errorf("%w: the userinfo response is for another audience", ErrResponseInvalid)
		}
	}

	return c.checkUserInfoLifetime(claims)
}

func (c *Client) checkUserInfoLifetime(claims Claims) error {
	now := c.config.Clock()

	// ASVS v5.0.0-9.2.1: a validity time span which is present is enforced.
	if _, present := claims[claimExpiry]; present {
		if err := checkExpiry(claims, now, c.config.Leeway); err != nil {
			return fmt.Errorf("%w: %w", ErrResponseInvalid, err)
		}
	}

	if err := checkNotBefore(claims, now, c.config.Leeway); err != nil {
		return fmt.Errorf("%w: %w", ErrResponseInvalid, err)
	}

	return nil
}
