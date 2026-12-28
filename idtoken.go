// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"
)

// IDToken is an ID Token which has been validated.
//
// Warning: an IDToken marshals the token and every claim to JSON, so that it can be stored. It is redacted when it is
// formatted or is itself the value which is logged, but a struct, slice or map which has one must not be logged with a
// JSON handler.
type IDToken struct {
	// Raw is the token as it was received, or the signed token inside when it was encrypted, which is what an
	// 'id_token_hint' needs.
	Raw string `json:"raw"`

	// Claims are the claims of the verified payload.
	Claims Claims `json:"claims"`
}

func (t *IDToken) clone() *IDToken {
	if t == nil {
		return nil
	}

	claims, _ := cloneValue(map[string]any(t.Claims)).(map[string]any)

	return &IDToken{Raw: t.Raw, Claims: claims}
}

// Format implements [fmt.Formatter], writing the output of [IDToken.String] for every verb, so that no verb prints the
// token or its other claims.
func (t IDToken) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, t.String())
}

// LogValue implements [slog.LogValuer] with the output of [IDToken.String]. A JSON handler would otherwise write every
// field.
func (t IDToken) LogValue() slog.Value {
	return slog.StringValue(t.String())
}

// String implements [fmt.Stringer]. It has only the issuer and subject, also of a token which was encrypted, so a log
// then has the subject which [Config.IDTokenEncryption] hides on the way.
func (t IDToken) String() string {
	return "IDToken{iss: " + SanitizeServerText(t.Claims.Issuer()) + ", sub: " + SanitizeServerText(t.Claims.Subject()) + "}"
}

// GoString implements [fmt.GoStringer] with the output of [IDToken.String].
func (t IDToken) GoString() string {
	return t.String()
}

// IDTokenOptions are what an ID Token must match, in addition to the configuration of the [Client]. It holds secrets,
// and is redacted when it is formatted or is itself the value which is logged.
type IDTokenOptions struct {
	// Nonce is the nonce of the authorization request, which the 'nonce' claim must equal.
	Nonce string

	// SkipNonce permits an empty Nonce, for a token which answers no request with a nonce. A Nonce which is not empty is
	// compared regardless.
	SkipNonce bool

	// AccessToken is the access token issued with the ID Token. It is required when there is an 'at_hash' claim.
	AccessToken string

	// State is the 'state' of the authorization request, whose hash an 's_hash' claim must be. The claim is not checked when
	// this is empty.
	State string

	// AuthTimeNotBefore is the earliest acceptable 'auth_time', which is then a required claim. The leeway of the client is
	// applied. When this is zero the claim may be absent, but one which is not a number or is in the future is refused,
	// unless [Config.AllowInvalidAuthTime] is set, which has no effect with this.
	AuthTimeNotBefore time.Time

	// RequiredACR are the acceptable values of the 'acr' claim. It is not checked when empty.
	RequiredACR []string

	// RequireAuthTime requires an 'auth_time' claim, however long ago it is.
	RequireAuthTime bool

	// RequiredSubject is what the 'sub' claim must equal. It is not checked when empty.
	RequiredSubject string

	loginRequested time.Time

	answer *authorizationAnswer

	noNonce bool

	direct bool
}

// Format implements [fmt.Formatter], writing the output of [IDTokenOptions.String] for every verb, so that no verb
// prints the nonce, access token or state.
func (o IDTokenOptions) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, o.String())
}

// LogValue implements [slog.LogValuer] with the output of [IDTokenOptions.String]. A JSON handler would otherwise write
// every field.
func (o IDTokenOptions) LogValue() slog.Value {
	return slog.StringValue(o.String())
}

// String implements [fmt.Stringer]. It has neither the nonce, the access token, the state nor the subject, so that it is
// safe to log.
func (o IDTokenOptions) String() string {
	notBefore := "unset"
	if !o.AuthTimeNotBefore.IsZero() {
		notBefore = o.AuthTimeNotBefore.Format(time.RFC3339)
	}

	return "IDTokenOptions{skip_nonce: " + strconv.FormatBool(o.SkipNonce) + ", auth_time_not_before: " + notBefore +
		", required_acr: [" + strings.Join(o.RequiredACR, " ") + "], require_auth_time: " + strconv.FormatBool(o.RequireAuthTime) + "}"
}

// GoString implements [fmt.GoStringer] with the output of [IDTokenOptions.String].
func (o IDTokenOptions) GoString() string {
	return o.String()
}

// ValidateIDToken verifies the signature of an ID Token and validates its claims, following
// OpenID Connect Core 1.0 Section 3.1.3.7. The token must be a compact JWS signed with the algorithm selected for the
// authorization server, by one of its keys, or with [Config.IDTokenMAC] by the client secret. With [Config.IDTokenEncryption] it must be a compact JWE with
// that JWS inside, and otherwise it must not be encrypted.
//
// A token with an audience besides the client is refused, unless [Config.TrustedAudiences] has it and the 'azp' claim
// names the client.
//
// A claim which is invalid is [ErrClaimInvalid], which is also [ErrACRUnmet] or [ErrAuthenticationTooOld], and then
// [ErrAuthenticationUnmet], when the end user may meet the requirement by signing in again. A token which cannot be
// decrypted is [ErrDecryptionFailed] and one which cannot be verified is [ErrSignatureInvalid] or [ErrKeyNotFound].
// Verification or decryption keys which cannot be obtained are [ErrKeysUnavailable], which says nothing about the token. An
// empty Nonce without SkipNonce is [ErrOptionInvalid].
//
// An 'auth_time' which is not a number or is in the future is refused, also when nothing requires the claim, unless
// [Config.AllowInvalidAuthTime] is set. A token which was issued longer ago than [Config.TokenAgeLimit] is refused, also
// when it has not expired.
func (c *Client) ValidateIDToken(ctx context.Context, raw string, opts IDTokenOptions) (*IDToken, error) {
	return c.validateIDToken(ctx, raw, opts, nil)
}

func (c *Client) validateIDToken(ctx context.Context, raw string, opts IDTokenOptions, first func(Claims) error) (*IDToken, error) {
	if opts.Nonce == "" && !opts.SkipNonce {
		return nil, fmt.Errorf("%w: a nonce is required unless it is skipped", ErrOptionInvalid)
	}

	resolved, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}

	// These are only refused by the discovery itself when the scopes include 'openid'.
	if err = cmp.Or(resolved.idTokenAlgErr, resolved.idTokenKeysErr); err != nil {
		return nil, err
	}

	if c.config.IDTokenEncryption.Alg != "" {
		// OpenID Connect Core 1.0 Section 3.1.3.7: the ID Token is decrypted when encryption was agreed, and one which
		// is not encrypted is refused.
		if raw, err = c.decrypt(ctx, raw, c.config.IDTokenEncryption); err != nil {
			return nil, refusedIDToken(err)
		}
	}

	claims, err := c.idTokenClaims(ctx, resolved, raw, opts, first)
	if err != nil {
		return nil, refusedIDToken(err)
	}

	return &IDToken{Raw: raw, Claims: claims}, nil
}

func refusedIDToken(err error) error {
	return fmt.Errorf("the id token was refused: %w", err)
}

func (c *Client) idTokenClaims(ctx context.Context, resolved *resolvedMetadata, raw string, opts IDTokenOptions, first func(Claims) error) (Claims, error) {
	// ASVS v5.0.0-6.8.2: no claim is read before the signature is verified.
	// OpenID Connect Core 1.0 Section 3.1.3.7: the signature is always verified, also when the ID Token came from the
	// token endpoint.
	payload, typ, err := c.verifyIDTokenJWS(ctx, resolved, raw, opts.direct)
	if err != nil {
		return nil, err
	}

	claims, err := parseClaims(payload)
	if err != nil {
		return nil, err
	}

	if err = checkTokenKind(typ, claims); err != nil {
		return nil, err
	}

	if first != nil {
		if err = first(claims); err != nil {
			return nil, err
		}
	}

	if err = c.checkClaims(claims, resolved.idTokenAlg, opts); err != nil {
		return nil, err
	}

	return claims, nil
}

func parseClaims(payload []byte) (Claims, error) {
	var claims Claims

	// This package refuses duplicate members and trailing data. The error is not included as it may quote the payload.
	// ASVS v5.0.0-1.5.3: a repeated member is refused, which parsers read differently.
	if err := json.Unmarshal(payload, &claims); err != nil || claims == nil {
		return nil, fmt.Errorf("%w: the payload is not a json object", ErrClaimInvalid)
	}

	return claims, nil
}

func checkTokenKind(typ string, claims Claims) error {
	// ASVS v5.0.0-9.2.2: a token of another kind is refused.
	switch typ {
	case jwtTypeAccessToken, jwtTypeLogout, jwtTypeSecurityEvent, jwtTypeIntrospection:
		return fmt.Errorf("%w: the 'typ' header is that of another kind of token", ErrClaimInvalid)
	}

	events, _ := claims[claimEvents].(map[string]any)

	// OpenID Connect Back-Channel Logout 1.0 Section 4.1: a Logout Token is not accepted as an ID Token, by its
	// 'events' claim.
	if _, ok := events[eventBackChannelLogout]; ok {
		return claimError(claimEvents, "is that of a logout token")
	}

	return nil
}

func (c *Client) checkClaims(claims Claims, alg SigningAlg, opts IDTokenOptions) error {
	now := c.config.Clock()

	for _, check := range []func() error{
		// ASVS v5.0.0-10.2.2: the token response must be from the expected issuer.
		func() error { return c.checkIDTokenIssuer(claims) },
		// ASVS v5.0.0-10.5.2: the end user is identified by 'sub', within the issuer.
		func() error { return checkSubject(claims) },
		func() error { return checkRequiredSubject(claims, opts.RequiredSubject) },
		func() error {
			// ASVS v5.0.0-10.5.4: the token must be for this client.
			return checkAudience(claims, c.config.ClientID, c.config.TrustedAudiences, c.config.IDTokenEncryption.Alg != "")
		},
		// ASVS v5.0.0-9.2.1: 'exp' and 'nbf' are enforced.
		func() error { return c.checkLifetime(claims, now) },
		// ASVS v5.0.0-10.5.1: the 'nonce' must be that of the request.
		func() error { return cmp.Or(checkNonce(claims, opts.Nonce), checkUnaskedNonce(claims, opts.noNonce)) },
		func() error {
			if opts.answer != nil {
				return checkAnswerHashes(claims, alg, opts.answer)
			}

			return checkAccessTokenHash(claims, alg, opts.AccessToken)
		},
		func() error {
			return checkStateHash(claims, alg, opts.State, c.config.RequireStateHash && opts.answer != nil)
		},
		// ASVS v5.0.0-6.8.4: what was required of the authentication, by 'auth_time' and 'acr', is checked.
		func() error { return c.checkAuthTime(claims, opts, now) },
		func() error { return checkACR(claims, opts.RequiredACR) },
	} {
		if err := check(); err != nil {
			return err
		}
	}

	return nil
}

func claimError(name, reason string) error {
	return fmt.Errorf("%w: the '%s' claim %s", ErrClaimInvalid, name, reason)
}

func checkIssuer(claims Claims, expected string) error {
	// OpenID Connect Core 1.0 Section 3.1.3.7: the 'iss' claim must be exactly the configured issuer.
	// OpenID Connect Discovery 1.0 Section 4.3: the 'iss' claim must be identical to the issuer of the metadata.
	if actual := claims.Issuer(); actual != expected {
		return claimError(claimIssuer, fmt.Sprintf("%q is not %q", SanitizeServerText(actual), expected))
	}

	return nil
}

func (c *Client) checkIDTokenIssuer(claims Claims) error {
	err := checkIssuer(claims, c.config.Issuer)
	if err != nil && c.config.IDTokenEncryption.Alg != "" {
		return claimError(claimIssuer, "is not the issuer")
	}

	return err
}

func checkSubject(claims Claims) error {
	// OpenID Connect Core 1.0 Section 2: the 'sub' claim is required and cannot be longer than 255 bytes.
	if subject := claims.Subject(); subject == "" || len(subject) > maxSubjectBytes {
		return claimError(ClaimSubject, "is not a string of 1 to 255 bytes")
	}

	return nil
}

func checkAudienceContains(claims Claims, clientID string) error {
	audience, ok := claims.Audience()
	// OpenID Connect Core 1.0 Section 3.1.3.7: the 'aud' claim must contain the client ID.
	if !ok || !slices.Contains(audience, clientID) {
		return claimError(claimAudience, fmt.Sprintf("does not contain the client id %q", clientID))
	}

	return nil
}

func checkAudience(claims Claims, clientID string, trusted []string, encrypted bool) error {
	if err := checkTrustedAudience(claims, clientID, trusted, encrypted); err != nil {
		return err
	}

	// OpenID Connect Core 1.0 Section 3.1.3.7: the 'azp' claim must be the client ID when there are several audiences.
	if audience, _ := claims.Audience(); len(audience) > 1 && claims.String(claimAuthorizedParty) != clientID {
		return claimError(claimAuthorizedParty, fmt.Sprintf("is not the client id %q, and there are other audiences", clientID))
	}

	return nil
}

func checkTrustedAudience(claims Claims, clientID string, trusted []string, encrypted bool) error {
	if err := checkAudienceContains(claims, clientID); err != nil {
		return err
	}

	audience, _ := claims.Audience()

	for _, other := range audience {
		switch {
		// OpenID Connect Core 1.0 Section 3.1.3.7: an audience which the client does not trust is refused.
		case other == clientID, slices.Contains(trusted, other):
		case encrypted:
			return claimError(claimAudience, "has an audience which is not trusted")
		default:
			return claimError(claimAudience, fmt.Sprintf("has the audience %q, which is not trusted", SanitizeServerText(other)))
		}
	}

	return nil
}

func (c *Client) checkLifetime(claims Claims, now time.Time) error {
	leeway, limit := c.config.Leeway, c.config.TokenAgeLimit

	if err := checkExpiry(claims, now, leeway); err != nil {
		return err
	}

	issued, err := checkIssuedAt(claims, now, leeway)

	switch {
	case err != nil:
		return err
	// OpenID Connect Core 1.0 Section 3.1.3.7: a token which was issued too far away from the current time is refused.
	case limit >= 0 && issued.Before(now.Add(-limit).Add(-leeway)):
		return claimError(claimIssuedAt, "is too long ago")
	}

	return checkNotBefore(claims, now, leeway)
}

func checkExpiry(claims Claims, now time.Time, leeway time.Duration) error {
	expiry, ok := claims.Time(claimExpiry)

	switch {
	case !ok:
		return claimError(claimExpiry, "is not a numeric date")
	// OpenID Connect Core 1.0 Section 3.1.3.7: the current time must be before the 'exp' claim, with a small leeway.
	case !now.Add(-leeway).Before(expiry):
		return claimError(claimExpiry, "has passed")
	}

	return nil
}

func checkIssuedAt(claims Claims, now time.Time, leeway time.Duration) (time.Time, error) {
	issued, ok := claims.Time(claimIssuedAt)

	switch {
	case !ok:
		return time.Time{}, claimError(claimIssuedAt, "is not a numeric date")
	// OpenID Connect Core 1.0 Section 3.1.3.7: an 'iat' claim in the future is refused.
	case issued.After(now.Add(leeway)):
		return time.Time{}, claimError(claimIssuedAt, "is in the future")
	}

	return issued, nil
}

func checkNotBefore(claims Claims, now time.Time, leeway time.Duration) error {
	if _, present := claims[claimNotBefore]; !present {
		return nil
	}

	notBefore, ok := claims.Time(claimNotBefore)

	switch {
	case !ok:
		return claimError(claimNotBefore, "is not a numeric date")
	case notBefore.After(now.Add(leeway)):
		return claimError(claimNotBefore, "is in the future")
	}

	return nil
}

func checkNonce(claims Claims, expected string) error {
	// ASVS v5.0.0-11.2.4: secrets are compared in constant time.
	// OpenID Connect Core 1.0 Section 3.1.3.7: the nonce claim must be the nonce which was sent.
	// RFC 9700 Section 4.5.3.2: the 'nonce' of the ID Token must be that of the request, against an injected code.
	if expected != "" && subtle.ConstantTimeCompare([]byte(claims.String(claimNonce)), []byte(expected)) != 1 {
		return claimError(claimNonce, "is absent or does not match")
	}

	return nil
}

func checkUnaskedNonce(claims Claims, refused bool) error {
	// OpenID Connect Core 1.0 Section 2: a nonce claim is refused when no nonce was sent.
	if value := claims[claimNonce]; refused && value != nil && value != "" {
		return claimError(claimNonce, "is there although none was sent")
	}

	return nil
}

func checkAccessTokenHash(claims Claims, alg SigningAlg, accessToken string) error {
	value, present := claims[claimAccessTokenHash]

	switch hash, ok := value.(string); {
	case !present:
		return nil
	case ok && hash != "" && accessToken == "":
		return claimError(claimAccessTokenHash, "cannot be checked without an access token")
	default:
		// OpenID Connect Core 1.0 Section 3.1.3.8: an 'at_hash' claim must match the access token.
		return checkTokenHash(claims, claimAccessTokenHash, alg, accessToken)
	}
}

func checkStateHash(claims Claims, alg SigningAlg, state string, required bool) error {
	if _, present := claims[claimStateHash]; !required && (!present || state == "") {
		return nil
	}

	// FAPI 1.0 Part 2: Advanced Section 5.2.3.1: the 's_hash' claim must match the 'state' of the authorization response.
	return checkTokenHash(claims, claimStateHash, alg, state)
}

func checkTokenHash(claims Claims, claim string, alg SigningAlg, token string) error {
	hash := claims.String(claim)
	expected, supported := tokenHash(alg, token)

	switch {
	case hash == "":
		return claimError(claim, "is not a non-empty string")
	case !supported:
		return claimError(claim, "cannot be checked with the signing algorithm")
	// RFC 9700 Section 4.6.1: a token which the ID Token was not issued with is refused, against an injected token.
	case subtle.ConstantTimeCompare([]byte(hash), []byte(expected)) != 1:
		return claimError(claim, "does not match the value which it was issued with")
	}

	return nil
}

func tokenHash(alg SigningAlg, token string) (string, bool) {
	var sum []byte

	// OpenID Connect Core 1.0 Section 3.1.3.6: the hash algorithm is that of the signing algorithm of the ID Token.
	switch alg {
	case SigningAlgRS256, SigningAlgPS256, SigningAlgES256, SigningAlgHS256:
		digest := sha256.Sum256([]byte(token))
		sum = digest[:]
	case SigningAlgRS384, SigningAlgPS384, SigningAlgES384, SigningAlgHS384:
		digest := sha512.Sum384([]byte(token))
		sum = digest[:]
	// OpenID Connect Token Hash Algorithm Implementer's Guide 1.0 Section 2: Ed25519 uses SHA-512, and no other EdDSA
	// curve is supported.
	case SigningAlgRS512, SigningAlgPS512, SigningAlgES512, SigningAlgHS512, SigningAlgEdDSA, SigningAlgEd25519:
		digest := sha512.Sum512([]byte(token))
		sum = digest[:]
	case SigningAlgMLDSA44, SigningAlgMLDSA65, SigningAlgMLDSA87:
		sum = sha3.SumSHAKE256([]byte(token), tokenHashSHAKE256Size)
	default:
		return "", false
	}

	// OpenID Connect Core 1.0 Section 3.1.3.6: the value is the left-most half of the hash, encoded with base64url.
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2]), true
}

func (c *Client) checkAuthTime(claims Claims, opts IDTokenOptions, now time.Time) error {
	bounded := !opts.AuthTimeNotBefore.IsZero()
	required := bounded || opts.RequireAuthTime

	if claims[ClaimAuthTime] == nil && !required {
		return nil
	}

	authenticated, ok := claims.Time(ClaimAuthTime)
	if !ok {
		if c.config.AllowInvalidAuthTime && !required {
			return nil
		}

		// OpenID Connect Core 1.0 Section 2: the 'auth_time' claim must be a number, and be there when 'max_age' or an
		// essential claim requires it.
		return claimError(ClaimAuthTime, "is not a numeric date")
	}

	switch {
	// OpenID Connect Core 1.0 Section 3.1.3.7: an authentication which is older than the requested 'max_age' is
	// refused.
	case bounded && authenticated.Before(opts.AuthTimeNotBefore.Add(-c.config.Leeway)):
		return &unmetError{err: claimError(ClaimAuthTime, "is too long ago"), reason: ErrAuthenticationTooOld}
	// ASVS v5.0.0-7.6.1: a server which was asked to authenticate the end user again, and shows that it did not, is refused.
	// OpenID Connect Core 1.0 Section 3.1.2.3: 'prompt=login' must have authenticated the end user again, so an earlier
	// 'auth_time' is refused.
	case !opts.loginRequested.IsZero() && !c.config.AllowIgnoredLoginPrompt && authenticated.Before(opts.loginRequested.Add(-c.config.Leeway)):
		return &unmetError{err: claimError(ClaimAuthTime, "is before the login which was requested"), reason: ErrAuthenticationTooOld}
	case (bounded || !c.config.AllowInvalidAuthTime) && authenticated.After(now.Add(c.config.Leeway)):
		return claimError(ClaimAuthTime, "is in the future")
	}

	return nil
}

func checkRequiredSubject(claims Claims, required string) error {
	// OpenID Connect Core 1.0 Section 3.1.2.2: an ID Token for another end user than the requested one is refused.
	if required != "" && claims.Subject() != required {
		return claimError(ClaimSubject, "is not the required value")
	}

	return nil
}

func checkACR(claims Claims, required []string) error {
	if len(required) == 0 {
		return nil
	}

	// OpenID Connect Core 1.0 Section 3.1.3.7: the 'acr' claim must be one of the values which the caller requires.
	if acr := claims.ACR(); acr == "" || !slices.Contains(required, acr) {
		return &unmetError{err: claimError(ClaimACR, "is not one of the required values"), reason: ErrACRUnmet}
	}

	return nil
}
