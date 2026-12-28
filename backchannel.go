// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// LogoutToken says whose sessions to end, as a Logout Token of OpenID Connect Back-Channel Logout 1.0 which has been
// validated does.
//
// Warning: a LogoutToken marshals its session ID and every claim to JSON, so that it can be queued. It is redacted when
// it is formatted or is itself the value which is logged, but a struct, slice or map which has one must not be logged
// with a JSON handler.
type LogoutToken struct {
	// Version is the version of this format, which is 1. The program which takes the token from a queue may be of another
	// release than the one which put it there, so it must refuse a version which it does not know.
	Version int `json:"version"`

	// Issuer is the 'iss' claim. A Subject and a SessionID are unique only within it.
	Issuer string `json:"issuer"`

	// Subject is the 'sub' claim, and is empty when the token has none. SessionID is then not empty.
	Subject string `json:"subject"`

	// SessionID is the 'sid' claim, and is empty when the token has none. Subject is then not empty. See
	// [Client.BackChannelLogout] for which sessions to end.
	SessionID string `json:"session_id"`

	// Claims are the claims of the verified payload.
	Claims Claims `json:"claims"`
}

// Format implements [fmt.Formatter], writing the output of [LogoutToken.String] for every verb, so that no verb prints
// the session ID or the other claims.
func (t LogoutToken) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, t.String())
}

// LogValue implements [slog.LogValuer] with the output of [LogoutToken.String]. A JSON handler would otherwise write
// every field.
func (t LogoutToken) LogValue() slog.Value {
	return slog.StringValue(t.String())
}

// String implements [fmt.Stringer]. It has only the issuer and subject, also of a token which was encrypted, so a log
// then has the subject which [Config.IDTokenEncryption] hides on the way.
func (t LogoutToken) String() string {
	return "LogoutToken{iss: " + SanitizeServerText(t.Issuer) + ", sub: " + SanitizeServerText(t.Subject) + "}"
}

// GoString implements [fmt.GoStringer] with the output of [LogoutToken.String].
func (t LogoutToken) GoString() string {
	return t.String()
}

// LogoutTokenFromRequest returns the Logout Token of a back-channel logout request, for [Client.BackChannelLogout]. The
// request must be a POST with the content type 'application/x-www-form-urlencoded', and its body, which may be at most
// 64 KiB, must have one 'logout_token' parameter which is not empty. Only the body is read, and its other parameters
// are ignored, as is the query.
//
// Every failure is [ErrLogoutTokenInvalid], for which the answer is 400. A body which is too large is also
// [ErrResponseTooLarge]. As with [CallbackParameters], nothing must have read the body before.
func LogoutTokenFromRequest(r *http.Request) (string, error) {
	switch {
	// OpenID Connect Back-Channel Logout 1.0 Section 2.5: the request is a POST.
	case r.Method != http.MethodPost:
		return "", fmt.Errorf("%w: the method of the logout request must be POST", ErrLogoutTokenInvalid)
	// OpenID Connect Back-Channel Logout 1.0 Section 2.5: the body has the encoding of a form.
	case !isForm(r):
		return "", fmt.Errorf("%w: the content type of the logout request must be %s", ErrLogoutTokenInvalid, contentTypeForm)
	}

	body, err := readFormBody(r)

	switch {
	case err != nil:
		return "", fmt.Errorf("%w: the logout request cannot be read: %w", ErrLogoutTokenInvalid, err)
	case int64(len(body)) > limitCallback:
		return "", fmt.Errorf("%w: %w: the limit is %d bytes", ErrLogoutTokenInvalid, ErrResponseTooLarge, limitCallback)
	}

	// The error is not included as it may quote a parameter.
	parameters, err := url.ParseQuery(string(body))
	if err != nil {
		return "", fmt.Errorf("%w: the logout request cannot be parsed", ErrLogoutTokenInvalid)
	}

	return LogoutTokenFromValues(parameters)
}

// LogoutTokenFromValues is [LogoutTokenFromRequest] for an application whose requests are not a [http.Request], such as one
// which uses fasthttp. The parameters are those of the body, never those of the query, with every repetition.
//
// The caller makes the other checks itself: the method, which must be POST, the content type, which must be
// 'application/x-www-form-urlencoded', and a limit on the size. [url.ParseQuery] of a copy of the raw body refuses what is
// malformed, which the parser of another server may accept.
func LogoutTokenFromValues(parameters url.Values) (string, error) {
	tokens := parameters[paramLogoutToken]
	// OpenID Connect Back-Channel Logout 1.0 Section 2.5: the 'logout_token' parameter is required, and others are
	// ignored.
	if len(tokens) != 1 || tokens[0] == "" {
		return "", fmt.Errorf("%w: the logout request must have one %s parameter", ErrLogoutTokenInvalid, paramLogoutToken)
	}

	return tokens[0], nil
}

// UnverifiedLogoutTokenTarget returns the 'iss' and 'aud' claims of a Logout Token without verifying it, for an application
// whose clients share one back-channel logout URI. They only say which [Client] to give the token to: the one with that
// [Config.Issuer], and a [Config.ClientID] which the audience has. [Client.BackChannelLogout] of it then verifies the
// token, and both claims with it.
//
// Warning: anyone can write these values. Only compare them with those of the clients which the application has. Never
// make a [Client] or a request from them, or end a session because of them.
//
// A token which cannot be read, or has no issuer or audience, is [ErrLogoutTokenInvalid], for which the answer is 400. So
// is one which is encrypted, as only the client which has the key can read it. Such a client needs a URI of its own.
func UnverifiedLogoutTokenTarget(raw string) (issuer string, audience []string, err error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", nil, fmt.Errorf("%w: it is not a compact jws", ErrLogoutTokenInvalid)
	}

	// The errors are not included as they may quote the token.
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", nil, fmt.Errorf("%w: the payload cannot be decoded", ErrLogoutTokenInvalid)
	}

	claims, err := parseClaims(payload)
	if err != nil {
		return "", nil, fmt.Errorf("%w: the payload is not a json object", ErrLogoutTokenInvalid)
	}

	issuer = claims.Issuer()
	audience, _ = claims.Audience()

	if issuer == "" || len(audience) == 0 {
		return "", nil, fmt.Errorf("%w: it must have an issuer and an audience", ErrLogoutTokenInvalid)
	}

	return issuer, audience, nil
}

// BackChannelLogoutOption changes one call of [Client.BackChannelLogout]. There are none yet.
type BackChannelLogoutOption func(*backChannelLogoutOptions) error

type backChannelLogoutOptions struct{}

// BackChannelLogout validates a Logout Token, OpenID Connect Back-Channel Logout 1.0 Section 2.6, and calls end, which
// ends the sessions that it is about. [LogoutTokenFromRequest] and [LogoutTokenFromValues] return the token of a
// request.
//
// The end function ends the sessions which the application has stored with the issuer, subject and 'sid' of the ID
// Token of their login:
//
//   - Every search has the Issuer, as a 'sid' and a 'sub' are unique only within one issuer.
//   - With a SessionID, it ends the session of the issuer which has it. When the token has a Subject too, it also ends
//     the sessions of that issuer and subject which were stored without a session ID.
//   - Without a SessionID, it ends every session of the issuer and Subject.
//   - It never searches with an empty Subject or SessionID.
//
// It must succeed when it finds no session, as the end user may have logged out already, and it must be safe to run
// again, also at the same time: a token is recorded in [Config.LogoutReplay] only after end has succeeded, so that a
// failure, a panic or a process which dies does not lose the logout. A token which is recorded is success, without a
// call of end. An error of end is returned as it is, so it should not wrap [ErrLogoutTokenInvalid]. A panic is not
// recovered. A function which queues the work returns nil once the queue has stored it.
//
// The answer to the server has 'Cache-Control: no-store', and the status:
//
//   - 200 when the error is nil.
//   - 400 when it is [ErrLogoutTokenInvalid], which a token that is sent again would be too.
//   - 503 for every other error, which may pass: the metadata or keys cannot be obtained, the key of the token is not
//     known yet, no key decrypts it, or the store or end failed. OpenID Connect asks for 400 here too, but a server
//     such as authelia.com/provider/oauth2 sends the token again after 503 and never after 400, so the sessions would
//     stay.
//
// The server has no cookie of the end user, so the endpoint must be reachable without a session, and be exempt from
// protection against cross-site requests. Anyone can reach it, and can cause a 503 with a forged token, so it should
// have a rate limit, and its answers must not count when a proxy decides whether to take an instance out of service.
//
// The token is decrypted with [Config.IDTokenEncryption], and then verified with the keys and algorithm of ID Tokens.
// Its 'typ' is 'logout+jwt', or with [Config.AllowUntypedLogoutTokens] also 'JWT' or absent. 'iss', 'aud', 'exp', 'iat'
// and 'nbf' are as for an ID Token, except that other audiences, which [Config.TrustedAudiences] must have, need no
// 'azp'. 'jti' is a string which is not empty, 'events' has the logout event, there is a 'sub', a 'sid' or both, and there is no 'nonce'. A token which is refused is [ErrLogoutTokenInvalid] and also the error
// which [Client.ValidateIDToken] would give, such as [ErrClaimInvalid] or [ErrSignatureInvalid]. With IDTokenEncryption
// that includes [ErrDecryptionFailed] for a token which is not a compact JWE with those algorithms, such as a plain one.
//
// The key of a token may be so new that the key source has not seen it: that of [NewRemoteKeys] asks at most once in 10
// seconds. So [ErrKeyNotFound], and [ErrSignatureInvalid] for a token without a 'kid' which no key verifies, are not
// [ErrLogoutTokenInvalid]. Nor is [ErrDecryptionFailed] for a token which is encrypted as configured and cannot be
// decrypted: this process may not have the new key of the client yet, or a device may have failed for a moment, see
// [DecryptionKeys]. With an encryption of [NewClientSecretEncryption] it is refused, as there is no other key.
//
// An end which is nil is [ErrOptionInvalid].
func (c *Client) BackChannelLogout(ctx context.Context, raw string, end func(ctx context.Context, token LogoutToken) error, opts ...BackChannelLogoutOption) error {
	options := &backChannelLogoutOptions{}

	for _, opt := range opts {
		if err := opt(options); err != nil {
			return err
		}
	}

	if end == nil {
		return fmt.Errorf("%w: a function which ends the sessions is required", ErrOptionInvalid)
	}

	resolved, err := c.resolve(ctx)
	if err != nil {
		return err
	}

	// These are only refused by the discovery itself when the scopes include 'openid'.
	if err = cmp.Or(resolved.idTokenAlgErr, resolved.idTokenKeysErr); err != nil {
		return err
	}

	claims, err := c.logoutTokenClaims(ctx, resolved, raw)
	if err != nil {
		return refusedLogoutToken(err)
	}

	key := replayKey(c.config.Issuer, c.config.ClientID, claims.String(claimID))

	// ASVS v5.0.0-10.5.5: a token which was used ends no session again.
	// OpenID Connect Back-Channel Logout 1.0 Section 2.6: whether a token with the same 'jti' was received is checked,
	// which is optional.
	used, err := c.replay.Used(ctx, key)

	switch {
	case err != nil:
		return fmt.Errorf("failed to find out whether the logout token was used: %w", err)
	case used:
		return nil
	}

	token := LogoutToken{
		Version:   logoutTokenVersion,
		Issuer:    claims.Issuer(),
		Subject:   claims.Subject(),
		SessionID: claims.String(claimSessionID),
		Claims:    claims,
	}

	// This is taken before the call, which may change the claims.
	expires := c.replayExpiry(claims)

	// OpenID Connect Back-Channel Logout 1.0 Section 2.7: the application ends the sessions which the valid token
	// identifies.
	if err = end(ctx, token); err != nil {
		return err
	}

	if err = c.replay.Record(ctx, key, expires); err != nil {
		return fmt.Errorf("failed to record the logout token: %w", err)
	}

	return nil
}

func refusedLogoutToken(err error) error {
	if errors.Is(err, ErrKeysUnavailable) || errors.Is(err, ErrKeyNotFound) || errors.Is(err, errUnnamedKey) || errors.Is(err, errUndecryptable) {
		return fmt.Errorf("the logout token could not be checked: %w", err)
	}

	// OpenID Connect Back-Channel Logout 1.0 Section 2.6: a token which fails validation is rejected, and this error
	// means the answer 400.
	return fmt.Errorf("%w: %w", ErrLogoutTokenInvalid, err)
}

func (c *Client) logoutTokenClaims(ctx context.Context, resolved *resolvedMetadata, raw string) (Claims, error) {
	var err error

	if c.config.IDTokenEncryption.Alg != "" {
		// OpenID Connect Back-Channel Logout 1.0 Section 2.6: the token is decrypted as an ID Token is, and one which
		// is not encrypted is rejected.
		if raw, err = c.decrypt(ctx, raw, c.config.IDTokenEncryption); err != nil {
			return nil, err
		}
	}

	// OpenID Connect Back-Channel Logout 1.0 Section 2.6: the signature and its algorithm are validated as those of an
	// ID Token.
	payload, typ, err := c.verifyIDTokenJWS(ctx, resolved, raw, false)
	if err != nil {
		return nil, err
	}

	claims, err := parseClaims(payload)
	if err != nil {
		return nil, err
	}

	// ASVS v5.0.0-10.5.5: the type is required. OpenID Connect Back-Channel Logout 1.0 Section 4.1 says that this
	// breaks most existing deployments, which need the setting. The 'events' claim is then what separates a Logout Token from the other tokens of the issuer.
	switch {
	// OpenID Connect Back-Channel Logout 1.0 Section 2.4: the type 'logout+jwt' is only recommended, and is required
	// here by default.
	case typ == jwtTypeLogout:
	case typ != "" && typ != jwtTypeJWT:
		return nil, fmt.Errorf("%w: the 'typ' header is not that of a logout token", ErrClaimInvalid)
	case !c.config.AllowUntypedLogoutTokens:
		return nil, fmt.Errorf("%w: the 'typ' header is not %s, which Config.AllowUntypedLogoutTokens does not require", ErrClaimInvalid, jwtTypeLogout)
	}

	return claims, c.checkLogoutClaims(claims)
}

func (c *Client) checkLogoutClaims(claims Claims) error {
	now := c.config.Clock()

	for _, check := range []func() error{
		// ASVS v5.0.0-10.5.5: these checks are against a forced logout and against confusion with another token.
		// OpenID Connect Back-Channel Logout 1.0 Section 2.6: 'iss', 'exp', 'iat' and 'aud' are validated as those of
		// an ID Token.
		func() error { return c.checkIDTokenIssuer(claims) },
		func() error { return checkLifetime(claims, now, c.config.Leeway) },
		// Unlike an ID Token it needs no 'azp', which OpenID Connect Back-Channel Logout 1.0 Section 2.4 does not have.
		func() error {
			return checkTrustedAudience(claims, c.config.ClientID, c.config.TrustedAudiences, c.config.IDTokenEncryption.Alg != "")
		},
		func() error { return checkTokenID(claims) },
		func() error { return checkLogoutEvent(claims) },
		func() error { return checkLogoutSubject(claims) },
		func() error { return checkNoNonce(claims) },
	} {
		if err := check(); err != nil {
			return err
		}
	}

	return nil
}

func checkTokenID(claims Claims) error {
	// OpenID Connect Back-Channel Logout 1.0 Section 2.4: the 'jti' claim is required.
	if claims.String(claimID) == "" {
		return claimError(claimID, "is not a non-empty string")
	}

	return nil
}

func checkLogoutEvent(claims Claims) error {
	events, _ := claims[claimEvents].(map[string]any)

	// OpenID Connect Back-Channel Logout 1.0 Section 2.4: the 'events' claim must have the logout event, whose value is
	// an object.
	if _, ok := events[eventBackChannelLogout].(map[string]any); !ok {
		return claimError(claimEvents, "does not have the logout event as an object")
	}

	return nil
}

func checkLogoutSubject(claims Claims) error {
	_, hasSubject := claims[ClaimSubject]
	_, hasSession := claims[claimSessionID]

	switch {
	// OpenID Connect Back-Channel Logout 1.0 Section 2.4: there must be a 'sub' claim, a 'sid' claim or both.
	case !hasSubject && !hasSession:
		return fmt.Errorf("%w: there is neither a '%s' nor a '%s' claim", ErrClaimInvalid, ClaimSubject, claimSessionID)
	case hasSession && claims.String(claimSessionID) == "":
		return claimError(claimSessionID, "is not a non-empty string")
	case hasSubject:
		return checkSubject(claims)
	}

	return nil
}

func checkNoNonce(claims Claims) error {
	// OpenID Connect Back-Channel Logout 1.0 Section 2.4: a 'nonce' claim must not be present.
	if _, present := claims[claimNonce]; present {
		return claimError(claimNonce, "is that of an id token")
	}

	return nil
}

func replayKey(issuer, clientID, id string) string {
	digest := sha256.New()

	for _, value := range []string{issuer, clientID, id} {
		_, _ = digest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(value))))
		_, _ = io.WriteString(digest, value)
	}

	return base64.RawURLEncoding.EncodeToString(digest.Sum(nil))
}

func (c *Client) replayExpiry(claims Claims) time.Time {
	expiry, _ := claims.Time(claimExpiry)

	if expiry = expiry.Add(c.config.Leeway).Add(c.config.Leeway).UTC(); expiry.After(lastReplayExpiry) {
		return lastReplayExpiry
	}

	return expiry
}
