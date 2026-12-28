// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"
)

// ClientAuth is a method the client uses to authenticate to the token, pushed authorization request, device authorization,
// revocation and introspection endpoints.
//
// The method is always chosen explicitly; it is never guessed from the responses of the server.
type ClientAuth interface {
	// Methods returns the registered authentication method names. One of them must be among those which the metadata lists
	// for the token endpoint, whichever endpoint is used. Nothing is checked when this returns none, or when the metadata
	// has no list.
	Methods() []string

	// SigningAlg returns the algorithm which signs the authentication, or an empty string when nothing is signed.
	SigningAlg() SigningAlg

	// Authenticate adds the client authentication to the request.
	Authenticate(ctx context.Context, req *AuthRequest) error
}

// AuthRequest is a request which is to be authenticated.
//
// Its header and form hold secrets. It is redacted when it is formatted or is itself the value which is logged, but a
// struct, slice or map which has one must not be logged with a JSON handler.
type AuthRequest struct {
	// ClientID is the identifier of the client.
	ClientID string

	// Issuer is the issuer identifier of the authorization server.
	Issuer string

	// TokenEndpoint is the URL of the token endpoint which is used, which with mutual TLS is its alias, see
	// [Metadata.MTLSEndpointAliases].
	TokenEndpoint string

	// Now is the current time.
	Now time.Time

	// Rand is the source of randomness.
	Rand io.Reader

	// Header is the header of the request, to which the authentication may add.
	Header http.Header

	// Form is the body of the request, to which the authentication may add.
	Form url.Values
}

// Format implements [fmt.Formatter], writing only the client ID, issuer and token endpoint for every verb, as the header
// and form hold secrets.
func (r AuthRequest) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, r.redactedString())
}

// LogValue implements [slog.LogValuer] with the same fields as [AuthRequest.Format].
func (r AuthRequest) LogValue() slog.Value {
	return slog.StringValue(r.redactedString())
}

func (r AuthRequest) redactedString() string {
	return "AuthRequest{client_id: " + SanitizeServerText(r.ClientID) + ", issuer: " + SanitizeServerText(r.Issuer) +
		", token_endpoint: " + SanitizeServerText(r.TokenEndpoint) + "}"
}

type redacted struct{}

// Format implements [fmt.Formatter], writing a placeholder for every verb.
func (redacted) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedText)
}

// LogValue implements [slog.LogValuer] with a placeholder, as a JSON handler does not call Format.
func (redacted) LogValue() slog.Value {
	return slog.StringValue(redactedText)
}

type noClientSecret struct{}

// NoClientSecret returns the authentication of a public client, the 'none' method, which only identifies the client.
func NoClientSecret() ClientAuth {
	return noClientSecret{}
}

// Methods implements [ClientAuth].
func (noClientSecret) Methods() []string {
	return []string{methodNone}
}

// SigningAlg implements [ClientAuth].
func (noClientSecret) SigningAlg() SigningAlg {
	return ""
}

// Authenticate implements [ClientAuth].
func (noClientSecret) Authenticate(_ context.Context, req *AuthRequest) error {
	// OpenID Connect Core 1.0 Section 9: the method 'none' only sends the client ID.
	// OAuth 2.0 Section 3.2.1, OAuth 2.1 Section 4.1.3: a client which does not authenticate sends its 'client_id'.
	req.Form.Set(paramClientID, req.ClientID)

	return nil
}

type clientSecretBasic struct {
	redacted

	secret *string
}

// ClientSecretBasic returns the 'client_secret_basic' method, which sends the client secret using the HTTP Basic
// authentication scheme.
func ClientSecretBasic(secret string) ClientAuth {
	return clientSecretBasic{secret: &secret}
}

// Methods implements [ClientAuth].
func (a clientSecretBasic) Methods() []string {
	return []string{methodClientSecretBasic}
}

// SigningAlg implements [ClientAuth].
func (a clientSecretBasic) SigningAlg() SigningAlg {
	return ""
}

// Authenticate implements [ClientAuth].
func (a clientSecretBasic) Authenticate(_ context.Context, req *AuthRequest) error {
	// RFC 6749 Section 2.3.1 requires both values to be form encoded before they are used as the Basic credentials.
	// OAuth 2.1 Section 2.4.1: both values are form encoded before they are used as the Basic credentials.
	credentials := url.QueryEscape(req.ClientID) + ":" + url.QueryEscape(*a.secret)

	// OpenID Connect Core 1.0 Section 9: 'client_secret_basic' sends the secret with the HTTP Basic scheme.
	req.Header.Set(headerAuthorization, authSchemeBasic+" "+base64.StdEncoding.EncodeToString([]byte(credentials)))

	return nil
}

type clientSecretPost struct {
	redacted

	secret *string
}

// ClientSecretPost returns the 'client_secret_post' method, which sends the client secret in the request body.
func ClientSecretPost(secret string) ClientAuth {
	return clientSecretPost{secret: &secret}
}

// Methods implements [ClientAuth].
func (a clientSecretPost) Methods() []string {
	return []string{methodClientSecretPost}
}

// SigningAlg implements [ClientAuth].
func (a clientSecretPost) SigningAlg() SigningAlg {
	return ""
}

// Authenticate implements [ClientAuth].
func (a clientSecretPost) Authenticate(_ context.Context, req *AuthRequest) error {
	req.Form.Set(paramClientID, req.ClientID)
	// OpenID Connect Core 1.0 Section 9: 'client_secret_post' sends the secret in the request body.
	// OAuth 2.0 Section 2.3.1, OAuth 2.1 Section 2.4.1: the client secret is sent in the body, and never in the URL.
	req.Form.Set(paramClientSecret, *a.secret)

	return nil
}

type clientSecretTryBoth struct {
	redacted

	secret *string
}

// ClientSecretTryBoth returns an authentication which tries 'client_secret_basic' and then 'client_secret_post', for a
// server whose method is not known. The method which works is remembered by the [Client] and is then used alone. If the
// server later rejects it, that request fails and the next one tries both again. The revocation and introspection
// endpoints each have their own remembered method, and all other endpoints share one.
//
// Warning: prefer [ClientSecretBasic] or [ClientSecretPost]. The first attempt may spend a single-use authorization
// code or refresh token even though it fails, in which case the second attempt fails too, and the server may revoke the
// tokens it has already issued.
func ClientSecretTryBoth(secret string) ClientAuth {
	return clientSecretTryBoth{secret: &secret}
}

// Methods implements [ClientAuth].
func (a clientSecretTryBoth) Methods() []string {
	return []string{methodClientSecretBasic, methodClientSecretPost}
}

// SigningAlg implements [ClientAuth].
func (a clientSecretTryBoth) SigningAlg() SigningAlg {
	return ""
}

// Authenticate implements [ClientAuth] using the first of the candidates.
func (a clientSecretTryBoth) Authenticate(ctx context.Context, req *AuthRequest) error {
	return a.candidates()[0].Authenticate(ctx, req)
}

func (a clientSecretTryBoth) candidates() []ClientAuth {
	return []ClientAuth{ClientSecretBasic(*a.secret), ClientSecretPost(*a.secret)}
}
