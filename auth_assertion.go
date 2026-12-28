// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"slices"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"
)

// AssertionOption configures the JWT assertions of [ClientSecretJWT] and [PrivateKeyJWT].
type AssertionOption func(*assertionAuth)

// WithTokenEndpointAudience uses the token endpoint URL as the audience of the assertion, and 'JWT' as its type, for a
// server which does not accept its issuer identifier.
//
// Warning: this is contrary to RFC 10070, which requires the issuer identifier as the sole audience. An authorization
// server which names the token endpoint of another server in its metadata is given an assertion which it can replay
// against that server. Only use it with a server which cannot be configured to accept its issuer identifier.
func WithTokenEndpointAudience() AssertionOption {
	return func(a *assertionAuth) {
		a.tokenEndpointAudience = true
	}
}

type assertionAuth struct {
	redacted

	method                string
	alg                   SigningAlg
	tokenEndpointAudience bool
	signer                jose.Signer
}

// ClientSecretJWT returns the 'client_secret_jwt' method, which sends an assertion authenticated with the client
// secret. The algorithm is one of HS256, HS384 or HS512, and the secret must be at least as long as its hash output.
func ClientSecretJWT(secret string, alg SigningAlg, opts ...AssertionOption) (ClientAuth, error) {
	// OpenID Connect Core 1.0 Section 9: 'client_secret_jwt' only accepts an HMAC SHA algorithm.
	if !isHMAC(alg) {
		return nil, fmt.Errorf("%w: client_secret_jwt requires HS256, HS384 or HS512", ErrConfigInvalid)
	}

	auth, err := newAssertionAuth(methodClientSecretJWT, []byte(secret), alg, "", opts)
	if err != nil {
		return nil, err
	}

	// jose only checks the length of a HMAC key when it signs, so sign now to refuse a short secret here.
	// OpenID Connect Core 1.0 Section 16.19: a client secret which is too short for the MAC algorithm is refused.
	if _, err = auth.signer.Sign(nil); err != nil {
		return nil, fmt.Errorf("%w: the client secret cannot be used with %s: %w", ErrConfigInvalid, alg, err)
	}

	return auth, nil
}

// PrivateKeyJWT returns the 'private_key_jwt' method, which sends an assertion signed with a private key of the client.
//
// The key is any asymmetric key which [jose.SigningKey] accepts, including a [jose.OpaqueSigner]. The key ID is the
// 'kid' header of the assertion, and may be empty. A key which cannot sign with the algorithm is refused, except for a
// [jose.OpaqueSigner], which is not used until the first request.
func PrivateKeyJWT(key any, alg SigningAlg, kid string, opts ...AssertionOption) (ClientAuth, error) {
	if !isAsymmetric(alg) {
		return nil, fmt.Errorf("%w: private_key_jwt requires an asymmetric signing algorithm", ErrConfigInvalid)
	}

	auth, err := newAssertionAuth(methodPrivateKeyJWT, key, alg, kid, opts)
	if err != nil {
		return nil, err
	}

	if err = checkPrivateKey(auth.signer, key, alg); err != nil {
		return nil, err
	}

	return auth, nil
}

func checkPrivateKey(signer jose.Signer, key any, alg SigningAlg) error {
	if isOpaque(key) {
		return nil
	}

	// jose only finds that an EC key is not of the curve of the algorithm when it signs, so sign now to refuse it here.
	if _, err := signer.Sign(nil); err != nil {
		return fmt.Errorf("%w: the private key cannot be used with %s: %w", ErrConfigInvalid, alg, err)
	}

	return nil
}

func isOpaque(key any) bool {
	switch k := key.(type) {
	case jose.JSONWebKey:
		return isOpaque(k.Key)
	case *jose.JSONWebKey:
		return isOpaque(k.Key)
	case jose.OpaqueSigner:
		return true
	default:
		return false
	}
}

func isHMAC(alg SigningAlg) bool {
	return slices.Contains(hmacSigningAlgs, alg)
}

func isAsymmetric(alg SigningAlg) bool {
	return slices.Contains(supportedSigningAlgs, alg)
}

func newAssertionSigner(key any, alg SigningAlg, kid, typ string) (jose.Signer, error) {
	options := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	if kid != "" {
		options.WithHeader(joseKeyID, kid)
	}

	return jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: key}, options)
}

func newAssertionID(random io.Reader) (string, error) {
	id := make([]byte, assertionIDBytes)
	if _, err := io.ReadFull(random, id); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(id), nil
}

func newAssertionAuth(method string, key any, alg SigningAlg, kid string, opts []AssertionOption) (*assertionAuth, error) {
	auth := &assertionAuth{method: method, alg: alg}

	for _, opt := range opts {
		opt(auth)
	}

	typ := assertionHeaderType
	if auth.tokenEndpointAudience {
		typ = assertionHeaderTypeLegacy
	}

	signer, err := newAssertionSigner(key, alg, kid, typ)
	if err != nil {
		return nil, fmt.Errorf("%w: the client assertion signer cannot be created: %w", ErrConfigInvalid, err)
	}

	auth.signer = signer

	return auth, nil
}

// Methods implements [ClientAuth].
func (a *assertionAuth) Methods() []string {
	return []string{a.method}
}

// SigningAlg implements [ClientAuth].
func (a *assertionAuth) SigningAlg() SigningAlg {
	return a.alg
}

// Authenticate implements [ClientAuth].
func (a *assertionAuth) Authenticate(_ context.Context, req *AuthRequest) error {
	id, err := newAssertionID(req.Rand)
	if err != nil {
		return fmt.Errorf("failed to generate the client assertion identifier: %w", err)
	}

	audience := req.Issuer
	if a.tokenEndpointAudience {
		audience = req.TokenEndpoint
	}

	// An audience of one is serialized as a string rather than an array.
	// ASVS v5.0.0-10.4.16: the assertion is short-lived, for one server and has an identifier of its own, against a replay.
	// OpenID Connect Core 1.0 Section 9: the assertion has the required 'iss', 'sub', 'aud', 'jti' and 'exp' claims.
	assertion, err := jwt.Signed(a.signer).Claims(jwt.Claims{
		Issuer:   req.ClientID,
		Subject:  req.ClientID,
		Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(req.Now),
		Expiry:   jwt.NewNumericDate(req.Now.Add(assertionLifetime)),
		ID:       id,
	}).Serialize()
	if err != nil {
		return fmt.Errorf("failed to sign the client assertion: %w", err)
	}

	req.Form.Set(paramClientID, req.ClientID)
	// OpenID Connect Core 1.0 Section 9: the 'client_assertion_type' is the one for a JWT.
	req.Form.Set(paramClientAssertionType, assertionType)
	req.Form.Set(paramClientAssertion, assertion)

	return nil
}
