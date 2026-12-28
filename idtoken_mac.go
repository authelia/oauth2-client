// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"slices"

	"authelia.com/provider/jose"
)

// IDTokenMAC verifies ID Tokens and Logout Tokens which are signed with the client secret,
// OpenID Connect Core 1.0 Section 10.1. It is made by [NewIDTokenMAC] and set as [Config.IDTokenMAC].
//
// It holds the client secret, so it is redacted when it is formatted or logged.
type IDTokenMAC struct {
	redacted

	alg    SigningAlg
	secret []byte
}

// NewIDTokenMAC returns an [IDTokenMAC] for the client secret and the algorithm which the client is registered with, which
// is [SigningAlgHS256], [SigningAlgHS384] or [SigningAlgHS512]. Another algorithm is [ErrConfigInvalid], as is a secret
// with fewer than 32, 48 or 64 bytes, which OpenID Connect Core 1.0 Section 16.19 requires. The secret must be random, and
// not a password: anyone who has a token can try to guess it without asking the server.
//
// Prefer a key of the server. Whoever has the secret can make an ID Token of any end user, and it is sent to the server
// with [ClientSecretBasic] and [ClientSecretPost]. When the secret is changed, tokens which were signed with the one before
// are refused.
func NewIDTokenMAC(clientSecret string, alg SigningAlg) (*IDTokenMAC, error) {
	if !isHMAC(alg) {
		return nil, fmt.Errorf("%w: an id token mac requires HS256, HS384 or HS512", ErrConfigInvalid)
	}

	if minimum := hmacSecretBytes[alg]; len(clientSecret) < minimum {
		return nil, fmt.Errorf("%w: the client secret must have at least %d bytes for %s", ErrConfigInvalid, minimum, alg)
	}

	// OpenID Connect Core 1.0 Section 10.1: the MAC key is the octets of the client secret.
	return &IDTokenMAC{alg: alg, secret: []byte(clientSecret)}, nil
}

func (m *IDTokenMAC) verify(raw string) (payload []byte, typ string, err error) {
	signed, err := parseJWS(raw, m.alg)
	if err != nil {
		return nil, "", err
	}

	// ASVS v5.0.0-9.1.1: the MAC is verified before the payload is used.
	if payload, err = signed.Verify(m.secret); err != nil {
		return nil, "", ErrSignatureInvalid
	}

	return payload, mediaType(signed.Signatures[0].Protected), nil
}

func validateIDTokenMAC(config Config) error {
	switch {
	// ASVS v5.0.0-9.1.2: a symmetric algorithm cannot be chosen beside the asymmetric ones, against key confusion.
	case config.IDTokenMAC == nil && isHMAC(config.IDTokenSigningAlg):
		return fmt.Errorf("%w: id tokens which are signed with the client secret need Config.IDTokenMAC from NewIDTokenMAC, not Config.IDTokenSigningAlg", ErrConfigInvalid)
	case config.IDTokenMAC == nil:
		return nil
	case config.IDTokenMAC.alg == "":
		return fmt.Errorf("%w: the id token mac was not made by NewIDTokenMAC", ErrConfigInvalid)
	case config.IDTokenSigningAlg != "":
		return fmt.Errorf("%w: Config.IDTokenSigningAlg must be empty with Config.IDTokenMAC, which has its own algorithm", ErrConfigInvalid)
	// OpenID Connect Core 1.0 Section 10.1: a public client cannot use symmetric signatures.
	case slices.Contains(config.Auth.Methods(), methodNone):
		return fmt.Errorf("%w: Config.IDTokenMAC must not be used by a public client", ErrConfigInvalid)
	// OpenID Connect Core 1.0 Section 3.1.3.7: a MAC with several audiences is unspecified, so other trusted audiences
	// are refused.
	case len(config.TrustedAudiences) > 0:
		return fmt.Errorf("%w: Config.TrustedAudiences cannot be used with Config.IDTokenMAC, which needs the client to be the only audience", ErrConfigInvalid)
	}

	return nil
}

func (c Config) idTokenAlg() SigningAlg {
	if c.IDTokenMAC != nil {
		return c.IDTokenMAC.alg
	}

	return c.IDTokenSigningAlg
}

func (c *Client) verifyIDTokenJWS(ctx context.Context, resolved *resolvedMetadata, raw string, direct bool) (payload []byte, typ string, err error) {
	if c.config.IDTokenMAC != nil {
		return c.config.IDTokenMAC.verify(raw)
	}

	return c.verifyJWSFrom(ctx, resolved.metadata.JWKSURI, raw, resolved.idTokenAlg, direct)
}

func (c *Client) loadIDTokenKeys(ctx context.Context, resolved *resolvedMetadata) error {
	if c.config.IDTokenMAC != nil {
		return nil
	}

	_, err := c.loadKeys(ctx, resolved.metadata.JWKSURI, false)

	return err
}

func parseJWS(raw string, alg SigningAlg) (*jose.JSONWebSignature, error) {
	// The errors of jose are not included as they may quote the token.
	// OpenID Connect Discovery 1.0 Section 3: only the expected algorithm is accepted, and so never 'none'.
	signed, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
	if err != nil || len(signed.Signatures) != 1 {
		return nil, fmt.Errorf("%w: it is not a compact jws signed with the expected algorithm", ErrSignatureInvalid)
	}

	return signed, nil
}
