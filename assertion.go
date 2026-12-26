// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"authelia.com/provider/jose/jwt"
)

// AssertionClaims are the claims of an assertion for [Client.JWTBearer].
type AssertionClaims struct {
	// Issuer is the 'iss' claim. When empty it is the client ID.
	Issuer string

	// Subject is the 'sub' claim, which RFC 7523 Section 3 requires. It identifies who the access token is for.
	Subject string

	// Audience is the sole 'aud' claim. When empty it is the configured issuer.
	Audience string

	// Lifetime is how long the assertion is valid. When zero it is 5 minutes. It cannot be below a second.
	Lifetime time.Duration

	// Extra are further claims. It cannot have 'iss', 'sub', 'aud', 'exp', 'iat' or 'jti'.
	//
	// They are encoded with encoding/json/v2, so a nil slice or map is empty and not null, a byte array is a base64
	// string, 'omitempty' keeps 0 and false, and a [time.Duration] is refused as it has no default form. A [json.Number],
	// and that of jose, is a number.
	Extra map[string]any
}

// SignAssertion returns a JWT which [Client.JWTBearer] can send, signed with the private key. It makes no request.
//
// The key and algorithm are those which [PrivateKeyJWT] accepts, and the key ID is the 'kid' header, which may be empty.
// The 'typ' header is 'JWT'. The 'iat', 'exp' and 'jti' claims are always set. Claims, a key or an algorithm which cannot
// be used are [ErrOptionInvalid]. A failure of a [jose.OpaqueSigner] to sign is returned wrapped, without that error.
//
// Warning: an assertion whose issuer and subject are both the client ID can also authenticate the client, so it must only
// be given to its audience.
func (c *Client) SignAssertion(claims AssertionClaims, key any, alg SigningAlg, kid string) (string, error) {
	if err := checkAssertionClaims(claims); err != nil {
		return "", err
	}

	// Encoded here so that this failure is not taken for one of a signer.
	extra, err := encodeExtraClaims(claims.Extra)
	if err != nil {
		return "", err
	}

	if !isAsymmetric(alg) {
		return "", fmt.Errorf("%w: an assertion requires an asymmetric signing algorithm", ErrOptionInvalid)
	}

	signer, err := newAssertionSigner(key, alg, kid, assertionGrantHeaderType)
	if err != nil {
		return "", fmt.Errorf("%w: the assertion signer cannot be created: %w", ErrOptionInvalid, err)
	}

	id, err := newAssertionID(c.config.Rand)
	if err != nil {
		return "", fmt.Errorf("failed to generate the assertion identifier: %w", err)
	}

	now := c.config.Clock()

	// An audience of one is serialized as a string rather than an array.
	assertion, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer:   cmp.Or(claims.Issuer, c.config.ClientID),
		Subject:  claims.Subject,
		Audience: jwt.Audience{cmp.Or(claims.Audience, c.config.Issuer)},
		IssuedAt: jwt.NewNumericDate(now),
		Expiry:   jwt.NewNumericDate(now.Add(cmp.Or(claims.Lifetime, defaultAssertionGrantLifetime))),
		ID:       id,
	}).Claims(extra).Serialize()

	switch {
	case err == nil:
		return assertion, nil
	case isOpaque(key) && !errors.Is(err, jwt.ErrInvalidClaims):
		return "", fmt.Errorf("failed to sign the assertion: %w", err)
	default:
		return "", fmt.Errorf("%w: the assertion cannot be signed with %s: %w", ErrOptionInvalid, alg, err)
	}
}

func checkAssertionClaims(claims AssertionClaims) error {
	switch {
	case claims.Subject == "":
		return fmt.Errorf("%w: an assertion must have a subject", ErrOptionInvalid)
	// The encoder quotes text which is not UTF-8 in its error, so it is refused before it gets there.
	case !utf8.ValidString(claims.Issuer) || !utf8.ValidString(claims.Subject) || !utf8.ValidString(claims.Audience):
		return fmt.Errorf("%w: the issuer, subject and audience of an assertion must be valid utf-8", ErrOptionInvalid)
	case claims.Lifetime < 0 || claims.Lifetime > 0 && claims.Lifetime < time.Second:
		return fmt.Errorf("%w: the lifetime of an assertion cannot be below a second", ErrOptionInvalid)
	}

	return nil
}

func encodeExtraClaims(claims map[string]any) (map[string]any, error) {
	encoded, err := jsonv2.Marshal(claims)
	if err != nil {
		return nil, fmt.Errorf("%w: the further claims cannot be encoded: %w", ErrOptionInvalid, err)
	}

	var values map[string]jsontext.Value

	if err = jsonv2.Unmarshal(encoded, &values); err != nil {
		return nil, fmt.Errorf("%w: the further claims cannot be encoded: %w", ErrOptionInvalid, err)
	}

	extra := make(map[string]any, len(values))

	for name, value := range values {
		if slices.Contains(registeredAssertionClaims, name) {
			return nil, fmt.Errorf("%w: the %s claim cannot be a further claim", ErrOptionInvalid, name)
		}

		extra[name] = value
	}

	return extra, nil
}
