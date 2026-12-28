// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"strings"

	"authelia.com/provider/jose"
)

type unnamedKeyError struct{}

// Error implements the error interface.
func (unnamedKeyError) Error() string {
	return ErrSignatureInvalid.Error()
}

// Unwrap makes the error an [ErrSignatureInvalid].
func (unnamedKeyError) Unwrap() error {
	return ErrSignatureInvalid
}

func (c *Client) verifyJWS(ctx context.Context, uri, raw string, alg SigningAlg) (payload []byte, typ string, err error) {
	return c.verifyJWSFrom(ctx, uri, raw, alg, false)
}

func (c *Client) verifyJWSFrom(ctx context.Context, uri, raw string, alg SigningAlg, direct bool) (payload []byte, typ string, err error) {
	signed, err := parseJWS(raw, alg)
	if err != nil {
		return nil, "", err
	}

	var set *jose.JSONWebKeySet

	for _, load := range []func() (*jose.JSONWebKeySet, error){
		func() (*jose.JSONWebKeySet, error) { return c.loadKeys(ctx, uri, false) },
		// OpenID Connect Core 1.0 Section 10.1.1: the keys are fetched again when none of the known ones fits.
		func() (*jose.JSONWebKeySet, error) { return c.reloadKeys(ctx, uri, set, direct) },
	} {
		if set, err = load(); err != nil {
			return nil, "", err
		}

		if payload, err = verifyWithKeys(signed, set, alg); err == nil {
			return payload, mediaType(signed.Signatures[0].Protected), nil
		}
	}

	return nil, "", err
}

func (c *Client) verifyResponseJWS(ctx context.Context, uri string, body []byte, alg SigningAlg) (payload []byte, typ string, err error) {
	// Some servers end the body with a new line, which is not part of the token.
	payload, typ, err = c.verifyJWSFrom(ctx, uri, strings.TrimSpace(string(body)), alg, true)

	return payload, typ, responseError(err)
}

func responseError(err error) error {
	// A failure to obtain the keys says nothing about the response.
	if errors.Is(err, ErrSignatureInvalid) || errors.Is(err, ErrKeyNotFound) || errors.Is(err, ErrDecryptionFailed) {
		return fmt.Errorf("%w: %w", ErrResponseInvalid, err)
	}

	return err
}

func (c *Client) openResponse(ctx context.Context, resolved *resolvedMetadata, endpoint Endpoint, response *httpResponse, contentType string, encryption Encryption, alg SigningAlg) (payload []byte, typ string, err error) {
	if mediaType, _, err := mime.ParseMediaType(response.Header.Get(headerContentType)); err != nil || mediaType != contentType {
		return nil, "", fmt.Errorf("%w: the content type of the %s response is not %s", ErrResponseInvalid, endpoint, contentType)
	}

	if alg == "" {
		return response.Body, "", nil
	}

	body := response.Body

	if encryption.Alg != "" {
		// Some servers end the body with a new line, which is not part of the token.
		inner, err := c.decrypt(ctx, strings.TrimSpace(string(body)), encryption)
		if err != nil {
			return nil, "", responseError(err)
		}

		body = []byte(inner)
	}

	return c.verifyResponseJWS(ctx, resolved.metadata.JWKSURI, body, alg)
}

// PreloadKeys obtains the metadata and the keys of the authorization server when they are not known yet, so that they are
// there when a token arrives. It is optional: an application can call it in the background when a login starts. The error
// is [ErrKeysUnavailable] when the keys cannot be obtained. With [Config.IDTokenMAC] and a server without a 'jwks_uri' there
// are none to obtain.
func (c *Client) PreloadKeys(ctx context.Context) error {
	resolved, err := c.resolve(ctx)
	if err != nil {
		return err
	}

	if resolved.keysErr != nil {
		// With [Config.IDTokenMAC] a server need not have keys.
		return resolved.idTokenKeysErr
	}

	_, err = c.loadKeys(ctx, resolved.metadata.JWKSURI, false)

	return err
}

func (c *Client) loadKeys(ctx context.Context, uri string, fresh bool) (*jose.JSONWebKeySet, error) {
	return obtainedKeys(c.keys.Keys(ctx, uri, fresh))
}

func (c *Client) reloadKeys(ctx context.Context, uri string, failed *jose.JSONWebKeySet, direct bool) (*jose.JSONWebKeySet, error) {
	if remote, ok := c.keys.(*remoteKeys); ok && direct {
		return obtainedKeys(remote.replace(ctx, uri, failed))
	}

	return c.loadKeys(ctx, uri, true)
}

func obtainedKeys(set *jose.JSONWebKeySet, err error) (*jose.JSONWebKeySet, error) {
	if err != nil {
		return nil, fmt.Errorf("%w: the verification keys: %w", ErrKeysUnavailable, err)
	}

	return set, nil
}

func verifyWithKeys(signed *jose.JSONWebSignature, set *jose.JSONWebKeySet, alg SigningAlg) ([]byte, error) {
	err := ErrKeyNotFound

	if set == nil {
		return nil, err
	}

	kid := signed.Signatures[0].Protected.KeyID

	for _, key := range set.Keys {
		// OpenID Connect Core 1.0 Section 10.1: a key is only used when its use, algorithm and 'kid' allow it.
		// OpenID Connect Discovery 1.0 Section 3: a key whose 'use' is not for signatures does not verify one.
		if (key.Use != "" && key.Use != keyUseSignature) || (key.Algorithm != "" && !sameAlg(SigningAlg(key.Algorithm), alg)) || (kid != "" && key.KeyID != kid) {
			continue
		}

		// The whole key is passed so that jose also applies its 'key_ops'.
		// ASVS v5.0.0-9.1.3: the key is one of the issuer, and never one which a 'jwk', 'jku' or 'x5u' header names.
		// OpenID Connect Core 1.0 Section 3.1.3.7: the signature is verified with a key which the issuer provides.
		payload, verifyErr := signed.Verify(key)
		if verifyErr == nil {
			return payload, nil
		}

		err = ErrSignatureInvalid
		if kid == "" {
			err = errUnnamedKey
		}
	}

	return nil, err
}

func sameAlg(keyAlg, alg SigningAlg) bool {
	return keyAlg == alg || (isEdDSA(keyAlg) && isEdDSA(alg))
}

func isEdDSA(alg SigningAlg) bool {
	return alg == SigningAlgEdDSA || alg == SigningAlgEd25519
}

func mediaType(header jose.Header) string {
	value, _ := header.ExtraHeaders[jose.HeaderType].(string)

	return strings.TrimPrefix(strings.ToLower(value), mediaTypePrefix)
}
