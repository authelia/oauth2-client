// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"slices"
	"time"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"
)

// RequestObjects signs, and optionally encrypts, the authorization requests of a client, as JWT-Secured Authorization
// Requests of RFC 9101. It is made by [NewRequestObjects], or without a signature by [NewUnsignedRequestObjects], and set as
// [Config.RequestObjects].
//
// It holds the private key of the client, so it is redacted when it is formatted or logged.
type RequestObjects struct {
	redacted

	alg        SigningAlg
	signer     jose.Signer
	encryption Encryption
	publish    PublishRequestObject
}

// PublishRequestObject makes a request object available to the authorization server until it expires, and returns the URL
// of it, for [WithRequestReference].
type PublishRequestObject func(ctx context.Context, object string, expires time.Time) (requestURI string, err error)

// RequestObjectOption configures the [RequestObjects] of [NewRequestObjects].
type RequestObjectOption func(*RequestObjects)

// WithRequestEncryption also encrypts each request object, after it has been signed, with a key of the authorization
// server, so that its parameters cannot be read on the way there. The algorithms are those of [Encryption], and Enc
// defaults to [ContentEncryptionAlgA128CBCHS256]. The zero value means no encryption.
//
// The key is taken from the key set of the server, see [Config.Keys]. It is the first public key whose 'use' is empty or
// 'enc', whose 'alg' is empty or Alg, and whose type Alg needs. Its 'kid' names it in the request. With an Encryption of
// [NewClientSecretEncryption] the key is that of the client secret instead.
func WithRequestEncryption(encryption Encryption) RequestObjectOption {
	return func(r *RequestObjects) {
		r.encryption = defaultEncryption(encryption)
	}
}

// WithRequestReference sends the URL of each request object in the 'request_uri' parameter, and not the object, which keeps
// the URL of the authorization request short and its parameters out of the browser. A request which is pushed, see
// [WithPAR], has the object itself, as that is for the same purpose. Prefer a pushed request where the server supports it.
//
// Publish is called by [Client.Authorize] with each object. The application answers a GET request to the URL with the object
// as the whole body and the Content-Type 'application/oauth-authz-req+jwt', until the time at which it expires. The server
// may ask more than once. The URL:
//
//   - must use 'https', or 'http' with a loopback host when [Config.AllowInsecureLoopback] is set, and be reachable by the
//     server.
//   - must be new for each object and hard to guess, such as with the text of [crypto/rand.Text], as whoever knows it can read
//     the request.
//   - should not be longer than 512 characters.
//
// A server whose metadata has 'require_request_uri_registration' only accepts the URLs which are registered, see
// ClientMetadata.RequestURIs. This works with it only when it accepts each URL which begins with a registered one.
//
// A server whose metadata says that it does not support this is [ErrMetadataUnsupported].
func WithRequestReference(publish PublishRequestObject) RequestObjectOption {
	return func(r *RequestObjects) {
		r.publish = publish
	}
}

// NewRequestObjects returns [RequestObjects] which sign with a private key of the client. The server must know its public
// key, as it does for [PrivateKeyJWT].
//
// The key, algorithm and key ID are those which [PrivateKeyJWT] accepts: any asymmetric key which [jose.SigningKey]
// accepts, including a [jose.OpaqueSigner], and a key ID which may be empty. Algorithms of signing or encryption which
// are not supported, and a key which cannot sign with the algorithm, are [ErrConfigInvalid].
func NewRequestObjects(key any, alg SigningAlg, kid string, opts ...RequestObjectOption) (*RequestObjects, error) {
	if !isAsymmetric(alg) {
		return nil, fmt.Errorf("%w: a request object requires an asymmetric signing algorithm", ErrConfigInvalid)
	}

	requests := &RequestObjects{alg: alg}

	for _, opt := range opts {
		opt(requests)
	}

	if requests.encryption != (Encryption{}) {
		if reason := unsupportedEncryption(requests.encryption); reason != "" {
			return nil, fmt.Errorf("%w: the request object encryption %s", ErrConfigInvalid, reason)
		}
	}

	signer, err := newAssertionSigner(key, alg, kid, requestObjectHeaderType)
	if err != nil {
		return nil, fmt.Errorf("%w: the request object signer cannot be created: %w", ErrConfigInvalid, err)
	}

	if err = checkPrivateKey(signer, key, alg); err != nil {
		return nil, err
	}

	requests.signer = signer

	return requests, nil
}

// NewUnsignedRequestObjects returns [RequestObjects] which do not sign, with the algorithm 'none' of OpenID Connect Core 1.0
// Section 6.1, for a server which only takes some parameters in a request object, or for [WithRequestReference]. RFC 9101
// does not permit these. [WithRequestEncryption] is [ErrConfigInvalid] with it, as is the use with
// [Config.RequireFAPI1Advanced] or [Config.RequireFAPI2].
//
// Warning: such an object protects nothing. Whoever can change the request can change the object, and the server cannot know
// that it is from the client.
func NewUnsignedRequestObjects(opts ...RequestObjectOption) (*RequestObjects, error) {
	requests := &RequestObjects{alg: algNone}

	for _, opt := range opts {
		opt(requests)
	}

	if requests.encryption != (Encryption{}) {
		return nil, fmt.Errorf("%w: a request object must be signed to be encrypted", ErrConfigInvalid)
	}

	return requests, nil
}

func (r *RequestObjects) signed() bool {
	return r != nil && r.signer != nil
}

func (r *RequestObjects) serialize(payload []byte) (string, error) {
	if !r.signed() {
		// OpenID Connect Core 1.0 Section 6.1: a request object without a signature has the algorithm 'none', and RFC 7515
		// Appendix A.5 gives it an empty signature.
		header := `{"alg":"` + algNone + `","typ":"` + requestObjectHeaderType + `"}`

		return base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".", nil
	}

	signed, err := r.signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("failed to sign the request object: %w", err)
	}

	object, err := signed.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("failed to sign the request object: %w", err)
	}

	return object, nil
}

func (c *Client) checkRequestObjects(resolved *resolvedMetadata, pushed bool) error {
	metadata := resolved.metadata
	requests := c.config.RequestObjects

	switch {
	case !requests.signed() && isTrue(metadata.RequireSignedRequestObject):
		return fmt.Errorf("%w: a signed request object is required and none is configured", ErrMetadataUnsupported)
	case requests == nil:
		return nil
	// OpenID Connect Core 1.0 Section 10.1: a signing algorithm which the server does not support is refused.
	case !advertises(metadata.RequestObjectSigningAlgValuesSupported, string(requests.alg)):
		return fmt.Errorf("%w: the request object signing algorithm is not advertised", ErrMetadataUnsupported)
	// OpenID Connect Core 1.0 Section 6.2: the server says whether it supports the parameter, which it does by default.
	case requests.publish != nil && !pushed && metadata.RequestURIParameterSupported != nil && !*metadata.RequestURIParameterSupported:
		return fmt.Errorf("%w: the %s parameter is not supported", ErrMetadataUnsupported, paramRequestURI)
	}

	err := checkEncryptionSupport("request object", requests.encryption,
		metadata.RequestObjectEncryptionAlgValuesSupported, metadata.RequestObjectEncryptionEncValuesSupported)
	if err != nil || requests.encryption.Alg == "" || requests.encryption.secret != nil {
		return err
	}

	// Without 'openid' the keys were not needed until now.
	return resolved.keysErr
}

func (c *Client) requestObjectParameters(ctx context.Context, state State, parameters, query url.Values, encrypter jose.Encrypter, pushed bool) (url.Values, error) {
	name := paramRequest

	value, err := c.newRequestObject(state, parameters, encrypter)
	if err != nil {
		return nil, err
	}

	// RFC 9126 Section 3: a pushed request has no 'request_uri'.
	if c.config.RequestObjects.publish != nil && !pushed {
		name = paramRequestURI

		if value, err = c.publishRequestObject(ctx, value, requestObjectExpiry(state)); err != nil {
			return nil, err
		}
	}

	// A server would take these of the endpoint in place of, or beside, the object.
	// OpenID Connect Core 1.0 Section 6: the request and 'request_uri' parameters are never sent together.
	query.Del(paramRequest)
	query.Del(paramRequestURI)

	outer := url.Values{paramClientID: {state.ClientID}, name: {value}}

	// OpenID Connect Core Section 6.1 requires these outside too, with the same values. RFC 9126 Section 3 permits nothing
	// else beside a pushed object.
	// FAPI 1.0 Part 2: Advanced Section 5.2.3: these are sent outside too, unless the request is pushed.
	if !pushed && (c.config.RequireFAPI1Advanced || slices.Contains(state.Scopes, ScopeOpenID)) {
		outer[paramResponseType] = parameters[paramResponseType]
		outer[paramScope] = parameters[paramScope]
	}

	return outer, nil
}

func (c *Client) publishRequestObject(ctx context.Context, object string, expires time.Time) (string, error) {
	requestURI, err := c.config.RequestObjects.publish(ctx, object, expires)
	if err != nil {
		return "", fmt.Errorf("failed to publish the request object: %w", err)
	}

	// RFC 9101 Section 5.2, OpenID Connect Core 1.0 Section 6.2: the URL of a request object must use the https scheme.
	if err = checkURL(paramRequestURI, requestURI, c.config.AllowInsecureLoopback); err != nil {
		return "", fmt.Errorf("the request object was published at a url which cannot be used: %w", err)
	}

	return requestURI, nil
}

func requestObjectExpiry(state State) time.Time {
	// The server may read the object again after the end user has signed in, so it lives as long as the state, up to the
	// limit.
	expires := state.CreatedAt.Add(requestObjectMaximumLifetime)
	if state.ExpiresAt.Before(expires) {
		return state.ExpiresAt
	}

	return expires
}

func (c *Client) newRequestObject(state State, parameters url.Values, encrypter jose.Encrypter) (string, error) {
	id, err := newAssertionID(c.config.Rand)
	if err != nil {
		return "", fmt.Errorf("failed to generate the request object identifier: %w", err)
	}

	claims := make(map[string]any, len(parameters))

	for name, values := range parameters {
		switch {
		// Only 'resource' can have several.
		case len(values) > 1:
			claims[name] = values
		// These are JSON, and 'max_age' is a number.
		case name == paramMaxAge || name == paramClaims || name == paramAuthorizationDetails:
			// OpenID Connect Core 1.0 Section 5.5: the claims parameter is a JSON object inside the request object, not
			// a string.
			claims[name] = jsontext.Value(values[0])
		default:
			claims[name] = values[0]
		}
	}

	// OpenID Connect Core 1.0 Section 6.1: the 'iss' claim is the client ID and the 'aud' claim is the issuer of the
	// server.
	claims[claimIssuer] = state.ClientID
	claims[claimAudience] = state.Issuer
	claims[claimIssuedAt] = jwt.NewNumericDate(state.CreatedAt)
	claims[claimNotBefore] = jwt.NewNumericDate(state.CreatedAt)
	claims[claimExpiry] = jwt.NewNumericDate(requestObjectExpiry(state))
	claims[claimID] = id

	// The claims are encoded apart from the signing so that the error of the encoder, which quotes what it cannot encode,
	// is never included. That of a signer of the caller is.
	payload, err := json.Marshal(claims, json.Deterministic(true))
	if err != nil {
		return "", fmt.Errorf("%w: the request object cannot be encoded", ErrOptionInvalid)
	}

	object, err := c.config.RequestObjects.serialize(payload)
	if err != nil || encrypter == nil {
		return object, err
	}

	// OpenID Connect Core 1.0 Section 6.1: the request object is encrypted after it was signed.
	encrypted, err := encrypter.Encrypt([]byte(object))
	if err != nil {
		return "", fmt.Errorf("failed to encrypt the request object: %w", err)
	}

	if object, err = encrypted.CompactSerialize(); err != nil {
		return "", fmt.Errorf("failed to encrypt the request object: %w", err)
	}

	return object, nil
}

func (c *Client) requestObjectEncrypter(ctx context.Context, resolved *resolvedMetadata) (jose.Encrypter, error) {
	if c.config.RequestObjects == nil || c.config.RequestObjects.encryption.Alg == "" {
		return nil, nil
	}

	encryption := c.config.RequestObjects.encryption

	if encryption.secret != nil {
		return encryption.secret.newEncrypter()
	}

	for _, fresh := range []bool{false, true} {
		set, err := c.loadKeys(ctx, resolved.metadata.JWKSURI, fresh)
		if err != nil {
			return nil, err
		}

		if encrypter := newRequestEncrypter(set, encryption); encrypter != nil {
			return encrypter, nil
		}
	}

	return nil, fmt.Errorf("%w: there is no key which can encrypt the request object", ErrKeyNotFound)
}

func newRequestEncrypter(set *jose.JSONWebKeySet, encryption Encryption) jose.Encrypter {
	if set == nil {
		return nil
	}

	for _, key := range set.Keys {
		if !fitsEncryption(key, encryption.Alg) {
			continue
		}

		// The whole key is passed so that jose also applies its 'key_ops', and takes its 'kid'.
		encrypter, err := jose.NewEncrypter(jose.ContentEncryption(encryption.Enc),
			jose.Recipient{Algorithm: jose.KeyAlgorithm(encryption.Alg), Key: key},
			(&jose.EncrypterOptions{}).WithContentType(requestObjectContentType))
		if err != nil {
			continue
		}

		// Some keys, such as a short RSA key, are only refused when they are used.
		if _, err = encrypter.Encrypt(nil); err == nil {
			return encrypter
		}
	}

	return nil
}

func fitsEncryption(key jose.JSONWebKey, alg KeyManagementAlg) bool {
	// OpenID Connect Core 1.0 Section 10.2: a key of the server is only used when it is meant for encryption.
	// OpenID Connect Discovery 1.0 Section 3: a key whose 'use' is not for encryption does not encrypt a request
	// object.
	if (key.Use != "" && key.Use != keyUseEncryption) || (key.Algorithm != "" && key.Algorithm != string(alg)) || !key.Valid() {
		return false
	}

	switch key.Key.(type) {
	case *rsa.PublicKey:
		return slices.Contains(rsaEncryptionAlgs, alg)
	case *ecdsa.PublicKey:
		return slices.Contains(ecEncryptionAlgs, alg)
	case *ecdh.PublicKey:
		return slices.Contains(x25519EncryptionAlgs, alg)
	case hpke.PublicKey:
		return slices.Contains(mlkemEncryptionAlgs, alg)
	default:
		return false
	}
}
