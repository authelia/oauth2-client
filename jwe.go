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
	"fmt"
	"slices"
	"strings"

	"authelia.com/provider/jose"
)

type undecryptableError struct{}

// Error implements the error interface.
func (undecryptableError) Error() string {
	return ErrDecryptionFailed.Error()
}

// Unwrap makes the error an [ErrDecryptionFailed].
func (undecryptableError) Unwrap() error {
	return ErrDecryptionFailed
}

// KeyManagementAlg is an algorithm which protects the content encryption key of a JSON Web Encryption, its 'alg'. Only the
// constants of this package are supported.
type KeyManagementAlg string

// The algorithms of [Encryption] which protect the content encryption key, RFC 7518 Section 4. Those of ECDH-ES need an EC
// or X25519 key, RFC 8037.
const (
	// KeyManagementAlgRSAOAEP is RSAES OAEP with its default parameters, which use SHA-1.
	KeyManagementAlgRSAOAEP KeyManagementAlg = "RSA-OAEP"

	// KeyManagementAlgRSAOAEP256 is RSAES OAEP with SHA-256.
	KeyManagementAlgRSAOAEP256 KeyManagementAlg = "RSA-OAEP-256"

	// KeyManagementAlgRSAOAEP384 is RSAES OAEP with SHA-384, of the Web Cryptography API.
	KeyManagementAlgRSAOAEP384 KeyManagementAlg = "RSA-OAEP-384"

	// KeyManagementAlgRSAOAEP512 is RSAES OAEP with SHA-512, of the Web Cryptography API.
	KeyManagementAlgRSAOAEP512 KeyManagementAlg = "RSA-OAEP-512"

	// KeyManagementAlgECDHES is ECDH-ES, whose result is the content encryption key.
	KeyManagementAlgECDHES KeyManagementAlg = "ECDH-ES"

	// KeyManagementAlgECDHESA128KW is ECDH-ES with a key wrapped by A128KW.
	KeyManagementAlgECDHESA128KW KeyManagementAlg = "ECDH-ES+A128KW"

	// KeyManagementAlgECDHESA192KW is ECDH-ES with a key wrapped by A192KW.
	KeyManagementAlgECDHESA192KW KeyManagementAlg = "ECDH-ES+A192KW"

	// KeyManagementAlgECDHESA256KW is ECDH-ES with a key wrapped by A256KW.
	KeyManagementAlgECDHESA256KW KeyManagementAlg = "ECDH-ES+A256KW"
)

// The algorithms of [Encryption] whose key is derived from the client secret, which only [NewClientSecretEncryption]
// accepts.
const (
	// KeyManagementAlgA128KW is AES Key Wrap with a key of 128 bits, RFC 7518 Section 4.4.
	KeyManagementAlgA128KW KeyManagementAlg = "A128KW"

	// KeyManagementAlgA192KW is AES Key Wrap with a key of 192 bits.
	KeyManagementAlgA192KW KeyManagementAlg = "A192KW"

	// KeyManagementAlgA256KW is AES Key Wrap with a key of 256 bits.
	KeyManagementAlgA256KW KeyManagementAlg = "A256KW"

	// KeyManagementAlgA128GCMKW is key wrapping with AES-GCM and a key of 128 bits, RFC 7518 Section 4.7.
	KeyManagementAlgA128GCMKW KeyManagementAlg = "A128GCMKW"

	// KeyManagementAlgA192GCMKW is key wrapping with AES-GCM and a key of 192 bits.
	KeyManagementAlgA192GCMKW KeyManagementAlg = "A192GCMKW"

	// KeyManagementAlgA256GCMKW is key wrapping with AES-GCM and a key of 256 bits.
	KeyManagementAlgA256GCMKW KeyManagementAlg = "A256GCMKW"

	// KeyManagementAlgDirect uses the derived key as the content encryption key, RFC 7518 Section 4.5.
	KeyManagementAlgDirect KeyManagementAlg = "dir"
)

// The algorithms of [Encryption] which use HPKE. They are experimental, as they are those of drafts which may still change
// in ways that are not compatible: draft-ietf-jose-hpke-encrypt-22, and draft-ietf-jose-hpke-pq-pqt-02 for those with
// ML-KEM, which resist quantum computers.
//
// Those whose name ends in 'KE' protect the content encryption key. The others encrypt the content themselves, so
// Encryption.Enc must be empty for them. The key of one with ML-KEM is that of the crypto/hpke package, and its 'alg' must
// be set in a key set which is JSON.
const (
	// KeyManagementAlgHPKE0KE protects the key by HPKE with P-256, HKDF-SHA256 and AES-128-GCM.
	KeyManagementAlgHPKE0KE KeyManagementAlg = "HPKE-0-KE"

	// KeyManagementAlgHPKE1KE protects the key by HPKE with P-384, HKDF-SHA384 and AES-256-GCM.
	KeyManagementAlgHPKE1KE KeyManagementAlg = "HPKE-1-KE"

	// KeyManagementAlgHPKE2KE protects the key by HPKE with P-521, HKDF-SHA512 and AES-256-GCM.
	KeyManagementAlgHPKE2KE KeyManagementAlg = "HPKE-2-KE"

	// KeyManagementAlgHPKE3KE protects the key by HPKE with X25519, HKDF-SHA256 and AES-128-GCM.
	KeyManagementAlgHPKE3KE KeyManagementAlg = "HPKE-3-KE"

	// KeyManagementAlgHPKE7KE protects the key by HPKE with P-256, HKDF-SHA256 and AES-256-GCM.
	KeyManagementAlgHPKE7KE KeyManagementAlg = "HPKE-7-KE"

	// KeyManagementAlgHPKE8KE protects the key by HPKE with ML-KEM-768 with P-256, SHAKE256 and AES-256-GCM.
	KeyManagementAlgHPKE8KE KeyManagementAlg = "HPKE-8-KE"

	// KeyManagementAlgHPKE9KE protects the key by HPKE with ML-KEM-768 with X25519, SHAKE256 and AES-256-GCM.
	KeyManagementAlgHPKE9KE KeyManagementAlg = "HPKE-9-KE"

	// KeyManagementAlgHPKE10KE protects the key by HPKE with ML-KEM-1024 with P-384, SHAKE256 and AES-256-GCM.
	KeyManagementAlgHPKE10KE KeyManagementAlg = "HPKE-10-KE"

	// KeyManagementAlgHPKE12KE protects the key by HPKE with ML-KEM-768, SHAKE256 and AES-256-GCM.
	KeyManagementAlgHPKE12KE KeyManagementAlg = "HPKE-12-KE"

	// KeyManagementAlgHPKE13KE protects the key by HPKE with ML-KEM-1024, SHAKE256 and AES-256-GCM.
	KeyManagementAlgHPKE13KE KeyManagementAlg = "HPKE-13-KE"

	// KeyManagementAlgHPKE0 encrypts the content by HPKE with P-256, HKDF-SHA256 and AES-128-GCM.
	KeyManagementAlgHPKE0 KeyManagementAlg = "HPKE-0"

	// KeyManagementAlgHPKE1 encrypts the content by HPKE with P-384, HKDF-SHA384 and AES-256-GCM.
	KeyManagementAlgHPKE1 KeyManagementAlg = "HPKE-1"

	// KeyManagementAlgHPKE2 encrypts the content by HPKE with P-521, HKDF-SHA512 and AES-256-GCM.
	KeyManagementAlgHPKE2 KeyManagementAlg = "HPKE-2"

	// KeyManagementAlgHPKE3 encrypts the content by HPKE with X25519, HKDF-SHA256 and AES-128-GCM.
	KeyManagementAlgHPKE3 KeyManagementAlg = "HPKE-3"

	// KeyManagementAlgHPKE4 encrypts the content by HPKE with X25519, HKDF-SHA256 and ChaCha20-Poly1305.
	KeyManagementAlgHPKE4 KeyManagementAlg = "HPKE-4"

	// KeyManagementAlgHPKE7 encrypts the content by HPKE with P-256, HKDF-SHA256 and AES-256-GCM.
	KeyManagementAlgHPKE7 KeyManagementAlg = "HPKE-7"
)

// ContentEncryptionAlg is an algorithm which encrypts the content of a JSON Web Encryption, its 'enc'. Only the constants
// of this package are supported.
type ContentEncryptionAlg string

// The algorithms of [Encryption] which encrypt the content, RFC 7518 Section 5.
const (
	// ContentEncryptionAlgA128CBCHS256 is AES-128 in CBC mode with HMAC SHA-256. It is the default.
	ContentEncryptionAlgA128CBCHS256 ContentEncryptionAlg = "A128CBC-HS256"

	// ContentEncryptionAlgA192CBCHS384 is AES-192 in CBC mode with HMAC SHA-384.
	ContentEncryptionAlgA192CBCHS384 ContentEncryptionAlg = "A192CBC-HS384"

	// ContentEncryptionAlgA256CBCHS512 is AES-256 in CBC mode with HMAC SHA-512.
	ContentEncryptionAlgA256CBCHS512 ContentEncryptionAlg = "A256CBC-HS512"

	// ContentEncryptionAlgA128GCM is AES-128 in GCM.
	ContentEncryptionAlgA128GCM ContentEncryptionAlg = "A128GCM"

	// ContentEncryptionAlgA192GCM is AES-192 in GCM.
	ContentEncryptionAlgA192GCM ContentEncryptionAlg = "A192GCM"

	// ContentEncryptionAlgA256GCM is AES-256 in GCM.
	ContentEncryptionAlgA256GCM ContentEncryptionAlg = "A256GCM"
)

// Encryption is the pair of algorithms of a JSON Web Encryption, RFC 7516. The zero value means no encryption.
//
// A token or response for which it is set must be encrypted with exactly these algorithms, and one which is not is
// refused. One for which it is not set must not be encrypted.
//
// The key is one of [Config.DecryptionKeys], or one of the server for a request object. Only an Encryption which
// [NewClientSecretEncryption] made uses the client secret instead.
type Encryption struct {
	// Alg is the algorithm which protects the content encryption key, such as [KeyManagementAlgECDHESA256KW].
	Alg KeyManagementAlg

	// Enc is the algorithm which encrypts the content, such as [ContentEncryptionAlgA256GCM]. It defaults to
	// [ContentEncryptionAlgA128CBCHS256]. It must be empty when Alg is, and when Alg encrypts the content itself, such as
	// [KeyManagementAlgHPKE0].
	Enc ContentEncryptionAlg

	secret *clientSecretKey
}

// DecryptionKeys provides the private keys which decrypt what an authorization server encrypted for the client.
type DecryptionKeys interface {
	// DecryptionKeys returns the key set, which may change as keys are rotated. It is not modified, and is called from
	// several goroutines.
	//
	// The Key of an entry is a *rsa.PrivateKey, a *ecdsa.PrivateKey, a *ecdh.PrivateKey of X25519, a [hpke.PrivateKey] or,
	// for a key which lives in a device, a [jose.OpaqueKeyDecrypter]. A key whose 'use' is neither empty nor 'enc', or whose 'alg' is neither empty nor the
	// expected one, is not used.
	//
	// A device which fails while it decrypts gives [ErrDecryptionFailed], like a token which was made for another key,
	// as the two cannot be told apart. [Client.BackChannelLogout] refuses a Logout Token for neither. Check that the
	// device can be used before returning the set, and return an error when it cannot, which is [ErrKeysUnavailable].
	//
	// It is called before a credential is sent, to find out whether it answers, and again to decrypt. For an
	// authorization response or a Logout Token, which arrives before anything is sent, it is only called to decrypt. A
	// set which is nil or has no keys counts as a failure.
	DecryptionKeys(ctx context.Context) (*jose.JSONWebKeySet, error)
}

// StaticDecryptionKeys returns [DecryptionKeys] which always returns the keys of set. The list of keys is copied, though
// not the keys themselves. A set which is nil or has no keys is reported when it is used, as [ErrKeysUnavailable].
func StaticDecryptionKeys(set *jose.JSONWebKeySet) DecryptionKeys {
	var keys []jose.JSONWebKey

	if set != nil {
		keys = slices.Clone(set.Keys)
	}

	// The list is behind a pointer, which fmt does not follow. See [redacted].
	return staticDecryptionKeys{keys: &keys}
}

type staticDecryptionKeys struct {
	redacted

	keys *[]jose.JSONWebKey
}

// DecryptionKeys implements [DecryptionKeys].
func (s staticDecryptionKeys) DecryptionKeys(context.Context) (*jose.JSONWebKeySet, error) {
	return &jose.JSONWebKeySet{Keys: slices.Clone(*s.keys)}, nil
}

func (c *Client) decrypt(ctx context.Context, raw string, encryption Encryption) (string, error) {
	// The errors of jose are never included.
	object, err := jose.ParseEncryptedCompact(raw,
		[]jose.KeyAlgorithm{jose.KeyAlgorithm(encryption.Alg)}, permittedEncs(encryption))
	if err != nil {
		return "", ErrDecryptionFailed
	}

	if encryption.secret != nil {
		// There is only one secret, so a 'kid' is ignored and no other key can be expected.
		plaintext, err := object.Decrypt(encryption.secret.key)
		if err != nil {
			return "", ErrDecryptionFailed
		}

		return nestedJWS(plaintext)
	}

	set, err := c.loadDecryptionKeys(ctx)
	if err != nil {
		return "", err
	}

	kid := object.Header.KeyID

	for _, key := range set.Keys {
		// jose refuses a set when there is no 'kid', and does not compare the 'kid' of a single key, so the keys are chosen
		// here and given to it one at a time.
		if (kid != "" && key.KeyID != kid) || !fitsDecryption(key, encryption.Alg) {
			continue
		}

		// The whole key is passed so that jose also applies its 'key_ops'.
		plaintext, err := object.Decrypt(key)
		if err != nil {
			continue
		}

		return nestedJWS(plaintext)
	}

	// ASVS v5.0.0-11.2.5: the error does not say why, so that it is no oracle.
	return "", errUndecryptable
}

func nestedJWS(plaintext []byte) (string, error) {
	// OpenID Connect Core 1.0 Section 10: what was encrypted must be a signed JWT, so it was signed before it was
	// encrypted.
	if strings.Count(string(plaintext), ".") != 2 {
		return "", fmt.Errorf("%w: what was encrypted is not a compact jws", ErrSignatureInvalid)
	}

	return string(plaintext), nil
}

func permittedEncs(encryption Encryption) []jose.ContentEncryption {
	if encryption.Enc == "" {
		return nil
	}

	return []jose.ContentEncryption{jose.ContentEncryption(encryption.Enc)}
}

func fitsDecryption(key jose.JSONWebKey, alg KeyManagementAlg) bool {
	if (key.Use != "" && key.Use != keyUseEncryption) || (key.Algorithm != "" && key.Algorithm != string(alg)) {
		return false
	}

	switch key.Key.(type) {
	case *rsa.PrivateKey:
		return slices.Contains(rsaEncryptionAlgs, alg)
	case *ecdsa.PrivateKey:
		return slices.Contains(ecEncryptionAlgs, alg)
	case *ecdh.PrivateKey:
		return slices.Contains(x25519EncryptionAlgs, alg)
	case hpke.PrivateKey:
		return slices.Contains(mlkemEncryptionAlgs, alg)
	case jose.OpaqueKeyDecrypter:
		// Its type cannot be seen.
		return true
	default:
		return false
	}
}

func (c *Client) loadDecryptionKeys(ctx context.Context) (*jose.JSONWebKeySet, error) {
	set, err := c.config.DecryptionKeys.DecryptionKeys(ctx)

	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: the decryption keys: %w", ErrKeysUnavailable, err)
	case set == nil || len(set.Keys) == 0:
		return nil, fmt.Errorf("%w: there are no decryption keys", ErrKeysUnavailable)
	default:
		return set, nil
	}
}

func (c *Client) prepareDecryption(ctx context.Context, encryption Encryption) error {
	if encryption.Alg == "" || encryption.secret != nil {
		return nil
	}

	_, err := c.loadDecryptionKeys(ctx)

	return err
}

func checkEncryptionSupport(name string, encryption Encryption, algs, encs []string) error {
	switch {
	case encryption.Alg == "":
		return nil
	case advertises(algs, string(encryption.Alg)) && (encryption.Enc == "" || advertises(encs, string(encryption.Enc))):
		return nil
	default:
		return fmt.Errorf("%w: the %s encryption algorithm is not advertised", ErrMetadataUnsupported, name)
	}
}

func (c *Client) checkIDTokenEncryption(metadata Metadata) error {
	return checkEncryptionSupport("id token", c.config.IDTokenEncryption,
		metadata.IDTokenEncryptionAlgValuesSupported, metadata.IDTokenEncryptionEncValuesSupported)
}

func validateEncryption(config Config) error {
	public := slices.Contains(config.Auth.Methods(), methodNone)

	// OpenID Connect Core 1.0 Section 10.2: a public client cannot encrypt request objects with a client secret.
	if config.RequestObjects != nil && config.RequestObjects.encryption.secret != nil && public {
		return fmt.Errorf("%w: the request object encryption %s", ErrConfigInvalid, reasonPublicClientSecret)
	}

	for _, member := range []struct {
		name       string
		encryption Encryption
		signed     bool
		secret     bool
	}{
		{"id token", config.IDTokenEncryption, true, true},
		// A signed response mode always has a signature, whose algorithm is selected when none is configured.
		{"authorization response", config.AuthorizationEncryption, true, true},
		// Anyone can encrypt with a public key, so these must be signed too. With the client secret they must be as well, as
		// only a nested token is supported.
		{"userinfo", config.UserInfoEncryption, config.UserInfoSigningAlg != "", true},
		{"introspection", config.IntrospectionEncryption, config.IntrospectionSigningAlg != "", false},
	} {
		if member.encryption == (Encryption{}) {
			continue
		}

		reason := unsupportedEncryption(member.encryption)

		switch {
		case reason != "":
		// OpenID Connect Core 1.0 Section 10.2: a public client cannot use encryption with a client secret for
		// responses.
		case member.encryption.secret != nil && public:
			reason = reasonPublicClientSecret
		case member.encryption.secret != nil && !member.secret:
			reason = "cannot use the client secret, as RFC 9701 defines no key for it"
		case member.encryption.secret == nil && config.DecryptionKeys == nil:
			reason = "needs decryption keys"
		case !member.signed:
			reason = "needs its signing algorithm"
		default:
			continue
		}

		return fmt.Errorf("%w: the %s encryption %s", ErrConfigInvalid, member.name, reason)
	}

	return nil
}

func unsupportedEncryption(encryption Encryption) string {
	switch alg, enc := encryption.Alg, encryption.Enc; {
	// OpenID Connect Dynamic Client Registration 1.0 Section 2: an 'enc' is not accepted without an 'alg'.
	case alg == "":
		return "has an enc and no alg"
	case encryption.secret != nil:
		if encryption.secret.alg != alg || encryption.secret.enc != enc {
			return "was changed after NewClientSecretEncryption made it"
		}

		return ""
	case slices.Contains(clientSecretEncryptionAlgs, alg):
		return "has an alg which uses the client secret, and must be made by NewClientSecretEncryption"
	case !slices.Contains(supportedEncryptionAlgs, alg):
		return "has an alg which is not supported"
	case slices.Contains(integratedEncryptionAlgs, alg):
		if enc != "" {
			return "has an enc which its alg does not use"
		}

		return ""
	case !slices.Contains(contentEncryptions, enc):
		return "has an enc which is not supported"
	default:
		return ""
	}
}

func defaultEncryption(encryption Encryption) Encryption {
	if encryption.Alg != "" && encryption.Enc == "" && !slices.Contains(integratedEncryptionAlgs, encryption.Alg) {
		// OpenID Connect Dynamic Client Registration 1.0 Section 2: 'A128CBC-HS256' is the default 'enc' when only an
		// 'alg' is given.
		encryption.Enc = defaultContentEncryption
	}

	return encryption
}
