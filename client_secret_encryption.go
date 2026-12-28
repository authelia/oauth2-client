// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"slices"

	"authelia.com/provider/jose"
)

type clientSecretKey struct {
	redacted

	alg KeyManagementAlg
	enc ContentEncryptionAlg
	key []byte
}

// NewClientSecretEncryption returns an [Encryption] whose key is derived from the client secret,
// OpenID Connect Core 1.0 Section 10.2, for the algorithms which the client is registered with. It is for [Config.IDTokenEncryption],
// [Config.UserInfoEncryption], [Config.AuthorizationEncryption] and [WithRequestEncryption], which then need neither
// [Config.DecryptionKeys] nor a key of the server. RFC 9701 defines no such key, so [Config.IntrospectionEncryption]
// refuses it, and a public client must not use it.
//
// The alg is [KeyManagementAlgA128KW], [KeyManagementAlgA192KW], [KeyManagementAlgA256KW], [KeyManagementAlgA128GCMKW],
// [KeyManagementAlgA192GCMKW], [KeyManagementAlgA256GCMKW] or [KeyManagementAlgDirect], and enc defaults to
// [ContentEncryptionAlgA128CBCHS256]. Another algorithm is [ErrConfigInvalid], as is a secret with fewer bytes than the
// derived key, which is at most 32, or 48 and 64 with KeyManagementAlgDirect and [ContentEncryptionAlgA192CBCHS384] or
// [ContentEncryptionAlgA256CBCHS512]. The secret must be random, and not a password: anyone who has a token can try to
// guess it without asking the server. The algorithms of the result must not be changed.
//
// Prefer a key of the client. Whoever has the secret can read everything which was ever encrypted with it, and it is sent
// to the server with [ClientSecretBasic] and [ClientSecretPost]. With AES-GCM the same key must not encrypt more than 2^32
// messages, RFC 7518 Section 8.4, which is up to the server: prefer [KeyManagementAlgA256KW]. When the secret is changed,
// what was encrypted with the one before is refused.
func NewClientSecretEncryption(clientSecret string, alg KeyManagementAlg, enc ContentEncryptionAlg) (Encryption, error) {
	if !slices.Contains(clientSecretEncryptionAlgs, alg) {
		return Encryption{}, fmt.Errorf("%w: encryption with the client secret requires AES key wrapping or direct encryption", ErrConfigInvalid)
	}

	encryption := defaultEncryption(Encryption{Alg: alg, Enc: enc})
	if !slices.Contains(contentEncryptions, encryption.Enc) {
		return Encryption{}, fmt.Errorf("%w: the encryption with the client secret has an enc which is not supported", ErrConfigInvalid)
	}

	size := clientSecretKeyBytes[alg]
	if alg == KeyManagementAlgDirect {
		size = contentEncryptionKeyBytes[encryption.Enc]
	}

	if len(clientSecret) < size {
		return Encryption{}, fmt.Errorf("%w: the client secret must have at least %d bytes for %s with %s", ErrConfigInvalid, size, alg, encryption.Enc)
	}

	encryption.secret = &clientSecretKey{alg: alg, enc: encryption.Enc, key: deriveClientSecretKey(clientSecret, size)}

	return encryption, nil
}

func deriveClientSecretKey(clientSecret string, size int) []byte {
	// OpenID Connect Core 1.0 Section 10.2: the key is the left-most bits of the SHA-2 hash of the client secret which
	// its size calls for.
	switch {
	case size <= sha256.Size:
		sum := sha256.Sum256([]byte(clientSecret))

		return sum[:size]
	case size <= sha512.Size384:
		sum := sha512.Sum384([]byte(clientSecret))

		return sum[:size]
	default:
		sum := sha512.Sum512([]byte(clientSecret))

		return sum[:size]
	}
}

func (k *clientSecretKey) newEncrypter() (jose.Encrypter, error) {
	encrypter, err := jose.NewEncrypter(jose.ContentEncryption(k.enc), jose.Recipient{Algorithm: jose.KeyAlgorithm(k.alg), Key: k.key},
		(&jose.EncrypterOptions{}).WithContentType(requestObjectContentType))
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt the request object: %w", err)
	}

	return encrypter, nil
}
