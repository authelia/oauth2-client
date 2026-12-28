// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package interop

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

// SkipShort skips an interoperability test when the tests run with -short.
func SkipShort(t *testing.T) {
	t.Helper()

	if testing.Short() {
		t.Skip("interoperability tests do not run with -short")
	}
}

// RandomSecret returns a new client secret.
func RandomSecret(t *testing.T) string {
	t.Helper()

	secret := make([]byte, 32)

	_, err := rand.Read(secret)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(secret)
}

// PrivateKeySet returns the keys that a server signs with, which are only the given one.
func PrivateKeySet(key *rsa.PrivateKey) *jose.JSONWebKeySet {
	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: "server-sig", Algorithm: "RS256", Use: "sig"}}}
}
