// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/jwt"
)

// DPoPKey is a private key which proves possession of the tokens which are bound to it, DPoP of RFC 9449. It is made by
// [NewDPoPKey], and the zero value has no key. It is safe for concurrent use.
//
// It is redacted when it is formatted or logged.
type DPoPKey struct {
	redacted

	material *dpopKeyMaterial
}

type dpopKeyMaterial struct {
	signer jose.Signer

	opaque jose.OpaqueSigner

	alg        SigningAlg
	thumbprint string
}

// NewDPoPKey returns a [DPoPKey] which signs proofs with a private key, with the algorithm alg.
//
// The key is any asymmetric key which [jose.SigningKey] accepts, including a [jose.OpaqueSigner]. The algorithm must be
// an asymmetric one. A key which cannot sign with it is refused, except for a [jose.OpaqueSigner], which is not used
// before the first proof. Of a [jose.JSONWebKey] only the key itself is in a proof, not its 'kid' or other members.
//
// A [jose.OpaqueSigner] must have a public key, as tokens are bound to it. It may change its key by itself, after which
// no proof is made with it. When it changes between the check of its key and the signature, the proof has the earlier
// key and the signature of the new one, and the server refuses it. What is refused here is [ErrConfigInvalid].
func NewDPoPKey(key any, alg SigningAlg) (*DPoPKey, error) {
	if !isAsymmetric(alg) {
		return nil, fmt.Errorf("%w: dpop requires an asymmetric signing algorithm", ErrConfigInvalid)
	}

	// The key is first taken as it is given, so that the 'use', 'alg' and 'key_ops' of a JSON Web Key apply.
	checked, err := newAssertionSigner(key, alg, "", dpopProofType)
	if err != nil {
		return nil, fmt.Errorf("%w: the dpop signer cannot be created: %w", ErrConfigInvalid, err)
	}

	if err = checkPrivateKey(checked, key, alg); err != nil {
		return nil, err
	}

	// jose embeds the 'kid' and other members of a JSON Web Key, so it is given the key inside.
	material, inner := &dpopKeyMaterial{alg: alg}, innerKey(key)

	var public jose.JSONWebKey

	if opaque, ok := inner.(jose.OpaqueSigner); ok {
		current := opaque.Public()
		if current == nil {
			return nil, fmt.Errorf("%w: the dpop signer has no public key", ErrConfigInvalid)
		}

		public = jose.JSONWebKey{Key: current.Key}
		material.opaque, inner = opaque, pinnedSigner{OpaqueSigner: opaque, public: public}
	} else {
		private := jose.JSONWebKey{Key: inner}
		public = private.Public()
	}

	if material.thumbprint, err = dpopThumbprint(public); err != nil {
		return nil, fmt.Errorf("%w: the public key of the dpop key cannot be used: %w", ErrConfigInvalid, err)
	}

	options := (&jose.SignerOptions{EmbedJWK: true}).WithType(dpopProofType)

	if material.signer, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: inner}, options); err != nil {
		return nil, fmt.Errorf("%w: the dpop signer cannot be created: %w", ErrConfigInvalid, err)
	}

	return &DPoPKey{material: material}, nil
}

func innerKey(key any) any {
	switch k := key.(type) {
	case jose.JSONWebKey:
		return innerKey(k.Key)
	case *jose.JSONWebKey:
		return innerKey(k.Key)
	default:
		return key
	}
}

type pinnedSigner struct {
	jose.OpaqueSigner

	public jose.JSONWebKey
}

// Public implements [jose.OpaqueSigner].
func (s pinnedSigner) Public() *jose.JSONWebKey {
	public := s.public

	return &public
}

func dpopThumbprint(public jose.JSONWebKey) (string, error) {
	digest, err := public.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(digest), nil
}

// Thumbprint returns the JWK Thumbprint of the public key, RFC 7638, with SHA-256 and as base64url. It names the key,
// as in the 'jkt' of RFC 9449, and is not a secret.
func (k *DPoPKey) Thumbprint() string {
	if k == nil || k.material == nil {
		return ""
	}

	return k.material.thumbprint
}

// DPoPKeys provides the keys of DPoP, RFC 9449. It suits one key for the client, see [StaticDPoPKey], and one key for
// each login. Both methods may be called by several goroutines at the same time.
//
// An error of either is [ErrKeysUnavailable], which says that trying again later may help. No credential or token has
// been sent then. The error is also in the chain of the one which is returned, with its message, so it must have no
// secret.
//
// The library stores only the [DPoPKey.Thumbprint] of a key, never the private key. The thumbprint is not a secret, so it
// can be stored, logged and used to look up a key.
//
// A proof names the URL of the request. A host which is not ASCII must be written in punycode in the URLs of the
// metadata or the configuration, and of the requests of [NewHTTPClient], for DPoP to work, as it is sent in that form
// and the server compares the two.
type DPoPKeys interface {
	// NewKey returns the key for a new login or grant, and is called once for each: by [Client.Authorize],
	// [Client.DeviceAuthorize] and the other grants, such as [Client.ClientCredentials]. The exchange of a code, the polls
	// of a device and each refresh use the key with which the login began.
	//
	// It may be a new key or always the same one. Unless it is always the same, it must be stored under its
	// [DPoPKey.Thumbprint] before it is returned, as nothing is called later to say that it is in use. A login which then
	// fails or is never completed leaves the key unused. A nil key is [ErrDPoPKeyMissing].
	NewKey(ctx context.Context) (*DPoPKey, error)

	// Key returns the key with this thumbprint, which a stored value or a token names, and which is never empty. Only that
	// key will do, as tokens are bound to it. So the key of a login must be kept for as long as its tokens are used, also
	// by another process or after a restart when they are.
	//
	// For a thumbprint which is not known it must return nil and no error, never a new key. That is [ErrDPoPKeyMissing],
	// which says that the login cannot be used again, and so is a key with another thumbprint. An error means that the
	// store failed and that trying again later may help, so an error such as [database/sql.ErrNoRows] must become nil.
	Key(ctx context.Context, thumbprint string) (*DPoPKey, error)
}

// StaticDPoPKey returns [DPoPKeys] whose only key is key, which is also that of each new login. A nil key is reported when
// it is used, as [ErrDPoPKeyMissing], and so is a request for the key of another thumbprint.
func StaticDPoPKey(key *DPoPKey) DPoPKeys {
	return staticDPoPKey{key: key}
}

type staticDPoPKey struct {
	redacted

	key *DPoPKey
}

// NewKey implements [DPoPKeys].
func (s staticDPoPKey) NewKey(context.Context) (*DPoPKey, error) {
	return s.key, nil
}

// Key implements [DPoPKeys].
func (s staticDPoPKey) Key(_ context.Context, thumbprint string) (*DPoPKey, error) {
	if s.key.Thumbprint() != thumbprint {
		return nil, nil
	}

	return s.key, nil
}

func loginDPoPKey(ctx context.Context, keys DPoPKeys) (*DPoPKey, error) {
	return obtainedDPoPKey(keys.NewKey(ctx))
}

func noDPoPKeys(setting string) error {
	return fmt.Errorf("%w: no dpop keys are configured with %s", ErrDPoPKeyMissing, setting)
}

func dpopKey(ctx context.Context, keys DPoPKeys, setting, thumbprint string) (*DPoPKey, error) {
	switch {
	case thumbprint == "":
		return nil, fmt.Errorf("%w: there is no thumbprint which names the key", ErrDPoPKeyMissing)
	case keys == nil:
		return nil, noDPoPKeys(setting)
	}

	key, err := obtainedDPoPKey(keys.Key(ctx, thumbprint))
	if err != nil {
		return nil, err
	}

	if key.Thumbprint() != thumbprint {
		return nil, fmt.Errorf("%w: the key is not the one which was asked for", ErrDPoPKeyMissing)
	}

	return key, nil
}

func obtainedDPoPKey(key *DPoPKey, err error) (*DPoPKey, error) {
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: the dpop key: %w", ErrKeysUnavailable, err)
	case key.Thumbprint() == "":
		return nil, fmt.Errorf("%w: there is no key", ErrDPoPKeyMissing)
	default:
		return key, nil
	}
}

func (c *Client) newLoginKey(ctx context.Context, resolved *resolvedMetadata) (*DPoPKey, error) {
	if c.config.DPoP == nil {
		return nil, nil
	}

	key, err := loginDPoPKey(ctx, c.config.DPoP)
	if err != nil {
		return nil, err
	}

	return c.supportedKey(resolved, key)
}

func (c *Client) storedKey(ctx context.Context, resolved *resolvedMetadata, thumbprint string) (*DPoPKey, error) {
	if thumbprint == "" {
		return nil, nil
	}

	key, err := dpopKey(ctx, c.config.DPoP, settingConfigDPoP, thumbprint)
	if err != nil {
		return nil, err
	}

	return c.supportedKey(resolved, key)
}

func (c *Client) checkDPoPConfigured(thumbprint string) error {
	if thumbprint == "" || c.config.DPoP != nil {
		return nil
	}

	return noDPoPKeys(settingConfigDPoP)
}

func (c *Client) supportedKey(resolved *resolvedMetadata, key *DPoPKey) (*DPoPKey, error) {
	if err := c.checkFAPIKey(key); err != nil {
		return nil, err
	}

	if !advertises(resolved.metadata.DPoPSigningAlgValuesSupported, string(key.material.alg)) {
		return nil, fmt.Errorf("%w: the dpop signing algorithm is not advertised", ErrMetadataUnsupported)
	}

	return key, nil
}

func (k *DPoPKey) proof(now time.Time, random io.Reader, method string, target *url.URL, host, accessToken, nonce string) (string, error) {
	// An opaque signer may have changed its key, which would not be the one of the thumbprint and of the tokens.
	if opaque := k.material.opaque; opaque != nil {
		current := opaque.Public()
		if current == nil {
			return "", fmt.Errorf("%w: the dpop signer has no public key", ErrDPoPKeyMissing)
		}

		if thumbprint, err := dpopThumbprint(jose.JSONWebKey{Key: current.Key}); err != nil || thumbprint != k.material.thumbprint {
			return "", fmt.Errorf("%w: the dpop signer has changed its key", ErrDPoPKeyMissing)
		}
	}

	id, err := newAssertionID(random)
	if err != nil {
		return "", fmt.Errorf("failed to generate the dpop proof identifier: %w", err)
	}

	if method == "" {
		method = http.MethodGet
	}

	// ASVS v5.0.0-10.3.5: the proof is of one request, so that a stolen token cannot be used without the key.
	claims := map[string]any{
		claimID:         id,
		claimHTTPMethod: method,
		claimHTTPURI:    dpopTargetURI(target, host),
		claimIssuedAt:   jwt.NewNumericDate(now),
	}

	if accessToken != "" {
		digest := sha256.Sum256([]byte(accessToken))
		claims[claimDPoPAccessTokenHash] = base64.RawURLEncoding.EncodeToString(digest[:])
	}

	if nonce != "" {
		claims[claimNonce] = nonce
	}

	proof, err := jwt.Signed(k.material.signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("failed to sign the dpop proof: %w", err)
	}

	return proof, nil
}

func dpopTargetURI(target *url.URL, host string) string {
	if host == "" {
		host = target.Host
	}

	host = withoutZone(host[strings.LastIndexByte(host, '@')+1:])

	path := target.EscapedPath()
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	return target.Scheme + "://" + host + path
}

func withoutZone(host string) string {
	end := strings.LastIndexByte(host, ']')
	if !strings.HasPrefix(host, "[") || end < 0 {
		return host
	}

	if zone := strings.LastIndexByte(host[:end], '%'); zone >= 0 {
		return host[:zone] + host[end:]
	}

	return host
}

type dpopNonces struct {
	redacted

	mu      sync.Mutex
	origins map[string]*dpopNonce
	uses    uint64
}

type dpopNonce struct {
	value string

	used uint64
}

func (n *dpopNonces) nonce(target *url.URL) string {
	return n.nonceAt(originOf(target))
}

func (n *dpopNonces) nonceAt(origin string) string {
	n.mu.Lock()
	defer n.mu.Unlock()

	entry, ok := n.origins[origin]
	if !ok {
		return ""
	}

	n.uses++
	entry.used = n.uses

	return entry.value
}

func (n *dpopNonces) keep(target *url.URL, header http.Header) string {
	return n.keepAt(originOf(target), header)
}

func (n *dpopNonces) keepAt(origin string, header http.Header) string {
	value := dpopNonceOf(header)
	if value == "" {
		return ""
	}

	n.mu.Lock()
	defer n.mu.Unlock()

	if n.origins == nil {
		n.origins = map[string]*dpopNonce{}
	}

	if _, ok := n.origins[origin]; !ok && len(n.origins) >= maxDPoPOrigins {
		var oldest string

		for candidate, entry := range n.origins {
			if oldest == "" || entry.used < n.origins[oldest].used {
				oldest = candidate
			}
		}

		delete(n.origins, oldest)
	}

	n.uses++
	n.origins[origin] = &dpopNonce{value: value, used: n.uses}

	return value
}

func dpopNonceOf(header http.Header) string {
	values := header.Values(headerDPoPNonce)
	if len(values) != 1 || len(values[0]) > maxDPoPNonceLength {
		return ""
	}

	// NQCHAR is a printable ASCII character other than the space, '"' and '\'.
	for _, c := range []byte(values[0]) {
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return ""
		}
	}

	return values[0]
}

func originOf(target *url.URL) string {
	host := target.Hostname()
	if isASCII(host) {
		host = strings.ToLower(host)
	}

	return strings.ToLower(target.Scheme) + "://" + net.JoinHostPort(host, portOf(target))
}
