// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestEncryptedLogin(t *testing.T) {
	interop.SkipShort(t)

	const (
		idToken       = paramIDToken
		userInfo      = "userinfo"
		introspection = "introspection"
	)

	testCases := []struct {
		name       string
		configured rp.Encryption
		encryption rp.Encryption
		key        func(t *testing.T) crypto.Signer
		plain      string
	}{
		{
			name:       "ShouldDecryptEveryResponseWithECDH",
			configured: rp.Encryption{Alg: algECDHESA256KW, Enc: encA256GCM},
			encryption: rp.Encryption{Alg: algECDHESA256KW, Enc: encA256GCM},
			key:        func(t *testing.T) crypto.Signer { return newECKey(t) },
		},
		{
			name:       "ShouldDecryptEveryResponseWithRSAAndTheDefaultContentEncryption",
			configured: rp.Encryption{Alg: algRSAOAEP256},
			encryption: rp.Encryption{Alg: algRSAOAEP256, Enc: encA128CBCHS256},
			key:        func(t *testing.T) crypto.Signer { return newRSAKey(t) },
		},
		{
			name:       "ShouldRefuseAnIDTokenWhichIsNotEncrypted",
			configured: rp.Encryption{Alg: algECDHES, Enc: encA256GCM},
			encryption: rp.Encryption{Alg: algECDHES, Enc: encA256GCM},
			key:        func(t *testing.T) crypto.Signer { return newECKey(t) },
			plain:      idToken,
		},
		{
			name:       "ShouldRefuseAUserInfoResponseWhichIsNotEncrypted",
			configured: rp.Encryption{Alg: algECDHES, Enc: encA256GCM},
			encryption: rp.Encryption{Alg: algECDHES, Enc: encA256GCM},
			key:        func(t *testing.T) crypto.Signer { return newECKey(t) },
			plain:      userInfo,
		},
		{
			name:       "ShouldRefuseAnIntrospectionResponseWhichIsNotEncrypted",
			configured: rp.Encryption{Alg: algECDHES, Enc: encA256GCM},
			encryption: rp.Encryption{Alg: algECDHES, Enc: encA256GCM},
			key:        func(t *testing.T) crypto.Signer { return newECKey(t) },
			plain:      introspection,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := tc.key(t)
			secret := interop.RandomSecret(t)

			registration := newRegistration(secret, methodClientSecretBasic)
			registration.JSONWebKeys = encryptionKeys(key.Public(), string(tc.encryption.Alg))
			registration.IDTokenSignedResponseAlg = algRS256
			registration.UserinfoSignedResponseAlg = algRS256
			registration.IntrospectionSignedResponseAlg = algRS256

			registered := map[string]rp.Encryption{idToken: tc.encryption, userInfo: tc.encryption, introspection: tc.encryption}
			delete(registered, tc.plain)

			registration.IDTokenEncryptedResponseAlg, registration.IDTokenEncryptedResponseEnc = string(registered[idToken].Alg), string(registered[idToken].Enc)
			registration.UserinfoEncryptedResponseAlg, registration.UserinfoEncryptedResponseEnc = string(registered[userInfo].Alg), string(registered[userInfo].Enc)
			registration.IntrospectionEncryptedResponseAlg, registration.IntrospectionEncryptedResponseEnc = string(registered[introspection].Alg), string(registered[introspection].Enc)

			p := newSecurityProvider(t, registration)

			for _, name := range []string{idToken, userInfo, introspection} {
				p.metadata[name+"_encryption_alg_values_supported"] = []string{string(tc.encryption.Alg)}
				p.metadata[name+"_encryption_enc_values_supported"] = []string{string(tc.encryption.Enc)}
			}

			client := newClient(t, p, rp.ClientSecretBasic(secret), func(config *rp.Config) {
				config.DecryptionKeys = rp.StaticDecryptionKeys(encryptionKeys(key, string(tc.encryption.Alg)))
				config.IDTokenEncryption = tc.configured
				config.UserInfoSigningAlg, config.UserInfoEncryption = algRS256, tc.configured
				config.IntrospectionSigningAlg, config.IntrospectionEncryption = algRS256, tc.configured
			})

			state, mode, parameters := authorize(t, p, client)
			result, err := client.Callback(t.Context(), state, mode, parameters)

			tokens := p.received(pathToken)
			require.Len(t, tokens, 1)

			arrived, ok := jsonBody(t, tokens[0])[paramIDToken].(string)
			require.True(t, ok)

			if tc.plain == idToken {
				requireJWS(t, arrived)
				require.ErrorIs(t, err, rp.ErrDecryptionFailed)
				assert.Nil(t, result)

				return
			}

			require.NoError(t, err)
			requireSignedIn(t, result)

			inside := requireJWE(t, arrived, tc.encryption.Alg, tc.encryption.Enc, key)
			assert.Equal(t, "JWT", jwtPart(t, arrived, 0)["cty"])
			requireJWS(t, inside)
			assert.Equal(t, inside, result.IDToken.Raw)

			info, err := client.UserInfo(t.Context(), result)

			responses := p.received(pathUserInfo)
			require.Len(t, responses, 1)
			assert.Equal(t, contentTypeJWT, responses[0].responseHeader.Get(headerContentType))

			if tc.plain == userInfo {
				requireJWS(t, string(responses[0].response))
				require.ErrorIs(t, err, rp.ErrDecryptionFailed)
				require.ErrorIs(t, err, rp.ErrResponseInvalid)
				assert.Nil(t, info)
			} else {
				require.NoError(t, err)
				assert.Equal(t, subject, info.Claims.Subject())
				assert.Equal(t, subject, requireJWS(t, requireJWE(t, string(responses[0].response), tc.encryption.Alg, tc.encryption.Enc, key))[claimSubject])
			}

			answer, err := client.Introspect(t.Context(), result.Token.AccessToken, rp.TokenTypeHintAccessToken)

			responses = p.received(pathIntrospect)
			require.Len(t, responses, 1)

			if tc.plain == introspection {
				requireJWS(t, string(responses[0].response))
				require.ErrorIs(t, err, rp.ErrDecryptionFailed)
				require.ErrorIs(t, err, rp.ErrResponseInvalid)
				assert.Nil(t, answer)

				return
			}

			require.NoError(t, err)
			assert.True(t, answer.Active)
			assert.Contains(t, requireJWS(t, requireJWE(t, string(responses[0].response), tc.encryption.Alg, tc.encryption.Enc, key)), claimTokenIntrospection)

			if tc.plain != "" {
				return
			}

			refreshed, err := client.Refresh(t.Context(), result)
			require.NoError(t, err)
			requireSignedIn(t, refreshed)

			tokens = p.received(pathToken)
			require.Len(t, tokens, 2)

			arrived, ok = jsonBody(t, tokens[1])[paramIDToken].(string)
			require.True(t, ok)
			assert.Equal(t, requireJWE(t, arrived, tc.encryption.Alg, tc.encryption.Enc, key), refreshed.IDToken.Raw)
		})
	}
}

func TestRequestObjectLogin(t *testing.T) {
	interop.SkipShort(t)

	encrypted := rp.Encryption{Alg: algECDHESA256KW, Enc: encA256GCM}

	testCases := []struct {
		name       string
		encryption rp.Encryption
		pushed     bool
	}{
		{name: "ShouldSendItByValue"},
		{name: "ShouldPushIt", pushed: true},
		{name: "ShouldSendItEncryptedByValue", encryption: encrypted},
		{name: "ShouldPushItEncrypted", encryption: encrypted, pushed: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, auth, key := requestObjectSetup(t, tc.encryption)

			var objectOptions []rp.RequestObjectOption
			if tc.encryption.Alg != "" {
				objectOptions = append(objectOptions, rp.WithRequestEncryption(tc.encryption))
			}

			client := newClient(t, p, auth, withRequestObjects(t, key, objectOptions...))

			options := []rp.AuthorizeOption{rp.WithResources(resourceURI)}
			if tc.pushed {
				options = append(options, rp.WithPAR())
			}

			request, err := client.Authorize(t.Context(), redirectURI, options...)
			require.NoError(t, err)

			authorizationURL, err := url.Parse(request.URL)
			require.NoError(t, err)

			query := authorizationURL.Query()

			var object string

			if tc.pushed {
				assert.Equal(t, []string{paramClientID, paramRequestURI}, slices.Sorted(maps.Keys(query)))

				pushed := p.received(pathPAR)
				require.Len(t, pushed, 1)
				assert.Equal(t, []string{paramClientID, paramRequest}, slices.Sorted(maps.Keys(pushed[0].form)))
				assert.Equal(t, http.StatusCreated, pushed[0].status)

				object = pushed[0].form.Get(paramRequest)
			} else {
				assert.Equal(t, []string{paramClientID, paramRequest, paramResponseType, paramScope}, slices.Sorted(maps.Keys(query)))

				object = query.Get(paramRequest)

				query.Set(paramState, "another")
				query.Set(paramRedirectURI, "https://attacker.example.test/callback")
				query.Set(paramResource, "https://attacker.example.test")
				authorizationURL.RawQuery = query.Encode()
			}

			signed := object
			if tc.encryption.Alg != "" {
				signed = requireJWE(t, object, tc.encryption.Alg, tc.encryption.Enc, p.encryptionKey)
				assert.Equal(t, serverEncryptionKeyID, jwtPart(t, object, 0)["kid"])
			}

			claims := requireJWS(t, signed)
			assert.Equal(t, "oauth-authz-req+jwt", jwtPart(t, signed, 0)["typ"])
			assert.Equal(t, request.State.State, claims[paramState])
			assert.Equal(t, redirectURI, claims[paramRedirectURI])
			assert.Equal(t, resourceURI, claims[paramResource])
			assert.Equal(t, clientID, claims[claimIssuer])
			assert.Equal(t, p.server.URL, claims[claimAudience])
			assert.NotContains(t, claims, claimSubject)

			mode, parameters, err := rp.CallbackParameters(browse(t, p, authorizationURL.String()))
			require.NoError(t, err)

			sent := p.received(pathAuthorize)
			require.Len(t, sent, 1)

			for _, name := range []string{paramState, paramRedirectURI, paramResource, paramNonce, paramCodeChallenge} {
				if value := sent[0].query.Get(name); value != "" {
					assert.NotEqual(t, claims[name], value, "%s was sent outside the object", name)
				}
			}

			result, err := client.Callback(t.Context(), request.State, mode, parameters)
			require.NoError(t, err)
			requireSignedIn(t, result)
			assert.Equal(t, []string{resourceURI}, p.audience(t, result.Token.AccessToken))
		})
	}

	t.Run("ShouldBeRefusedWithoutOne", func(t *testing.T) {
		p, auth, _ := requestObjectSetup(t, rp.Encryption{})
		delete(p.metadata, metadataRequireSignedRequestObject)

		client := newClient(t, p, auth)

		request, err := client.Authorize(t.Context(), redirectURI)
		require.NoError(t, err)

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, request.URL, nil)
		require.NoError(t, err)

		response, err := p.server.Client().Do(req)
		require.NoError(t, err)

		defer response.Body.Close()

		assert.Equal(t, http.StatusBadRequest, response.StatusCode)

		sent := p.received(pathAuthorize)
		require.Len(t, sent, 1)
		assert.Equal(t, errorInvalidRequest, sent[0].errorCode)
		assert.Contains(t, jsonBody(t, sent[0])[paramErrorDescription], "Request Object")
	})

	t.Run("ShouldBeRefusedWithAnotherKey", func(t *testing.T) {
		p, auth, _ := requestObjectSetup(t, rp.Encryption{})
		client := newClient(t, p, auth, withRequestObjects(t, newECKey(t)))

		_, err := client.Authorize(t.Context(), redirectURI, rp.WithPAR())

		var serverError *rp.ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, errorInvalidRequestObject, serverError.Code)
	})
}

func TestSignedResponseLogin(t *testing.T) {
	interop.SkipShort(t)

	encrypted := rp.Encryption{Alg: algECDHESA256KW, Enc: encA256GCM}

	testCases := []struct {
		name        string
		mode        rp.ResponseMode
		delivery    rp.ResponseMode
		encryption  rp.Encryption
		serverError string
		strip       bool
		unencrypted bool
	}{
		{name: "ShouldAcceptAResponseInTheQuery", mode: rp.ResponseModeQueryJWT, delivery: rp.ResponseModeQuery},
		{name: "ShouldAcceptTheDefaultDelivery", mode: rp.ResponseModeJWT, delivery: rp.ResponseModeQuery},
		{name: "ShouldAcceptAResponseInAForm", mode: rp.ResponseModeFormPostJWT, delivery: rp.ResponseModeFormPost},
		{name: "ShouldAcceptAnEncryptedResponseInTheQuery", mode: rp.ResponseModeQueryJWT, delivery: rp.ResponseModeQuery, encryption: encrypted},
		{name: "ShouldAcceptAnEncryptedResponseInAForm", mode: rp.ResponseModeFormPostJWT, delivery: rp.ResponseModeFormPost, encryption: encrypted},
		{name: "ShouldReportASignedError", mode: rp.ResponseModeQueryJWT, delivery: rp.ResponseModeQuery, serverError: errorInvalidTarget},
		{name: "ShouldReportAnEncryptedError", mode: rp.ResponseModeFormPostJWT, delivery: rp.ResponseModeFormPost, encryption: encrypted, serverError: errorInvalidTarget},
		{name: "ShouldRefuseAPlainResponse", mode: rp.ResponseModeQueryJWT, delivery: rp.ResponseModeQuery, strip: true},
		{name: "ShouldRefuseAResponseWhichIsNotEncrypted", mode: rp.ResponseModeQueryJWT, delivery: rp.ResponseModeQuery, encryption: encrypted, unencrypted: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := newECKey(t)
			secret := interop.RandomSecret(t)

			registration := newRegistration(secret, methodClientSecretBasic)
			registration.AuthorizationSignedResponseAlg = algRS256
			registration.JSONWebKeys = encryptionKeys(key.Public(), string(encrypted.Alg))

			if !tc.unencrypted {
				registration.AuthorizationEncryptedResponseAlg = string(tc.encryption.Alg)
				registration.AuthorizationEncryptedResponseEnc = string(tc.encryption.Enc)
			}

			p := newSecurityProvider(t, registration)
			p.metadata[metadataResponseModesSupported] = []string{string(rp.ResponseModeQuery), string(rp.ResponseModeFormPost), string(rp.ResponseModeJWT), string(rp.ResponseModeQueryJWT), string(rp.ResponseModeFormPostJWT)}
			p.metadata[metadataAuthorizationSigningAlgValuesSupported] = []string{algRS256}
			p.metadata[metadataAuthorizationEncryptionAlgValuesSupported] = []string{string(encrypted.Alg)}
			p.metadata[metadataAuthorizationEncryptionEncValuesSupported] = []string{string(encrypted.Enc)}

			client := newClient(t, p, rp.ClientSecretBasic(secret), func(config *rp.Config) {
				config.ResponseMode = tc.mode
				config.AuthorizationEncryption = tc.encryption

				if tc.encryption.Alg != "" {
					config.DecryptionKeys = rp.StaticDecryptionKeys(encryptionKeys(key, ""))
				}
			})

			var options []rp.AuthorizeOption
			if tc.serverError != "" {
				options = append(options, rp.WithResources("https://other.example.test"))
			}

			request, err := client.Authorize(t.Context(), redirectURI, options...)
			require.NoError(t, err)

			authorizationURL, err := url.Parse(request.URL)
			require.NoError(t, err)
			require.Equal(t, string(tc.mode), authorizationURL.Query().Get(paramResponseMode))

			if tc.strip {
				query := authorizationURL.Query()
				query.Del(paramResponseMode)
				authorizationURL.RawQuery = query.Encode()
			}

			mode, parameters, err := rp.CallbackParameters(browse(t, p, authorizationURL.String()))
			require.NoError(t, err)
			require.Equal(t, tc.delivery, mode)

			result, err := client.Callback(t.Context(), request.State, mode, parameters)

			if tc.strip {
				require.NotEmpty(t, parameters.Get(paramCode))
				require.ErrorIs(t, err, rp.ErrResponseInvalid)
				assert.Nil(t, result)
				assert.Empty(t, p.received(pathToken), "the code must not be sent")

				return
			}

			require.Equal(t, []string{paramResponse}, slices.Sorted(maps.Keys(parameters)))

			response := parameters.Get(paramResponse)

			if tc.unencrypted {
				requireJWS(t, response)
				require.ErrorIs(t, err, rp.ErrDecryptionFailed)
				assert.Nil(t, result)
				assert.Empty(t, p.received(pathToken), "the code must not be sent")

				return
			}

			if tc.encryption.Alg != "" {
				response = requireJWE(t, response, tc.encryption.Alg, tc.encryption.Enc, key)
			}

			claims := requireJWS(t, response)
			assert.Equal(t, p.server.URL, claims[claimIssuer])
			assert.Equal(t, request.State.State, claims[paramState])

			if tc.serverError != "" {
				assert.Equal(t, tc.serverError, claims[paramError])

				var serverError *rp.ServerError

				require.ErrorAs(t, err, &serverError)
				assert.Equal(t, tc.serverError, serverError.Code)
				assert.Nil(t, result)

				return
			}

			assert.NotEmpty(t, claims[paramCode])
			require.NoError(t, err)
			requireSignedIn(t, result)
		})
	}
}

func TestMutualTLSLogin(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name    string
		setup   func(t *testing.T, p *testProvider, client *registration) (tls.Certificate, rp.ClientAuth)
		methods []string
	}{
		{
			name: "ShouldAuthenticateWithTLSClientAuth",
			setup: func(t *testing.T, p *testProvider, client *registration) (tls.Certificate, rp.ClientAuth) {
				authority := newAuthority(t)

				p.config.MTLSClientCertificateRoots = x509.NewCertPool()
				p.config.MTLSClientCertificateRoots.AddCert(authority.Leaf)

				client.TokenEndpointAuthMethod = methodTLSClientAuth
				client.TLSClientAuthSANDNS = certificateName

				return newCertificate(t, &authority), rp.TLSClientAuth()
			},
			methods: []string{methodNone},
		},
		{
			name: "ShouldAuthenticateWithSelfSignedTLSClientAuth",
			setup: func(t *testing.T, _ *testProvider, client *registration) (tls.Certificate, rp.ClientAuth) {
				certificate := newCertificate(t, nil)

				client.TokenEndpointAuthMethod = methodSelfSignedTLSClientAuth
				client.JSONWebKeys = certificateKeys(certificate.Leaf)

				return certificate, rp.SelfSignedTLSClientAuth()
			},
			methods: []string{methodNone},
		},
		{
			name: "ShouldBindTokensOfAClientWithASecret",
			setup: func(t *testing.T, _ *testProvider, client *registration) (tls.Certificate, rp.ClientAuth) {
				secret := interop.RandomSecret(t)
				setSecret(client, secret)

				return newCertificate(t, nil), rp.ClientSecretBasic(secret)
			},
			methods: []string{methodClientSecretBasic},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			registration := newRegistration("", methodClientSecretBasic)
			registration.ClientSecret = nil
			registration.TLSClientCertificateBoundAccessTokens = true

			p := newSecurityProvider(t, registration)
			p.enableMutualTLS()

			certificate, auth := tc.setup(t, p, registration)
			registration.RevocationEndpointAuthMethod = registration.TokenEndpointAuthMethod
			registration.IntrospectionEndpointAuthMethod = registration.TokenEndpointAuthMethod

			thumbprint := certificateThumbprint(certificate.Leaf)

			httpClient, err := rp.HTTPClientWithCertificate(p.server.Client(), certificate)
			require.NoError(t, err)

			client := newClient(t, p, auth, func(config *rp.Config) {
				config.HTTPClient = httpClient
				config.MutualTLS = tc.methods[0] != methodNone
			})

			result := login(t, p, client, rp.WithPAR())
			assert.Equal(t, thumbprint, boundCertificate(t, p, result.Token.AccessToken))

			refreshed, err := client.Refresh(t.Context(), result)
			require.NoError(t, err)
			requireSignedIn(t, refreshed)
			assert.Equal(t, thumbprint, boundCertificate(t, p, refreshed.Token.AccessToken))

			info, err := client.UserInfo(t.Context(), refreshed)
			require.NoError(t, err)
			assert.Equal(t, subject, info.Claims.Subject())

			assert.Equal(t, http.StatusOK, callAPI(t, p.server.URL+pathAlias+pathUserInfo, &refreshed.Token, rp.WithBaseHTTPClient(httpClient)))

			assert.Equal(t, http.StatusUnauthorized, callAPI(t, p.server.URL+pathAlias+pathUserInfo, &refreshed.Token, rp.WithBaseHTTPClient(p.server.Client())))

			other, err := rp.HTTPClientWithCertificate(p.server.Client(), newCertificate(t, nil))
			require.NoError(t, err)
			assert.Equal(t, http.StatusUnauthorized, callAPI(t, p.server.URL+pathAlias+pathUserInfo, &refreshed.Token, rp.WithBaseHTTPClient(other)))

			answer, err := client.Introspect(t.Context(), refreshed.Token.AccessToken, rp.TokenTypeHintAccessToken)
			require.NoError(t, err)
			assert.True(t, answer.Active)

			require.NoError(t, client.Revoke(t.Context(), refreshed.Token.RefreshToken, rp.TokenTypeHintRefreshToken))

			device, err := client.DeviceAuthorize(t.Context())
			require.NoError(t, err)

			decide(t, p, device, decisionApprove)

			signedIn, err := client.DeviceWait(t.Context(), device)
			require.NoError(t, err)
			assert.Equal(t, thumbprint, boundCertificate(t, p, signedIn.Token.AccessToken))

			for _, path := range []string{pathToken, pathPAR, pathDeviceAuthorization, pathRevoke, pathIntrospect} {
				assert.Empty(t, p.received(path), path)

				requests := p.received(pathAlias + path)
				require.NotEmpty(t, requests, path)

				for _, request := range requests {
					assert.Equal(t, thumbprint, request.certificate, path)
					assert.Equal(t, tc.methods, request.authentication(), path)
					assert.Less(t, request.status, http.StatusBadRequest, "%s: %s", path, request.response)
				}
			}

			assert.Empty(t, p.received(pathUserInfo))
			assert.Equal(t, thumbprint, p.received(pathAlias + pathUserInfo)[0].certificate)
		})
	}

	t.Run("ShouldBeRefusedWithoutACertificate", func(t *testing.T) {
		registration := newRegistration("", methodSelfSignedTLSClientAuth)
		registration.ClientSecret = nil
		registration.JSONWebKeys = certificateKeys(newCertificate(t, nil).Leaf)

		p := newSecurityProvider(t, registration)
		p.enableMutualTLS()

		client := newClient(t, p, rp.SelfSignedTLSClientAuth())

		state, mode, parameters := authorize(t, p, client)

		result, err := client.Callback(t.Context(), state, mode, parameters)

		var serverError *rp.ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, errorInvalidClient, serverError.Code)
		assert.Nil(t, result)

		requests := p.received(pathAlias + pathToken)
		require.Len(t, requests, 1)
		assert.Empty(t, requests[0].certificate)
	})
}

func TestMutualTLSRefusesAnotherCertificate(t *testing.T) {
	interop.SkipShort(t)

	selfSigned := func(t *testing.T, _ *testProvider, client *registration) {
		client.TokenEndpointAuthMethod = methodSelfSignedTLSClientAuth
		client.JSONWebKeys = certificateKeys(newCertificate(t, nil).Leaf)
	}

	authority := newAuthority(t)

	issued := func(_ *testing.T, p *testProvider, client *registration) {
		p.config.MTLSClientCertificateRoots = x509.NewCertPool()
		p.config.MTLSClientCertificateRoots.AddCert(authority.Leaf)

		client.TokenEndpointAuthMethod = methodTLSClientAuth
		client.TLSClientAuthSANDNS = certificateName
	}

	testCases := []struct {
		name      string
		register  func(t *testing.T, p *testProvider, client *registration)
		presented func(t *testing.T) tls.Certificate
		auth      rp.ClientAuth
	}{
		{
			name:      "ShouldRefuseAnotherSelfSignedCertificate",
			register:  selfSigned,
			presented: func(t *testing.T) tls.Certificate { return newCertificate(t, nil) },
			auth:      rp.SelfSignedTLSClientAuth(),
		},
		{
			name:     "ShouldRefuseACertificateOfAnotherAuthority",
			register: issued,
			presented: func(t *testing.T) tls.Certificate {
				another := newAuthority(t)

				return newCertificate(t, &another)
			},
			auth: rp.TLSClientAuth(),
		},
		{
			name:     "ShouldRefuseACertificateWithAnotherSubject",
			register: issued,
			presented: func(t *testing.T) tls.Certificate {
				return newCertificateNamed(t, &authority, "other.example.test")
			},
			auth: rp.TLSClientAuth(),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			registration := newRegistration("", methodClientSecretBasic)
			registration.ClientSecret = nil

			p := newSecurityProvider(t, registration)
			p.enableMutualTLS()
			tc.register(t, p, registration)

			certificate := tc.presented(t)
			httpClient, err := rp.HTTPClientWithCertificate(p.server.Client(), certificate)
			require.NoError(t, err)

			client := newClient(t, p, tc.auth, func(config *rp.Config) { config.HTTPClient = httpClient })

			state, mode, parameters := authorize(t, p, client)

			result, err := client.Callback(t.Context(), state, mode, parameters)

			var serverError *rp.ServerError

			require.ErrorAs(t, err, &serverError)
			assert.Equal(t, errorInvalidClient, serverError.Code)
			assert.Nil(t, result)

			requests := p.received(pathAlias + pathToken)
			require.Len(t, requests, 1)
			assert.Equal(t, certificateThumbprint(certificate.Leaf), requests[0].certificate)
		})
	}
}

func TestDPoPLogin(t *testing.T) {
	interop.SkipShort(t)

	setup := func(t *testing.T) (*testProvider, rp.ClientAuth) {
		t.Helper()

		secret := interop.RandomSecret(t)

		registration := newRegistration(secret, methodClientSecretBasic)
		registration.DPoPBoundAccessTokens = true

		p := newSecurityProvider(t, registration)
		p.enableDPoP()
		p.config.DPoPStrictRefreshTokenBinding = true

		return p, rp.ClientSecretBasic(secret)
	}

	withDPoP := func(keys rp.DPoPKeys) func(*rp.Config) {
		return func(config *rp.Config) { config.DPoP = keys }
	}

	t.Run("ShouldBindALoginWhichIsStoredAndLoaded", func(t *testing.T) {
		p, auth := setup(t)

		key := newECKey(t)
		keys, thumbprint := dpopKeys(t, key)
		client := newClient(t, p, auth, withDPoP(keys))

		request, err := client.Authorize(t.Context(), redirectURI)
		require.NoError(t, err)
		assert.Equal(t, thumbprint, request.State.DPoPThumbprint)

		mode, parameters, err := rp.CallbackParameters(browse(t, p, request.URL))
		require.NoError(t, err)

		assert.Equal(t, thumbprint, p.received(pathAuthorize)[0].query.Get(paramDPoPJKT))

		result, err := client.Callback(t.Context(), request.State, mode, parameters)
		require.NoError(t, err)
		requireSignedIn(t, result)
		assert.Equal(t, tokenTypeDPoP, result.Token.TokenType)
		assert.Equal(t, thumbprint, result.Token.DPoPThumbprint)
		assert.Equal(t, thumbprint, boundKey(t, p, result.Token.AccessToken))

		tokens := p.received(pathToken)
		requireNonceRepeat(t, tokens, thumbprint, http.StatusBadRequest)
		assert.Equal(t, errorUseDPoPNonce, tokens[0].errorCode)

		storedResult, err := json.Marshal(result)
		require.NoError(t, err)

		der, err := x509.MarshalPKCS8PrivateKey(key)
		require.NoError(t, err)

		storedKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

		block, _ := pem.Decode(storedKey)
		require.NotNil(t, block)

		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		require.NoError(t, err)

		loadedKey, ok := parsed.(*ecdsa.PrivateKey)
		require.True(t, ok)

		loadedKeys, loadedThumbprint := dpopKeys(t, loadedKey)
		require.Equal(t, thumbprint, loadedThumbprint)

		loaded := &rp.Result{}
		require.NoError(t, json.Unmarshal(storedResult, loaded))

		another := newClient(t, p, auth, withDPoP(loadedKeys))

		refreshed, err := another.Refresh(t.Context(), loaded)
		require.NoError(t, err)
		requireSignedIn(t, refreshed)
		assert.Equal(t, tokenTypeDPoP, refreshed.Token.TokenType)
		assert.Equal(t, thumbprint, boundKey(t, p, refreshed.Token.AccessToken))
		requireNonceRepeat(t, p.received(pathToken)[2:], thumbprint, http.StatusBadRequest)

		info, err := another.UserInfo(t.Context(), refreshed)
		require.NoError(t, err)
		assert.Equal(t, subject, info.Claims.Subject())

		requests := p.received(pathUserInfo)
		requireNonceRepeat(t, requests, thumbprint, http.StatusUnauthorized)

		digest := sha256.Sum256([]byte(refreshed.Token.AccessToken))

		for _, r := range requests {
			assert.Equal(t, "DPoP "+refreshed.Token.AccessToken, r.authorization)

			claims := requireProof(t, r, thumbprint)
			assert.Equal(t, base64.RawURLEncoding.EncodeToString(digest[:]), claims[claimDPoPAccessTokenHash])
			assert.Equal(t, p.server.URL+pathUserInfo, claims[claimHTTPURI])
		}

		assert.Equal(t, http.StatusOK, callAPI(t, p.server.URL+pathUserInfo, &refreshed.Token,
			rp.WithDPoPKeys(loadedKeys), rp.WithBaseHTTPClient(p.server.Client())))
		requireNonceRepeat(t, p.received(pathUserInfo)[2:], thumbprint, http.StatusUnauthorized)

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, p.server.URL+pathUserInfo, nil)
		require.NoError(t, err)
		req.Header.Set(headerAuthorization, "Bearer "+refreshed.Token.AccessToken)

		response, err := p.server.Client().Do(req)
		require.NoError(t, err)

		defer response.Body.Close()

		assert.Equal(t, http.StatusUnauthorized, response.StatusCode)
	})

	t.Run("ShouldRefuseARefreshWithAnotherKey", func(t *testing.T) {
		p, auth := setup(t)

		keys, _ := dpopKeys(t, newECKey(t))
		result := login(t, p, newClient(t, p, auth, withDPoP(keys)))
		sent := len(p.received(pathToken))

		others, other := dpopKeys(t, newECKey(t))
		client := newClient(t, p, auth, withDPoP(others))

		_, err := client.Refresh(t.Context(), result)
		require.ErrorIs(t, err, rp.ErrDPoPKeyMissing)
		assert.Len(t, p.received(pathToken), sent)

		result.Token.DPoPThumbprint = other

		refreshed, err := client.Refresh(t.Context(), result)

		var serverError *rp.ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, errorInvalidDPoPProof, serverError.Code)
		assert.Nil(t, refreshed)
	})

	t.Run("ShouldBindADeviceFlow", func(t *testing.T) {
		p, auth := setup(t)

		keys, thumbprint := dpopKeys(t, newECKey(t))
		client := newClient(t, p, auth, withDPoP(keys))

		device, err := client.DeviceAuthorize(t.Context())
		require.NoError(t, err)
		assert.Equal(t, thumbprint, device.DPoPThumbprint)

		decide(t, p, device, decisionApprove)

		result, err := client.DeviceWait(t.Context(), device)
		require.NoError(t, err)
		requireSignedIn(t, result)
		assert.Equal(t, tokenTypeDPoP, result.Token.TokenType)
		assert.Equal(t, thumbprint, boundKey(t, p, result.Token.AccessToken))

		assert.Equal(t, []string{errorUseDPoPNonce, ""}, errorCodes(p.received(pathToken)))
		requireNonceRepeat(t, p.received(pathToken), thumbprint, http.StatusBadRequest)

		info, err := client.UserInfo(t.Context(), result)
		require.NoError(t, err)
		assert.Equal(t, subject, info.Claims.Subject())
	})

	t.Run("ShouldRefuseATokenWhichIsNotBound", func(t *testing.T) {
		p, auth := setup(t)
		p.config.DPoPEnabled = false

		keys, _ := dpopKeys(t, newECKey(t))
		client := newClient(t, p, auth, withDPoP(keys))

		state, mode, parameters := authorize(t, p, client)

		result, err := client.Callback(t.Context(), state, mode, parameters)
		require.ErrorIs(t, err, rp.ErrResponseInvalid)
		assert.Nil(t, result)

		tokens := p.received(pathToken)
		require.Len(t, tokens, 1)
		assert.Equal(t, "bearer", jsonBody(t, tokens[0])[paramTokenType])
	})
}

func TestMessageSecurityLogin(t *testing.T) {
	interop.SkipShort(t)

	key := newECKey(t)

	registration := newPrivateKeyJWTRegistration(key.Public(), clientSigningKeyID)
	registration.RequestObjectSigningAlg = algES256
	registration.AuthorizationSignedResponseAlg = algRS256
	registration.RequirePushedAuthorizationRequests = true
	registration.DPoPBoundAccessTokens = true

	p := newSecurityProvider(t, registration)
	p.enableDPoP()
	p.config.RequireSignedRequestObject = true
	p.config.RequireRequestObjectAudienceAndLifetime = true
	p.metadata[metadataRequirePushedAuthorizationRequests] = true
	p.metadata[metadataRequireSignedRequestObject] = true
	p.metadata[metadataRequestObjectSigningAlgValuesSupported] = []string{algES256}
	p.metadata[metadataResponseModesSupported] = []string{string(rp.ResponseModeQueryJWT)}
	p.metadata[metadataAuthorizationSigningAlgValuesSupported] = []string{algRS256}

	auth, err := rp.PrivateKeyJWT(key, algES256, clientSigningKeyID)
	require.NoError(t, err)

	keys, thumbprint := dpopKeys(t, newECKey(t))

	client := newClient(t, p, auth, withRequestObjects(t, key), func(config *rp.Config) {
		config.ResponseMode = rp.ResponseModeQueryJWT
		config.DPoP = keys
	})

	request, err := client.Authorize(t.Context(), redirectURI)
	require.NoError(t, err)

	authorizationURL, err := url.Parse(request.URL)
	require.NoError(t, err)
	assert.Equal(t, []string{paramClientID, paramRequestURI}, slices.Sorted(maps.Keys(authorizationURL.Query())))

	pushed := p.received(pathPAR)
	require.Len(t, pushed, 1)
	assert.Equal(t, []string{paramClientAssertion, paramClientAssertionType, paramClientID, paramRequest}, slices.Sorted(maps.Keys(pushed[0].form)))

	claims := requireJWS(t, pushed[0].form.Get(paramRequest))
	assert.Equal(t, string(rp.ResponseModeQueryJWT), claims[paramResponseMode])
	assert.Equal(t, thumbprint, claims[paramDPoPJKT])

	mode, parameters, err := rp.CallbackParameters(browse(t, p, request.URL))
	require.NoError(t, err)
	require.Equal(t, []string{paramResponse}, slices.Sorted(maps.Keys(parameters)))
	requireJWS(t, parameters.Get(paramResponse))

	result, err := client.Callback(t.Context(), request.State, mode, parameters)
	require.NoError(t, err)
	requireSignedIn(t, result)
	assert.Equal(t, tokenTypeDPoP, result.Token.TokenType)
	assert.Equal(t, thumbprint, boundKey(t, p, result.Token.AccessToken))

	tokens := p.received(pathToken)
	requireNonceRepeat(t, tokens, thumbprint, http.StatusBadRequest)

	for _, token := range tokens {
		assert.Equal(t, []string{paramClientAssertion}, token.authentication())
	}

	assert.NotEqual(t, tokens[0].form.Get(paramClientAssertion), tokens[1].form.Get(paramClientAssertion))

	refreshed, err := client.Refresh(t.Context(), result)
	require.NoError(t, err)
	requireSignedIn(t, refreshed)
	assert.Equal(t, tokenTypeDPoP, refreshed.Token.TokenType)
	assert.Equal(t, thumbprint, boundKey(t, p, refreshed.Token.AccessToken))

	refreshes := p.received(pathToken)[len(tokens):]
	require.NotEmpty(t, refreshes)

	for _, refresh := range refreshes {
		assert.Equal(t, grantTypeRefreshToken, refresh.form.Get(paramGrantType))
		requireProof(t, refresh, thumbprint)
	}

	info, err := client.UserInfo(t.Context(), refreshed)
	require.NoError(t, err)
	assert.Equal(t, subject, info.Claims.Subject())

	requests := p.received(pathUserInfo)
	require.NotEmpty(t, requests)

	for _, r := range requests {
		assert.Equal(t, "DPoP "+refreshed.Token.AccessToken, r.authorization)
		requireProof(t, r, thumbprint)
	}
}

func TestEverythingTogether(t *testing.T) {
	interop.SkipShort(t)

	for _, mode := range []rp.ResponseMode{rp.ResponseModeQueryJWT, rp.ResponseModeFormPostJWT} {
		t.Run("ShouldSignInAndUseTheTokens_"+string(mode), func(t *testing.T) {
			test := newEverything(t, mode)
			p, client, encryption := test.p, test.client, test.encryption

			state, delivery, parameters := authorize(t, p, client)
			require.Equal(t, []string{paramResponse}, slices.Sorted(maps.Keys(parameters)))
			requireJWS(t, requireJWE(t, parameters.Get(paramResponse), encryption.Alg, encryption.Enc, test.decryptionKey))

			pushed := p.received(pathAlias + pathPAR)
			require.Len(t, pushed, 1)
			assert.Empty(t, p.received(pathPAR))
			assert.Equal(t, []string{paramClientID, paramRequest}, slices.Sorted(maps.Keys(pushed[0].form)))

			claims := requireJWS(t, requireJWE(t, pushed[0].form.Get(paramRequest), encryption.Alg, encA256GCM, p.encryptionKey))
			assert.Equal(t, state.DPoPThumbprint, claims[paramDPoPJKT])

			result, err := client.Callback(t.Context(), state, delivery, parameters)
			require.NoError(t, err)
			requireSignedIn(t, result)

			thumbprint := result.Token.DPoPThumbprint
			assert.Equal(t, state.DPoPThumbprint, thumbprint)
			test.requireBound(t, result.Token, thumbprint)

			tokens := test.requireAliasProofs(t, pathToken, thumbprint)
			requireNonceRepeat(t, tokens, thumbprint, http.StatusBadRequest)

			idToken, ok := jsonBody(t, tokens[1])[paramIDToken].(string)
			require.True(t, ok)
			requireJWS(t, requireJWE(t, idToken, encryption.Alg, encryption.Enc, test.decryptionKey))

			info, err := client.UserInfo(t.Context(), result)
			require.NoError(t, err)
			assert.Equal(t, subject, info.Claims.Subject())

			infos := test.requireAliasProofs(t, pathUserInfo, thumbprint)
			requireNonceRepeat(t, infos, thumbprint, http.StatusUnauthorized)
			requireJWS(t, requireJWE(t, strings.TrimSpace(string(infos[1].response)), encryption.Alg, encryption.Enc, test.decryptionKey))

			introspection, err := client.Introspect(t.Context(), result.Token.AccessToken, "")
			require.NoError(t, err)
			assert.True(t, introspection.Active)

			result.Token.Expiry = time.Now().Add(-time.Minute)

			var stored *rp.Result

			source := client.TokenSource(result, rp.OnRefresh(func(_ context.Context, refreshed *rp.Result) error {
				stored = refreshed

				return nil
			}))

			assert.Equal(t, http.StatusOK, callSource(t, p.server.URL+pathAlias+pathUserInfo, source,
				rp.WithDPoPKeys(test.store), rp.WithBaseHTTPClient(test.httpClient)))

			require.NotNil(t, stored)
			assert.NotEqual(t, result.Token.AccessToken, stored.Token.AccessToken)
			test.requireBound(t, stored.Token, thumbprint)

			tokens = test.requireAliasProofs(t, pathToken, thumbprint)
			assert.Equal(t, grantTypeRefreshToken, tokens[len(tokens)-1].form.Get(paramGrantType))
			test.requireAliasProofs(t, pathUserInfo, thumbprint)

			require.NoError(t, client.Revoke(t.Context(), stored.Token.RefreshToken, ""))
			assert.Equal(t, 1, test.store.count())
		})
	}

	t.Run("ShouldSignInADevice", func(t *testing.T) {
		test := newEverything(t, rp.ResponseModeQueryJWT)

		device, err := test.client.DeviceAuthorize(t.Context())
		require.NoError(t, err)

		decide(t, test.p, device, decisionApprove)

		result, err := test.client.DeviceWait(t.Context(), device)
		require.NoError(t, err)
		requireSignedIn(t, result)

		test.requireBound(t, result.Token, device.DPoPThumbprint)
		test.requireAliasProofs(t, pathToken, device.DPoPThumbprint)
		assert.Equal(t, 1, test.store.count())
	})

	t.Run("ShouldSignInConcurrently", func(t *testing.T) {
		const logins = 8

		test := newEverything(t, rp.ResponseModeQueryJWT)

		type started struct {
			state      rp.State
			mode       rp.ResponseMode
			parameters url.Values
		}

		var (
			group    sync.WaitGroup
			requests [logins]*rp.AuthorizationRequest
			begun    [logins]started
			results  [logins]*rp.Result
		)

		for i := range logins {
			group.Go(func() {
				var err error

				requests[i], err = test.client.Authorize(t.Context(), redirectURI)
				assert.NoError(t, err)
			})
		}

		group.Wait()
		require.False(t, t.Failed())

		for i, request := range requests {
			mode, parameters, err := rp.CallbackParameters(browse(t, test.p, request.URL))
			require.NoError(t, err)

			begun[i] = started{request.State, mode, parameters}
		}

		for i, login := range begun {
			group.Go(func() {
				result, err := test.client.Callback(t.Context(), login.state, login.mode, login.parameters)
				if !assert.NoError(t, err) {
					return
				}

				_, err = test.client.UserInfo(t.Context(), result)
				assert.NoError(t, err)

				results[i] = result
			})
		}

		group.Wait()
		require.False(t, t.Failed())
		assert.Equal(t, logins, test.store.count())

		thumbprints := map[string]bool{}

		for i, result := range results {
			requireSignedIn(t, result)
			test.requireBound(t, result.Token, begun[i].state.DPoPThumbprint)

			thumbprints[result.Token.DPoPThumbprint] = true
		}

		assert.Len(t, thumbprints, logins)
	})
}

func jsonBody(t *testing.T, r received) map[string]any {
	t.Helper()

	body := map[string]any{}
	require.NoError(t, json.Unmarshal(r.response, &body), "%s", r.response)

	return body
}

func jwtPart(t *testing.T, compact string, index int) map[string]any {
	t.Helper()

	parts := strings.Split(compact, ".")
	require.Greater(t, len(parts), index)

	data, err := base64.RawURLEncoding.DecodeString(parts[index])
	require.NoError(t, err)

	value := map[string]any{}
	require.NoError(t, json.Unmarshal(data, &value))

	return value
}

func requireJWS(t *testing.T, compact string) map[string]any {
	t.Helper()

	require.Len(t, strings.Split(compact, "."), 3, "not a JWS: %s", compact)

	return jwtPart(t, compact, 1)
}

func newSecurityProvider(t *testing.T, client *registration) *testProvider {
	t.Helper()

	p := newProvider(t, client)
	p.providerUserInfo = true

	return p
}

func requestObjectSetup(t *testing.T, encryption rp.Encryption) (*testProvider, rp.ClientAuth, *ecdsa.PrivateKey) {
	t.Helper()

	key := newECKey(t)
	secret := interop.RandomSecret(t)

	registration := newRegistration(secret, methodClientSecretBasic)
	registration.JSONWebKeys = signingKeys(key.Public())
	registration.RequestObjectSigningAlg = algES256
	registration.RequestObjectEncryptionAlg = string(encryption.Alg)
	registration.RequestObjectEncryptionEnc = string(encryption.Enc)

	p := newSecurityProvider(t, registration)
	p.config.RequireSignedRequestObject = true
	p.config.RequireRequestObjectAudienceAndLifetime = true
	p.metadata[metadataRequireSignedRequestObject] = true
	p.metadata[metadataRequestObjectSigningAlgValuesSupported] = []string{algES256}

	if encryption.Alg != "" {
		p.config.RequestObjectEncryptionAlgValues = []string{string(encryption.Alg)}
		p.metadata[metadataRequestObjectEncryptionAlgValuesSupported] = []string{string(encryption.Alg)}
		p.metadata[metadataRequestObjectEncryptionEncValuesSupported] = []string{string(encryption.Enc)}
	}

	return p, rp.ClientSecretBasic(secret), key
}

func withRequestObjects(t *testing.T, key *ecdsa.PrivateKey, opts ...rp.RequestObjectOption) func(*rp.Config) {
	t.Helper()

	requests, err := rp.NewRequestObjects(key, algES256, clientSigningKeyID, opts...)
	require.NoError(t, err)

	return func(config *rp.Config) { config.RequestObjects = requests }
}

func newCertificate(t *testing.T, authority *tls.Certificate) tls.Certificate {
	t.Helper()

	return newCertificateNamed(t, authority, certificateName)
}

func newCertificateNamed(t *testing.T, authority *tls.Certificate, name string) tls.Certificate {
	t.Helper()

	key := newECKey(t)

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	parent, signer := template, any(key)
	if authority != nil {
		parent, signer = authority.Leaf, authority.PrivateKey
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	require.NoError(t, err)

	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func newAuthority(t *testing.T) tls.Certificate {
	t.Helper()

	key := newECKey(t)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "authority.example.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func callAPI(t *testing.T, target string, token *rp.Token, opts ...rp.HTTPClientOption) int {
	t.Helper()

	return callSource(t, target, rp.StaticTokenSource(token), opts...)
}

func callSource(t *testing.T, target string, source rp.TokenSource, opts ...rp.HTTPClientOption) int {
	t.Helper()

	api := rp.NewHTTPClient(source, opts...)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	require.NoError(t, err)

	response, err := api.Do(req)
	require.NoError(t, err)

	defer response.Body.Close()

	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)

	return response.StatusCode
}

func dpopKeys(t *testing.T, key *ecdsa.PrivateKey) (rp.DPoPKeys, string) {
	t.Helper()

	dpopKey, err := rp.NewDPoPKey(key, algES256)
	require.NoError(t, err)

	return rp.StaticDPoPKey(dpopKey), dpopKey.Thumbprint()
}

func requireProof(t *testing.T, request received, thumbprint string) map[string]any {
	t.Helper()

	proof := request.header.Get(headerDPoP)
	claims := requireJWS(t, proof)

	encoded, err := json.Marshal(jwtPart(t, proof, 0)["jwk"])
	require.NoError(t, err)

	assert.Equal(t, thumbprint, keyThumbprint(t, encoded))

	return claims
}

func requireNonceRepeat(t *testing.T, requests []received, thumbprint string, status int) {
	t.Helper()

	require.Len(t, requests, 2)
	assert.Equal(t, status, requests[0].status)
	assert.Equal(t, http.StatusOK, requests[1].status, "%s", requests[1].response)

	nonce := requests[0].responseHeader.Get(headerDPoPNonce)
	require.NotEmpty(t, nonce)

	assert.NotContains(t, requireProof(t, requests[0], thumbprint), claimNonce)
	assert.Equal(t, nonce, requireProof(t, requests[1], thumbprint)[paramNonce])
}

func errorCodes(requests []received) []string {
	codes := make([]string, len(requests))

	for i, request := range requests {
		codes[i] = request.errorCode
	}

	return codes
}

type dpopKeyStore struct {
	t *testing.T

	mu   sync.Mutex
	keys map[string]*rp.DPoPKey
}

func newDPoPKeyStore(t *testing.T) *dpopKeyStore {
	t.Helper()

	return &dpopKeyStore{t: t, keys: map[string]*rp.DPoPKey{}}
}

func (s *dpopKeyStore) NewKey(context.Context) (*rp.DPoPKey, error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	key, err := rp.NewDPoPKey(private, algES256)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.keys[key.Thumbprint()] = key

	return key, nil
}

func (s *dpopKeyStore) Key(_ context.Context, thumbprint string) (*rp.DPoPKey, error) {
	assert.NotEmpty(s.t, thumbprint)

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.keys[thumbprint], nil
}

func (s *dpopKeyStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.keys)
}

type everything struct {
	p          *testProvider
	client     *rp.Client
	httpClient *http.Client
	store      *dpopKeyStore

	certificate   tls.Certificate
	encryption    rp.Encryption
	decryptionKey *ecdsa.PrivateKey
}

func newEverything(t *testing.T, mode rp.ResponseMode) everything {
	t.Helper()

	signingKey := newECKey(t)
	test := everything{
		certificate:   newCertificate(t, nil),
		encryption:    rp.Encryption{Alg: serverEncryptionAlg, Enc: encA256GCM},
		decryptionKey: newECKey(t),
		store:         newDPoPKeyStore(t),
	}
	alg, enc := string(test.encryption.Alg), string(test.encryption.Enc)

	r := newRegistration("", methodSelfSignedTLSClientAuth)
	r.ClientSecret = nil
	r.JSONWebKeys = certificateKeys(test.certificate.Leaf)
	r.JSONWebKeys.Keys = slices.Concat(r.JSONWebKeys.Keys, signingKeys(signingKey.Public()).Keys, encryptionKeys(test.decryptionKey.Public(), alg).Keys)
	r.RevocationEndpointAuthMethod, r.IntrospectionEndpointAuthMethod = r.TokenEndpointAuthMethod, r.TokenEndpointAuthMethod
	r.RequestObjectSigningAlg, r.RequestObjectEncryptionAlg, r.RequestObjectEncryptionEnc = algES256, alg, enc
	r.AuthorizationSignedResponseAlg, r.AuthorizationEncryptedResponseAlg, r.AuthorizationEncryptedResponseEnc = algRS256, alg, enc
	r.IDTokenSignedResponseAlg, r.IDTokenEncryptedResponseAlg, r.IDTokenEncryptedResponseEnc = algRS256, alg, enc
	r.UserinfoSignedResponseAlg, r.UserinfoEncryptedResponseAlg, r.UserinfoEncryptedResponseEnc = algRS256, alg, enc
	r.IntrospectionSignedResponseAlg, r.IntrospectionEncryptedResponseAlg, r.IntrospectionEncryptedResponseEnc = algRS256, alg, enc
	r.RequirePushedAuthorizationRequests = true
	r.DPoPBoundAccessTokens = true
	r.TLSClientCertificateBoundAccessTokens = true

	p := newSecurityProvider(t, r)
	p.enableMutualTLS()
	p.enableDPoP()
	p.config.RequireSignedRequestObject = true
	p.config.RequireRequestObjectAudienceAndLifetime = true
	p.config.RequestObjectEncryptionAlgValues = []string{alg}
	p.metadata[metadataRequirePushedAuthorizationRequests] = true
	p.metadata[metadataRequireSignedRequestObject] = true
	p.metadata[metadataResponseModesSupported] = []string{string(mode)}

	var err error

	test.p = p
	test.httpClient, err = rp.HTTPClientWithCertificate(p.server.Client(), test.certificate)
	require.NoError(t, err)

	test.client = newClient(t, p, rp.SelfSignedTLSClientAuth(), withRequestObjects(t, signingKey, rp.WithRequestEncryption(test.encryption)),
		func(config *rp.Config) {
			config.HTTPClient = test.httpClient
			config.DPoP = test.store
			config.ResponseMode = mode
			config.AuthorizationEncryption, config.IDTokenEncryption = test.encryption, test.encryption
			config.UserInfoEncryption, config.IntrospectionEncryption = test.encryption, test.encryption
			config.UserInfoSigningAlg, config.IntrospectionSigningAlg = algRS256, algRS256
			config.DecryptionKeys = rp.StaticDecryptionKeys(encryptionKeys(test.decryptionKey, alg))
		})

	return test
}

func (e everything) requireBound(t *testing.T, token rp.Token, thumbprint string) {
	t.Helper()

	assert.Equal(t, tokenTypeDPoP, token.TokenType)
	assert.Equal(t, thumbprint, token.DPoPThumbprint)
	assert.Equal(t, thumbprint, boundKey(t, e.p, token.AccessToken))
	assert.Equal(t, certificateThumbprint(e.certificate.Leaf), boundCertificate(t, e.p, token.AccessToken))
}

func (e everything) requireAliasProofs(t *testing.T, path, thumbprint string) []received {
	t.Helper()

	requests := e.p.received(pathAlias + path)
	require.NotEmpty(t, requests)
	assert.Empty(t, e.p.received(path))

	for _, request := range requests {
		assert.Equal(t, certificateThumbprint(e.certificate.Leaf), request.certificate)
		assert.Equal(t, e.p.server.URL+pathAlias+path, requireProof(t, request, thumbprint)[claimHTTPURI])
	}

	return requests
}
