// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMetadataShouldRoundTrip(t *testing.T) {
	full := Metadata{
		Issuer:                             "https://idp.example.com",
		AuthorizationEndpoint:              "https://idp.example.com/authorize",
		TokenEndpoint:                      "https://idp.example.com/token",
		UserInfoEndpoint:                   "https://idp.example.com/userinfo",
		JWKSURI:                            "https://idp.example.com/jwks",
		PushedAuthorizationRequestEndpoint: "https://idp.example.com/par",
		RequirePushedAuthorizationRequests: new(true),
		AuthorizationResponseIssParameterSupported: new(true),
		ScopesSupported:                                    []string{ScopeOpenID},
		ResponseModesSupported:                             []string{string(ResponseModeQuery)},
		CodeChallengeMethodsSupported:                      []string{challengeMethodS256},
		TokenEndpointAuthMethodsSupported:                  []string{methodNone},
		TokenEndpointAuthSigningAlgValuesSupported:         []string{algRS256},
		RevocationEndpointAuthMethodsSupported:             []string{methodPrivateKeyJWT},
		RevocationEndpointAuthSigningAlgValuesSupported:    []string{algRS256},
		IntrospectionEndpointAuthMethodsSupported:          []string{methodPrivateKeyJWT},
		IntrospectionEndpointAuthSigningAlgValuesSupported: []string{algRS256},
		IDTokenSigningAlgValuesSupported:                   []string{algRS256},
		UserInfoSigningAlgValuesSupported:                  []string{algRS256},
		ACRValuesSupported:                                 []string{"gold"},
		ResponseTypesSupported:                             []string{"code"},
		PromptValuesSupported:                              []string{"login"},
		AuthorizationDetailsTypesSupported:                 []string{testDetailType},
		ClaimsParameterSupported:                           new(true),
		RequestURIParameterSupported:                       new(false),
		Extra:                                              map[string]any{"service_documentation": "https://idp.example.com/docs", "limits": map[string]any{"requests": float64(5)}},
	}

	testCases := []struct {
		name string

		marshal   func(value any) ([]byte, error)
		unmarshal func(data []byte, value any) error
	}{
		{name: "V1", marshal: jsonv1.Marshal, unmarshal: jsonv1.Unmarshal},
		{name: "V2",
			marshal:   func(value any) ([]byte, error) { return jsonv2.Marshal(value) },
			unmarshal: func(data []byte, value any) error { return jsonv2.Unmarshal(data, value) },
		},
	}

	for _, json := range testCases {
		for name, metadata := range map[string]Metadata{
			"ShouldKeepEveryValue":   full,
			"ShouldKeepAbsentValues": {Issuer: "https://idp.example.com"},
			"ShouldKeepAnEmptyList":  {Issuer: "https://idp.example.com", ResponseModesSupported: []string{}},
		} {
			t.Run(name+json.name, func(t *testing.T) {
				data, err := json.marshal(metadata)
				require.NoError(t, err)

				var stored Metadata

				require.NoError(t, json.unmarshal(data, &stored))
				assert.Equal(t, metadata, stored)
			})
		}

		t.Run("ShouldWriteOnlyTheIssuerWhenTheRestIsAbsent"+json.name, func(t *testing.T) {
			data, err := json.marshal(Metadata{})

			require.NoError(t, err)
			assert.JSONEq(t, `{"issuer":""}`, string(data))
		})

		t.Run("ShouldKeepTheCapabilityChecks"+json.name, func(t *testing.T) {
			provider := newTestProvider(t)

			resolved, err := newTestClient(t, provider.config()).Resolve(t.Context())
			require.NoError(t, err)

			data, err := json.marshal(resolved)
			require.NoError(t, err)

			config := provider.config()
			require.NoError(t, json.unmarshal(data, &config.Metadata))

			provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, map[string]any{
				metadataIssuer: provider.URL, metadataCodeChallengeMethodsSupported: []string{"plain"},
			}))

			_, err = newTestClient(t, config).Resolve(t.Context())
			require.ErrorIs(t, err, ErrMetadataUnsupported)
		})
	}
}

func TestMetadata(t *testing.T) {
	const (
		device        = "https://idp.example.com/device"
		revocation    = "https://idp.example.com/revoke"
		introspection = "https://idp.example.com/introspect"
	)

	metadata := Metadata{
		Issuer:                                 "https://idp.example.com",
		DeviceAuthorizationEndpoint:            device,
		RevocationEndpoint:                     revocation,
		IntrospectionEndpoint:                  introspection,
		IntrospectionSigningAlgValuesSupported: []string{algRS256},
	}

	document := `{"issuer":"https://idp.example.com","device_authorization_endpoint":"` + device +
		`","revocation_endpoint":"` + revocation + `","introspection_endpoint":"` + introspection +
		`","introspection_signing_alg_values_supported":["RS256"]}`

	t.Run("ShouldUseTheRegisteredNamesV1", func(t *testing.T) {
		data, err := jsonv1.Marshal(metadata)
		require.NoError(t, err)
		assert.JSONEq(t, document, string(data))

		var stored Metadata

		require.NoError(t, jsonv1.Unmarshal([]byte(document), &stored))
		assert.Equal(t, metadata, stored)
	})

	t.Run("ShouldUseTheRegisteredNamesV2", func(t *testing.T) {
		data, err := jsonv2.Marshal(metadata)
		require.NoError(t, err)
		assert.JSONEq(t, document, string(data))

		var stored Metadata

		require.NoError(t, jsonv2.Unmarshal([]byte(document), &stored))
		assert.Equal(t, metadata, stored)
	})

	t.Run("ShouldPreferTheConfiguredNewMembers", func(t *testing.T) {
		discovered := Metadata{
			Issuer:                                 metadata.Issuer,
			DeviceAuthorizationEndpoint:            "https://other.example.com/device",
			RevocationEndpoint:                     "https://other.example.com/revoke",
			IntrospectionEndpoint:                  "https://other.example.com/introspect",
			IntrospectionSigningAlgValuesSupported: []string{algES256},
		}

		assert.Equal(t, metadata, mergeMetadata(discovered, metadata))
	})

	t.Run("ShouldMergeAndCloneTheNewMembers", func(t *testing.T) {
		assert.Equal(t, metadata, mergeMetadata(Metadata{}, metadata))
		assert.Equal(t, metadata, mergeMetadata(metadata, Metadata{}))

		cloned := metadata.clone()
		cloned.IntrospectionSigningAlgValuesSupported[0] = "changed"

		assert.Equal(t, []string{algRS256}, metadata.IntrospectionSigningAlgValuesSupported)
	})

	testCases := []struct {
		name  string
		set   func(*Metadata, string)
		value func(*Metadata) string
	}{
		{metadataDeviceAuthorizationEndpoint, func(m *Metadata, v string) { m.DeviceAuthorizationEndpoint = v }, func(m *Metadata) string { return m.DeviceAuthorizationEndpoint }},
		{metadataRevocationEndpoint, func(m *Metadata, v string) { m.RevocationEndpoint = v }, func(m *Metadata) string { return m.RevocationEndpoint }},
		{metadataIntrospectionEndpoint, func(m *Metadata, v string) { m.IntrospectionEndpoint = v }, func(m *Metadata) string { return m.IntrospectionEndpoint }},
		{metadataRegistrationEndpoint, func(m *Metadata, v string) { m.RegistrationEndpoint = v }, func(m *Metadata) string { return m.RegistrationEndpoint }},
	}

	for _, endpoint := range testCases {
		const insecure = "http://idp.example.com/endpoint"

		t.Run("ShouldRefuseAConfiguredInsecure_"+endpoint.name, func(t *testing.T) {
			config := newTestProvider(t).config()
			endpoint.set(&config.Metadata, insecure)

			_, err := NewClient(config)

			require.ErrorIs(t, err, ErrConfigInvalid)
			require.ErrorIs(t, err, ErrURLInsecure)
			assert.Contains(t, err.Error(), endpoint.name)
		})

		t.Run("ShouldResolveADiscoveredInsecure_"+endpoint.name, func(t *testing.T) {
			provider := newTestProvider(t)
			document := provider.metadata()
			document[endpoint.name] = insecure
			provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, document))

			resolved, err := newTestClient(t, provider.config()).Resolve(t.Context())
			require.NoError(t, err)

			assert.Equal(t, insecure, endpoint.value(resolved))
		})
	}
}

func TestMetadataExtra(t *testing.T) {
	const service, tenant = "service_documentation", "tenant"

	provider := newTestProvider(t)
	document := provider.metadata()
	document[service], document[tenant] = "https://idp.example.com/docs", map[string]any{"id": "a", "regions": []string{"eu"}}
	provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, document))

	config := provider.config()
	config.Metadata.Extra = map[string]any{service: "https://other.example.com/docs", "configured": true}

	client := newTestClient(t, config)
	config.Metadata.Extra["configured"] = false

	resolved, err := client.Resolve(t.Context())
	require.NoError(t, err)

	expected := map[string]any{service: "https://other.example.com/docs", "configured": true, tenant: map[string]any{"id": "a", "regions": []any{"eu"}}}
	assert.Equal(t, expected, resolved.Extra)

	var actual struct {
		TokenEndpoint string `json:"token_endpoint"`
		Tenant        struct {
			ID      string   `json:"id"`
			Regions []string `json:"regions"`
		} `json:"tenant"`
	}

	require.NoError(t, resolved.Decode(&actual))
	assert.Equal(t, resolved.TokenEndpoint, actual.TokenEndpoint)
	assert.Equal(t, "a", actual.Tenant.ID)
	assert.Equal(t, []string{"eu"}, actual.Tenant.Regions)

	require.ErrorIs(t, resolved.Decode(new(struct {
		Tenant string `json:"tenant"`
	})), ErrResponseInvalid)

	stored := config
	stored.Discovery, stored.Metadata = DiscoveryDisabled, *resolved

	reused, err := newTestClient(t, stored).Resolve(t.Context())
	require.NoError(t, err)
	assert.Equal(t, resolved, reused)

	resolved.Extra[tenant].(map[string]any)["id"] = "changed"

	again, err := client.Resolve(t.Context())
	require.NoError(t, err)
	assert.Equal(t, expected, again.Extra)
}

func TestMetadataExtraShouldBeCopied(t *testing.T) {
	var absent map[string]string

	extra := func() map[string]any {
		return map[string]any{"map": map[string]string{"id": "a"}, "nested": map[string][]any{"a": {[]int{1}, nil}}, "bytes": []byte("a"), "absent": absent, "null": nil}
	}

	provider := newTestProvider(t)
	config := provider.config()
	config.Metadata.Extra = extra()

	client := newTestClient(t, config)

	change := func(extra map[string]any) {
		extra["map"].(map[string]string)["id"] = "changed"
		extra["nested"].(map[string][]any)["a"][0].([]int)[0] = 2
		extra["bytes"].([]byte)[0] = 'b'
	}

	change(config.Metadata.Extra)

	for range 2 {
		resolved, err := client.Resolve(t.Context())
		require.NoError(t, err)
		assert.Equal(t, extra(), resolved.Extra)

		change(resolved.Extra)
	}
}

func TestMetadataExtraShouldLeaveOutWhatCannotBeRead(t *testing.T) {
	provider := newTestProvider(t)
	document := provider.metadata()
	document[metadataRegistrationEndpoint], document["large"], document["tenant"] = jsontext.Value("1e400"), jsontext.Value(`{"a":[1e400]}`), "a"
	provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, document))

	resolved, err := newTestClient(t, provider.config()).Resolve(t.Context())
	require.NoError(t, err)
	assert.Empty(t, resolved.RegistrationEndpoint)
	assert.Equal(t, map[string]any{"tenant": "a"}, resolved.Extra)
}

func TestMetadataExtraShouldRefuseAMemberWithAField(t *testing.T) {
	metadata := Metadata{Issuer: "https://idp.example.com", Extra: map[string]any{metadataTokenEndpoint: "https://other.example.com"}}

	_, err := metadata.MarshalJSON()
	require.ErrorIs(t, err, ErrConfigInvalid)

	_, err = NewClient(Config{Issuer: metadata.Issuer, ClientID: testClientID, Auth: NoClientSecret(), Metadata: metadata})
	require.ErrorIs(t, err, ErrConfigInvalid)
	assert.ErrorContains(t, err, metadataTokenEndpoint)
}
