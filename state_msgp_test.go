// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinylib/msgp/msgp"
)

func TestStateShouldRoundTrip(t *testing.T) {
	formats := []struct {
		name  string
		write func(state State) ([]byte, error)
		read  func(data []byte, state *State) error
	}{
		{"JSON", func(state State) ([]byte, error) { return json.Marshal(state) }, func(data []byte, state *State) error { return json.Unmarshal(data, state) }},
		{"JSONv2", func(state State) ([]byte, error) { return jsonv2.Marshal(state) }, func(data []byte, state *State) error { return jsonv2.Unmarshal(data, state) }},
		{"MessagePack", func(state State) ([]byte, error) { return state.MarshalMsg(nil) }, readStateMessage},
		{"MessagePackStream", writeStateStream, func(data []byte, state *State) error { return msgp.Decode(bytes.NewReader(data), state) }},
	}

	testCases := []struct {
		name string
		have State
	}{
		{"Zero", State{}},
		{"EveryField", newFullTestState()},
		{"Text", newTestState()},
		{"PaddedBase64", State{State: strings.Repeat("A", 43) + "="}},
		{"UnusedBits", State{State: strings.Repeat("A", 42) + "B"}},
		{"LineBreak", State{State: "AAAA\nAAAA", Nonce: "\r\n"}},
		{"ShorterValue", State{State: "AAAA"}},
		{"LongValue", State{State: strings.Repeat("A", 87384), Nonce: strings.Repeat("A", 87384), CodeVerifier: strings.Repeat("A", 87384), DPoPThumbprint: strings.Repeat("A", 87384)}},
		{"Epoch", State{CreatedAt: time.Unix(0, 0).UTC(), ExpiresAt: time.Unix(0, -1).UTC()}},
		{"NegativeMaxAge", State{MaxAge: new(int64(-1))}},
	}

	for _, format := range formats {
		for _, tc := range testCases {
			t.Run("Should"+format.name+tc.name, func(t *testing.T) {
				data, err := format.write(tc.have)
				require.NoError(t, err)

				actual := newFullTestState()

				if strings.HasPrefix(format.name, "JSON") {
					actual = State{}
				}

				require.NoError(t, format.read(data, &actual))
				assert.Equal(t, tc.have, actual)
			})
		}
	}
}

func TestStateFixtureShouldHaveEveryField(t *testing.T) {
	value := reflect.ValueOf(newFullTestState())

	for field, member := range value.Fields() {
		assert.False(t, member.IsZero(), field.Name)
	}

	message, err := newStateMessage(newFullTestState())
	require.NoError(t, err)

	for field, member := range reflect.ValueOf(*message).Fields() {
		assert.Equal(t, strings.HasSuffix(field.Name, "Text"), member.IsZero(), field.Name)
	}
}

func TestStateMessageShouldBeStable(t *testing.T) {
	data, err := newFullTestState().MarshalMsg(nil)
	require.NoError(t, err)

	assert.Equal(t, storedStateMessage, hex.EncodeToString(data))

	stored, err := hex.DecodeString(storedStateMessage)
	require.NoError(t, err)

	var actual State

	require.NoError(t, readStateMessage(stored, &actual))
	assert.Equal(t, newFullTestState(), actual)
}

func TestStateMessageShouldBeCompact(t *testing.T) {
	state := newLoginTestState()
	state.CreatedAt, state.ExpiresAt = state.CreatedAt.Add(123456789), state.ExpiresAt.Add(123456789)

	message, err := state.MarshalMsg(nil)
	require.NoError(t, err)

	data, err := jsonv2.Marshal(state)
	require.NoError(t, err)

	assert.LessOrEqual(t, len(message), 279)
	assert.LessOrEqual(t, len(message)*2, len(data))
	assert.LessOrEqual(t, len(message), state.Msgsize())
}

func TestStateMessageShouldKeepTheInstant(t *testing.T) {
	have := State{CreatedAt: time.Date(2026, 12, 28, 19, 0, 0, 123456789, time.FixedZone("AEDT", 11*60*60))}

	data, err := have.MarshalMsg(nil)
	require.NoError(t, err)

	var actual State

	require.NoError(t, readStateMessage(data, &actual))
	assert.True(t, have.CreatedAt.Equal(actual.CreatedAt))
	assert.Equal(t, time.UTC, actual.CreatedAt.Location())
}

func TestStateMessageShouldRefuseATimeOutOfRange(t *testing.T) {
	testCases := []struct {
		name string
		have State
	}{
		{"ShouldRefuseTheCreation", State{CreatedAt: time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC)}},
		{"ShouldRefuseTheExpiry", State{ExpiresAt: time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC)}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := tc.have.MarshalMsg([]byte("before"))
			require.ErrorIs(t, err, ErrStateInvalid)
			assert.Equal(t, []byte("before"), data)

			_, err = writeStateStream(tc.have)
			require.ErrorIs(t, err, ErrStateInvalid)

			assert.Zero(t, tc.have.Msgsize())
		})
	}
}

func TestStateMessageShouldRefuse(t *testing.T) {
	valid, err := newLoginTestState().MarshalMsg(nil)
	require.NoError(t, err)

	testCases := []struct {
		name string
		have []byte
	}{
		{"ShouldRefuseNothing", nil},
		{"ShouldRefuseATruncatedValue", valid[:len(valid)-1]},
		{"ShouldRefuseAnotherType", msgp.AppendString(nil, "secret-state")},
		{"ShouldRefuseAMemberOfAnotherType", msgp.AppendString(msgp.AppendString(msgp.AppendMapHeader(nil, 1), "V"), "secret-state")},
		{"ShouldRefuseTwoForms", msgp.AppendString(msgp.AppendString(msgp.AppendBytes(msgp.AppendString(msgp.AppendMapHeader(nil, 2), "S"), []byte("secret-raw")), "s"), "secret-state")},
		{"ShouldRefuseAHugeList", msgp.AppendArrayHeader(msgp.AppendString(msgp.AppendMapHeader(nil, 1), "O"), 1<<31)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := newFullTestState()

			rest, err := actual.UnmarshalMsg(tc.have)
			require.ErrorIs(t, err, ErrStateInvalid)
			assert.NotContains(t, err.Error(), "secret-")
			assert.Equal(t, tc.have, rest)
			assert.Equal(t, newFullTestState(), actual)

			require.Error(t, msgp.Decode(bytes.NewReader(tc.have), &actual))
			assert.Equal(t, newFullTestState(), actual)
		})
	}
}

func TestStateMessageShouldLeaveWhatFollows(t *testing.T) {
	data, err := newLoginTestState().MarshalMsg([]byte("before"))
	require.NoError(t, err)

	var actual State

	rest, err := actual.UnmarshalMsg(append(data[len("before"):], "after"...))
	require.NoError(t, err)
	assert.Equal(t, []byte("after"), rest)
	assert.Equal(t, newLoginTestState(), actual)
}

func TestStateMessageShouldIgnoreAnUnknownMember(t *testing.T) {
	data := msgp.AppendString(msgp.AppendString(msgp.AppendInt(msgp.AppendString(msgp.AppendMapHeader(nil, 2), "V"), 1), "?"), "new")

	var actual State

	require.NoError(t, readStateMessage(data, &actual))
	assert.Equal(t, State{Version: 1}, actual)
}

func TestStateMessageShouldCompleteALogin(t *testing.T) {
	provider := newTestProvider(t)
	client := newTestClient(t, provider.config())

	request, err := client.Authorize(t.Context(), "https://rp.example.com/callback")
	require.NoError(t, err)

	data, err := request.State.MarshalMsg(nil)
	require.NoError(t, err)

	var actual State

	require.NoError(t, readStateMessage(data, &actual))
	assert.Equal(t, request.State, actual)
	require.NoError(t, client.checkState(actual))
}

func FuzzStateMessage(f *testing.F) {
	for _, state := range []State{{}, newFullTestState(), newTestState(), newLoginTestState()} {
		data, err := state.MarshalMsg(nil)
		require.NoError(f, err)

		f.Add(data)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		var state State

		if _, err := state.UnmarshalMsg(data); err != nil {
			require.ErrorIs(t, err, ErrStateInvalid)
			assert.Equal(t, State{}, state)

			return
		}

		again, err := state.MarshalMsg(nil)
		require.NoError(t, err)

		var actual State

		require.NoError(t, readStateMessage(again, &actual))

		repeated, err := actual.MarshalMsg(nil)
		require.NoError(t, err)
		assert.Equal(t, again, repeated)
		assert.Equal(t, state.String(), actual.String())
	})
}

func readStateMessage(data []byte, state *State) error {
	rest, err := state.UnmarshalMsg(data)
	if err == nil && len(rest) != 0 {
		return errors.New("bytes remain")
	}

	return err
}

func writeStateStream(state State) ([]byte, error) {
	buffer := &bytes.Buffer{}
	err := msgp.Encode(buffer, state)

	return buffer.Bytes(), err
}

func newLoginTestState() State {
	return State{
		Version: 257, Issuer: "https://op.example.com", ClientID: "client",
		RedirectURI: "https://auth.example.com/api/identity/example/callback",
		State:       strings.Repeat("A", 43), Nonce: strings.Repeat("Q", 43), CodeVerifier: strings.Repeat("g", 43),
		Scopes: []string{ScopeOpenID, ScopeProfile, ScopeEmail}, ResponseMode: ResponseModeQuery,
		IssuerRequired: true, LoginRequested: true, RequestedClaims: RequestedClaims{IDToken: []string{ClaimAuthTime}},
		CreatedAt: testNow, ExpiresAt: testNow.Add(10 * time.Minute),
	}
}

func newFullTestState() State {
	state := newLoginTestState()

	state.NonceDisabled, state.AuthTimeRequired = true, true
	state.ResponseType = string(HybridCodeIDToken)
	state.Resources = []string{"https://api.example.com/"}
	state.RequiredACR = []string{"mfa"}
	state.MaxAge = new(int64(0))
	state.RequiredSubject = "subject"
	state.RequestedClaims.UserInfo = []string{ClaimEmail}
	state.DPoPThumbprint = strings.Repeat("w", 43)
	state.Version = state.formatVersion()

	return state
}
