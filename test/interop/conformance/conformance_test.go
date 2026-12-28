// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package conformance_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
	"authelia.com/client/oauth2/test/interop/internal/relyingparty"
)

func TestConformance(t *testing.T) {
	interop.SkipShort(t)

	selected := cmp.Or(os.Getenv(conformanceVariable), conformanceAll)

	testCases := []struct {
		name string
		have string
	}{
		{name: "Basic", have: "oidcc-client-basic-certification-test-plan"},
		{name: "Implicit", have: "oidcc-client-implicit-certification-test-plan"},
		{name: "Hybrid", have: "oidcc-client-hybrid-certification-test-plan"},
		{name: "FormPostBasic", have: "oidcc-client-formpost-basic-certification-test-plan"},
		{name: "FormPostImplicit", have: "oidcc-client-formpost-implicit-certification-test-plan"},
		{name: "FormPostHybrid", have: "oidcc-client-formpost-hybrid-certification-test-plan"},
		{name: "Config", have: "oidcc-client-config-certification-test-plan"},
		{name: "ThirdPartyInitiatedLogin", have: "oidcc-client-test-3rd-party-init-login-test-plan"},
		{name: "RefreshToken", have: "oidcc-client-refreshtoken-test-plan"},
		{name: "RPInitiatedLogoutBasic", have: "oidcc-client-rp-initiated-logout-rp-basic"},
		{name: "RPInitiatedLogoutImplicit", have: "oidcc-client-rp-initiated-logout-rp-implicit"},
		{name: "RPInitiatedLogoutHybrid", have: "oidcc-client-rp-initiated-logout-rp-hybrid"},
		{name: "SessionManagementBasic", have: "oidcc-client-rp-session-management-rp-basic"},
		{name: "SessionManagementImplicit", have: "oidcc-client-rp-session-management-rp-implicit"},
		{name: "SessionManagementHybrid", have: "oidcc-client-rp-session-management-rp-hybrid"},
		{name: "FrontChannelLogoutBasic", have: "oidcc-client-front-channel-logout-rp-basic"},
		{name: "FrontChannelLogoutImplicit", have: "oidcc-client-front-channel-logout-rp-implicit"},
		{name: "FrontChannelLogoutHybrid", have: "oidcc-client-front-channel-logout-rp-hybrid"},
		{name: "BackChannelLogoutBasic", have: "oidcc-client-back-channel-logout-rp-basic"},
		{name: "BackChannelLogoutImplicit", have: "oidcc-client-back-channel-logout-rp-implicit"},
		{name: "BackChannelLogoutHybrid", have: "oidcc-client-back-channel-logout-rp-hybrid"},
	}

	names := strings.Split(selected, ",")
	suite := newConformanceSuite(t)
	found := false

	for _, tc := range testCases {
		if selected != conformanceAll && !slices.Contains(names, tc.name) {
			continue
		}

		found = true

		t.Run(tc.name, func(t *testing.T) {
			probe := suite.createPlan(t, tc.have, "https://"+conformanceHost)
			require.NotEmpty(t, probe.Modules)

			for _, module := range probe.Modules {
				variant := suite.variant(tc.have)
				maps.Copy(variant, module.Variant)
				module.Variant = variant

				t.Run(module.name(), func(t *testing.T) {
					t.Parallel()

					suite.gate <- struct{}{}

					defer func() { <-suite.gate }()

					suite.run(t, tc.have, module)
				})
			}
		})
	}

	require.True(t, found, "%s names no plan of this test", conformanceVariable)
}

type conformanceOutcome struct {
	events []string
	err    error
	result string
}

type conformanceModule struct {
	TestModule string            `json:"testModule"`
	Variant    map[string]string `json:"variant"`
}

func (m conformanceModule) short() string {
	return strings.TrimPrefix(m.TestModule, "oidcc-client-test-")
}

func (m conformanceModule) name() string {
	parts := strings.FieldsFunc(m.short()+" "+m.Variant[paramResponseType], func(r rune) bool { return r == '-' || r == '_' || r == ' ' })
	for i, part := range parts {
		parts[i] = strings.ToUpper(part[:1]) + part[1:]
	}

	return strings.Join(parts, "")
}

func (m conformanceModule) formPost() bool {
	return m.Variant[paramResponseMode] == responseModeFormPost
}

func (m conformanceModule) outcome() (conformanceOutcome, bool) {
	signedIn := []string{eventSignedIn}
	returned := []string{eventSignedIn, eventLogoutAccepted, eventReturned}
	mismatched := []string{eventSignedIn, eventLogoutAccepted, eventReturnRefused}
	refusedLogout := []string{eventSignedIn, eventLogoutRefused, eventReturned}
	refused := []string{eventRefused}

	outcome, ok := map[string]conformanceOutcome{
		"oidcc-client-test":                        {events: signedIn},
		"client-secret-basic":                      {events: signedIn},
		"idtoken-sig-rs256":                        {events: signedIn},
		"kid-absent-single-jwks":                   {events: signedIn},
		"kid-absent-multiple-jwks":                 {events: signedIn},
		"nonce-unless-code-flow":                   {events: signedIn},
		"scope-userinfo-claims":                    {events: signedIn},
		"signing-key-rotation-just-before-signing": {events: signedIn},
		"signing-key-rotation":                     {events: []string{eventSignedIn, eventSignedIn}},
		"3rd-party-init-login":                     {events: []string{eventInitiated, eventSignedIn}},
		"refresh-token":                            {events: []string{eventRefreshed, eventSignedIn}},

		"invalid-iss":                  {events: refused, err: rp.ErrClaimInvalid},
		"invalid-aud":                  {events: refused, err: rp.ErrClaimInvalid},
		"missing-sub":                  {events: refused, err: rp.ErrClaimInvalid},
		"missing-iat":                  {events: refused, err: rp.ErrClaimInvalid},
		"nonce-invalid":                {events: refused, err: rp.ErrClaimInvalid},
		"invalid-athash":               {events: refused, err: rp.ErrClaimInvalid},
		"missing-athash":               {events: refused, err: rp.ErrClaimInvalid},
		"invalid-chash":                {events: refused, err: rp.ErrClaimInvalid},
		"missing-chash":                {events: refused, err: rp.ErrClaimInvalid},
		"invalid-sig-rs256":            {events: refused, err: rp.ErrSignatureInvalid},
		"idtoken-sig-none":             {events: refused, err: rp.ErrSignatureInvalid, result: "SKIPPED"},
		"userinfo-invalid-sub":         {events: refused, err: rp.ErrUserInfoSubjectMismatch},
		"refresh-token-invalid-issuer": {events: refused, err: rp.ErrAuthenticationChanged},
		"refresh-token-invalid-sub":    {events: refused, err: rp.ErrAuthenticationChanged},

		moduleDiscovery:             {events: []string{eventResolved}},
		moduleDiscoveryKeys:         {events: []string{eventResolved}},
		"discovery-issuer-mismatch": {events: refused, err: rp.ErrIssuerMismatch},

		"rp-init-logout":             {events: returned},
		"rp-init-logout-no-state":    {events: mismatched, err: rp.ErrStateMismatch},
		"rp-init-logout-other-state": {events: mismatched, err: rp.ErrStateMismatch},
		moduleSessionManagement:      {events: []string{eventSignedIn, eventUnchanged, eventReturned, eventChanged}},

		"rp-backchannel-rpinitlogout":             {events: returned},
		"rp-backchannel-rpinitlogout-alg-none":    {events: refusedLogout, err: rp.ErrLogoutTokenInvalid},
		"rp-backchannel-rpinitlogout-no-event":    {events: refusedLogout, err: rp.ErrLogoutTokenInvalid},
		"rp-backchannel-rpinitlogout-with-nonce":  {events: refusedLogout, err: rp.ErrLogoutTokenInvalid},
		"rp-backchannel-rpinitlogout-wrong-alg":   {events: refusedLogout, err: rp.ErrLogoutTokenInvalid},
		"rp-backchannel-rpinitlogout-wrong-aud":   {events: refusedLogout, err: rp.ErrLogoutTokenInvalid},
		"rp-backchannel-rpinitlogout-wrong-event": {events: refusedLogout, err: rp.ErrLogoutTokenInvalid},
		"rp-backchannel-rpinitlogout-wrong-iss":   {events: refusedLogout, err: rp.ErrLogoutTokenInvalid},
		"rp-frontchannel-rpinitlogout":            {events: refusedLogout, result: "REVIEW"},
	}[m.short()]

	if outcome.result == "" {
		outcome.result = "PASSED"
	}

	return outcome, ok
}

type conformancePlan struct {
	ID      string              `json:"id"`
	Modules []conformanceModule `json:"modules"`
}

type conformanceSuite struct {
	client      *http.Client
	address     string
	secret      string
	keys        any
	certificate tls.Certificate
	variants    map[string][]string
	gate        chan struct{}
}

func newConformanceSuite(t *testing.T) *conformanceSuite {
	t.Helper()

	for _, program := range []string{"docker", "chromium"} {
		_, err := exec.LookPath(program)
		require.NoError(t, err, "this test needs %s", program)
	}

	address, err := exec.CommandContext(t.Context(), "docker", "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}").Output()
	require.NoError(t, err)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: conformanceHost}, DNSNames: []string{conformanceHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	s := &conformanceSuite{
		client:      newConformanceClient(),
		address:     strings.TrimSpace(string(address)),
		secret:      interop.RandomSecret(t),
		keys:        interop.PrivateKeySet(key),
		certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		variants:    map[string][]string{},
		gate:        make(chan struct{}, conformanceBrowsers),
	}

	var available []struct {
		PlanName string         `json:"planName"`
		Variants map[string]any `json:"variants"`
	}

	require.NoError(t, s.call(t.Context(), http.MethodGet, "/api/plan/available", nil, &available), "the conformance suite must be running")

	for _, plan := range available {
		for name := range plan.Variants {
			s.variants[plan.PlanName] = append(s.variants[plan.PlanName], name)
		}
	}

	return s
}

func newConformanceClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}

	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}

				return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
			},
		},
	}
}

func (s *conformanceSuite) call(ctx context.Context, method, path string, have, out any) error {
	var body bytes.Buffer

	if have != nil {
		if err := json.NewEncoder(&body).Encode(have); err != nil {
			return err
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, conformanceURL+path, &body)
	if err != nil {
		return err
	}

	req.Header.Set(headerContentType, contentTypeJSON)

	response, err := s.client.Do(req)
	if err != nil {
		return err
	}

	defer response.Body.Close()

	data, err := io.ReadAll(response.Body)

	switch {
	case err != nil:
		return err
	case response.StatusCode >= http.StatusMultipleChoices:
		return errors.New("the suite answered " + response.Status + ": " + string(data))
	case out == nil:
		return nil
	default:
		return json.Unmarshal(data, out)
	}
}

func (s *conformanceSuite) variant(plan string) map[string]string {
	variant := map[string]string{
		"client_auth_type":    methodClientSecretBasic,
		"client_registration": "static_client",
		"request_type":        "plain_http_request",
		paramResponseMode:     "default",
		paramResponseType:     paramCode,
	}

	for name := range variant {
		if !slices.Contains(s.variants[plan], name) {
			delete(variant, name)
		}
	}

	return variant
}

func (s *conformanceSuite) createPlan(t *testing.T, name, host string) (plan conformancePlan) {
	t.Helper()

	client := map[string]any{
		paramClientID:              clientID,
		paramClientSecret:          s.secret,
		paramRedirectURI:           host + pathCallback,
		paramPostLogoutRedirectURI: host + pathLoggedOut,
		"initiate_login_uri":       host + pathInitiate,
	}

	if strings.Contains(name, "front-channel") {
		client["frontchannel_logout_uri"] = host + pathFrontChannelLogout
		client["frontchannel_logout_session_required"] = true
	} else {
		client["backchannel_logout_uri"] = host + pathBackChannelLogout
	}

	variant, err := json.Marshal(s.variant(name))
	require.NoError(t, err)

	query := url.Values{"planName": {name}, "variant": {string(variant)}}

	require.NoError(t, s.call(t.Context(), http.MethodPost, "/api/plan?"+query.Encode(), map[string]any{
		"alias":              s.alias(host),
		"description":        "authelia.com/client/oauth2",
		"server":             map[string]any{"jwks": s.keys},
		"client":             client,
		"waitTimeoutSeconds": 5,
	}, &plan))

	return plan
}

func (s *conformanceSuite) alias(host string) string {
	return "rp" + strings.NewReplacer("https://"+conformanceHost, "", ":", "-").Replace(host)
}

func (s *conformanceSuite) run(t *testing.T, planName string, module conformanceModule) {
	t.Helper()

	expected, ok := module.outcome()
	require.True(t, ok, "this test does not know what the module %s must lead to", module.TestModule)

	a := s.newApplication(t, module)
	plan := s.createPlan(t, planName, a.host)

	variant, err := json.Marshal(module.Variant)
	require.NoError(t, err)

	query := url.Values{"test": {module.TestModule}, "plan": {plan.ID}, "variant": {string(variant)}}

	var instance struct {
		ID string `json:"id"`
	}

	require.NoError(t, s.call(t.Context(), http.MethodPost, "/api/runner?"+query.Encode(), nil, &instance))
	require.Equal(t, "WAITING", s.wait(t, instance.ID, "WAITING"))

	s.browse(t, s.startURL(t, a, module, instance.ID))
	s.wait(t, instance.ID, "FINISHED")

	assert.Eventually(t, func() bool { return len(a.seen()) >= len(expected.events) }, 15*time.Second, 50*time.Millisecond)
	time.Sleep(time.Second)

	assert.ElementsMatch(t, expected.events, a.seen())
	assert.ErrorIs(t, a.failure(), expected.err)

	var info struct {
		Status string `json:"status"`
		Result string `json:"result"`
	}

	require.NoError(t, s.call(t.Context(), http.MethodGet, "/api/info/"+instance.ID, nil, &info))
	assert.Equal(t, "FINISHED", info.Status)
	assert.Equal(t, expected.result, info.Result)

	if t.Failed() {
		t.Logf("see %s/log-detail.html?log=%s", conformanceURL, instance.ID)
	}
}

func (s *conformanceSuite) startURL(t *testing.T, a *conformanceApplication, module conformanceModule, id string) string {
	t.Helper()

	if module.short() != moduleInitiation {
		return a.host + pathLogin
	}

	var run struct {
		Browser struct {
			URLs []string `json:"urls"`
		} `json:"browser"`
	}

	require.NoError(t, s.call(t.Context(), http.MethodGet, "/api/runner/"+id, nil, &run))
	require.Len(t, run.Browser.URLs, 1)

	visit := "/api/runner/browser/" + id + "/visit?" + url.Values{"url": run.Browser.URLs}.Encode()
	require.NoError(t, s.call(t.Context(), http.MethodPost, visit, nil, nil))

	return run.Browser.URLs[0]
}

func (s *conformanceSuite) wait(t *testing.T, id, state string) string {
	t.Helper()

	var current struct {
		State string `json:"state"`
	}

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	path := "/api/runner/" + id + "/wait-state?timeoutMs=5000&states=INTERRUPTED,FINISHED," + state

	for ctx.Err() == nil {
		if err := s.call(ctx, http.MethodGet, path, nil, &current); err != nil {
			time.Sleep(100 * time.Millisecond)

			continue
		}

		if slices.Contains([]string{"INTERRUPTED", "FINISHED", state}, current.State) {
			break
		}
	}

	return current.State
}

func (s *conformanceSuite) browse(t *testing.T, target string) {
	t.Helper()

	profile, err := os.MkdirTemp("", "conformance-")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.WithoutCancel(t.Context()))

	browser := exec.CommandContext(ctx, "chromium", "--headless=new", "--disable-gpu", "--no-first-run", "--disable-popup-blocking",
		"--ignore-certificate-errors", "--disable-background-networking", "--disable-background-timer-throttling",
		"--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding", "--remote-debugging-port=0",
		"--host-resolver-rules=MAP "+conformanceHost+" "+s.address+", MAP localhost.emobix.co.uk 127.0.0.1",
		"--user-data-dir="+profile, target)
	browser.Cancel = func() error { return browser.Process.Signal(os.Interrupt) }
	browser.WaitDelay = 5 * time.Second

	t.Cleanup(func() {
		cancel()

		_ = browser.Wait()

		assert.Eventually(t, func() bool { return os.RemoveAll(profile) == nil }, 5*time.Second, 50*time.Millisecond)
	})

	require.NoError(t, browser.Start())
}

type conformanceApplication struct {
	host     string
	issuer   string
	module   conformanceModule
	client   *rp.Client
	sessions relyingparty.AppSessions

	mu     sync.Mutex
	states map[string]rp.State
	events []string
	err    error
}

func (s *conformanceSuite) newApplication(t *testing.T, module conformanceModule) *conformanceApplication {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(s.address, "0"))
	require.NoError(t, err)

	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	a := &conformanceApplication{host: "https://" + net.JoinHostPort(conformanceHost, port), module: module, states: map[string]rp.State{}}
	a.issuer = conformanceURL + "/test/a/" + s.alias(a.host) + "/"

	a.client, err = rp.NewClient(rp.Config{
		Issuer: a.issuer, ClientID: clientID, Auth: rp.ClientSecretBasic(s.secret), HTTPClient: newConformanceClient(),
		Scopes:                      []string{rp.ScopeOpenID, "profile", "email", "phone", "address"},
		AllowUntypedLogoutTokens:    true,
		AllowUndeclaredPKCE:         true,
		AllowMissingIssuerParameter: true,
	})
	require.NoError(t, err)

	server := httptest.NewUnstartedServer(a.handler())
	require.NoError(t, server.Listener.Close())

	server.Listener = listener
	server.TLS = &tls.Config{Certificates: []tls.Certificate{s.certificate}}
	server.StartTLS()
	t.Cleanup(server.Close)

	return a
}

func (a *conformanceApplication) handler() http.Handler {
	clients := map[string]*rp.Client{a.issuer: a.client}

	mux := http.NewServeMux()

	mux.HandleFunc("GET "+pathLogin, a.login)
	mux.HandleFunc("GET "+pathInitiate, a.initiate)
	mux.HandleFunc(pathCallback, a.callback)
	mux.HandleFunc("POST "+pathCallbackFragment, a.callbackFragment)
	mux.HandleFunc("GET "+pathHome+"{$}", a.home)
	mux.HandleFunc("GET "+pathWatched, func(w http.ResponseWriter, r *http.Request) {
		relyingparty.WatchedPage(a.client, &a.sessions)(w, r)

		_, _ = io.WriteString(w, pageReportSession)
	})
	mux.HandleFunc("POST "+pathSession, func(_ http.ResponseWriter, r *http.Request) { a.record(r.URL.RawQuery, nil) })
	mux.HandleFunc("GET "+pathLeave, func(w http.ResponseWriter, _ *http.Request) { writePage(w, pageLeave) })
	mux.HandleFunc("GET "+pathAgain, func(w http.ResponseWriter, _ *http.Request) { writePage(w, pageAgain) })
	mux.Handle("POST "+pathLogout, relyingparty.SignOut(clients, &a.sessions, a.host+pathLoggedOut))
	mux.HandleFunc("GET "+pathLoggedOut, func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(relyingparty.LogoutCookie)
		if err == nil {
			err = relyingparty.CheckReturn(clients, cookie.Value, r.URL.Query())
		}

		a.recordEither(eventReturned, eventReturnRefused, err)
		relyingparty.SignedOut(w)
	})
	mux.HandleFunc("POST "+pathBackChannelLogout, func(w http.ResponseWriter, r *http.Request) {
		var failure error

		relyingparty.BackChannelLogout(a.client, a.sessions.End)(&statusWriter{ResponseWriter: w, status: func(status int) {
			if status != http.StatusOK {
				failure = rp.ErrLogoutTokenInvalid
			}

			a.recordEither(eventLogoutAccepted, eventLogoutRefused, failure)
		}}, r)
	})
	mux.HandleFunc("GET "+pathFrontChannelLogout, func(w http.ResponseWriter, r *http.Request) {
		relyingparty.FrontChannelLogout(a.sessions.End)(&statusWriter{ResponseWriter: w, status: func(status int) {
			if status == http.StatusOK {
				a.record(eventLogoutAccepted, nil)
			} else {
				a.record(eventLogoutRefused, nil)
			}
		}}, r)
	})

	return mux
}

func (a *conformanceApplication) login(w http.ResponseWriter, r *http.Request) {
	switch a.module.short() {
	case moduleDiscovery:
		_, err := a.client.Resolve(r.Context())
		a.recordEither(eventResolved, eventRefused, err)

		return
	case moduleDiscoveryKeys:
		a.recordEither(eventResolved, eventRefused, a.client.PreloadKeys(r.Context()))

		return
	}

	request, err := a.client.Authorize(r.Context(), a.host+pathCallback, a.options()...)
	if err != nil {
		a.refuse(w, err)

		return
	}

	a.mu.Lock()
	a.states[request.State.State] = request.State
	a.mu.Unlock()

	http.Redirect(w, r, request.URL, http.StatusSeeOther)
}

func (a *conformanceApplication) options() (opts []rp.AuthorizeOption) {
	switch responseType := a.module.Variant[paramResponseType]; responseType {
	case paramCode:
	case string(rp.ImplicitIDToken), string(rp.ImplicitIDTokenToken):
		opts = append(opts, rp.WithImplicitFlow(rp.ImplicitResponseType(responseType)))
	default:
		opts = append(opts, rp.WithHybridFlow(rp.HybridResponseType(responseType)))
	}

	switch {
	case a.module.formPost():
		opts = append(opts, rp.WithResponseMode(rp.ResponseModeFormPost))
	case len(opts) > 0:
		opts = append(opts, rp.WithResponseMode(rp.ResponseModeFragment))
	}

	return opts
}

func (a *conformanceApplication) initiate(w http.ResponseWriter, r *http.Request) {
	initiation, err := rp.LoginInitiationFromRequest(r)
	if err == nil && initiation.Issuer != a.issuer {
		err = rp.ErrIssuerMismatch
	}

	if err != nil {
		a.refuse(w, err)

		return
	}

	a.record(eventInitiated, nil)
	a.login(w, r)
}

func (a *conformanceApplication) callback(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && a.module.Variant[paramResponseType] != paramCode {
		writePage(w, pageFragment)

		return
	}

	response, err := a.client.ReadCallback(r)
	if err != nil {
		a.refuse(w, err)

		return
	}

	if next, ok := a.signIn(w, r, response); ok {
		http.Redirect(w, r, next, http.StatusSeeOther)
	}
}

func (a *conformanceApplication) callbackFragment(w http.ResponseWriter, r *http.Request) {
	fragment, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		a.refuse(w, err)

		return
	}

	mode, parameters, err := rp.CallbackFragment(string(fragment))
	if err != nil {
		a.refuse(w, err)

		return
	}

	response, err := a.client.ReadCallbackValues(r.Context(), mode, parameters)
	if err != nil {
		a.refuse(w, err)

		return
	}

	if next, ok := a.signIn(w, r, response); ok {
		_, _ = io.WriteString(w, next)
	}
}

func (a *conformanceApplication) signIn(w http.ResponseWriter, r *http.Request, response *rp.AuthorizationResponse) (string, bool) {
	a.mu.Lock()
	state := a.states[response.State()]
	delete(a.states, response.State())
	a.mu.Unlock()

	result, err := response.Exchange(r.Context(), state)

	if err == nil && strings.HasPrefix(a.module.short(), "refresh-token") {
		if result, err = a.client.Refresh(r.Context(), result); err == nil {
			a.record(eventRefreshed, nil)
		}
	}

	if err == nil && result.Token.AccessToken != "" {
		_, err = a.client.UserInfo(r.Context(), result)
	}

	if err != nil {
		a.refuse(w, err)

		return "", false
	}

	a.sessions.Begin(w, result)
	a.record(eventSignedIn, nil)

	if a.module.short() == moduleKeyRotation && len(a.seen()) == 1 {
		return pathAgain, true
	}

	return pathHome, true
}

func (a *conformanceApplication) home(w http.ResponseWriter, r *http.Request) {
	switch {
	case a.module.short() == moduleSessionManagement:
		http.Redirect(w, r, pathWatched, http.StatusSeeOther)
	case strings.Contains(a.module.short(), "logout"):
		http.Redirect(w, r, pathLeave, http.StatusSeeOther)
	default:
		relyingparty.Home(&a.sessions)(w, r)
	}
}

func (a *conformanceApplication) refuse(w http.ResponseWriter, err error) {
	a.record(eventRefused, err)
	http.Error(w, "the login failed", http.StatusBadRequest)
}

func (a *conformanceApplication) recordEither(accepted, refused string, err error) {
	if err != nil {
		accepted = refused
	}

	a.record(accepted, err)
}

func (a *conformanceApplication) record(event string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.events = append(a.events, event)
	a.err = errors.Join(a.err, err)
}

func (a *conformanceApplication) seen() []string {
	a.mu.Lock()
	defer a.mu.Unlock()

	return slices.Clone(a.events)
}

func (a *conformanceApplication) failure() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.err
}

type statusWriter struct {
	http.ResponseWriter

	status func(int)
}

func (w *statusWriter) WriteHeader(status int) {
	w.status(status)
	w.ResponseWriter.WriteHeader(status)
}

func writePage(w http.ResponseWriter, body string) {
	w.Header().Set(headerContentType, "text/html; charset=utf-8")

	_, _ = io.WriteString(w, "<!DOCTYPE html><title>Relying party</title>"+body)
}
