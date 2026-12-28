// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package relyingparty

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"html/template"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"sync"

	"authelia.com/client/oauth2"
)

// AppSession is a session of an end user.
type AppSession struct {
	Result *oauth2.Result

	Issuer, Subject, SID string
}

// AppSessions has the sessions which are open.
type AppSessions struct {
	mu       sync.Mutex
	sessions map[string]AppSession
}

// Begin opens a session and sets its cookie.
func (s *AppSessions) Begin(w http.ResponseWriter, result *oauth2.Result) {
	session := AppSession{Result: result, Issuer: result.Issuer}

	if result.IDToken != nil {
		session.Subject = result.IDToken.Claims.Subject()
		session.SID = result.IDToken.Claims.String("sid")
	}

	id := rand.Text()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.sessions == nil {
		s.sessions = map[string]AppSession{}
	}

	s.sessions[id] = session

	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *AppSessions) find(r *http.Request) (AppSession, bool) {
	cookie, err := r.Cookie(SessionCookie)
	if err != nil {
		return AppSession{}, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.sessions[cookie.Value]

	return session, ok
}

// Home says who is signed in.
func Home(sessions *AppSessions) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")

		session, ok := sessions.find(r)
		if !ok {
			_, _ = io.WriteString(w, "You are not signed in.\n")

			return
		}

		_, _ = io.WriteString(w, "You are signed in as "+session.Subject+" of "+session.Issuer+".\n")
	}
}

func (s *AppSessions) take(w http.ResponseWriter, r *http.Request) (AppSession, bool) {
	cookie, err := r.Cookie(SessionCookie)
	if err != nil {
		return AppSession{}, false
	}

	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true}) //nolint:gosec // This deletes the cookie.

	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.sessions[cookie.Value]
	delete(s.sessions, cookie.Value)

	return session, ok
}

// End closes the sessions which a logout is about.
func (s *AppSessions) End(_ context.Context, token oauth2.LogoutToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	maps.DeleteFunc(s.sessions, func(_ string, session AppSession) bool {
		if session.Issuer != token.Issuer {
			return false
		}

		bySubject := token.Subject != "" && session.Subject == token.Subject

		if token.SessionID == "" {
			return bySubject
		}

		return session.SID == token.SessionID || (session.SID == "" && bySubject)
	})

	return nil
}

// SignOut closes the session, and then starts a logout at the server.
func SignOut(clients map[string]*oauth2.Client, sessions *AppSessions, returnURI string) http.Handler {
	logout := func(w http.ResponseWriter, r *http.Request) {
		session, ok := sessions.take(w, r)
		if !ok {
			SignedOut(w)

			return
		}

		client, ok := clients[session.Issuer]
		if !ok {
			log.Printf("there is no client of the issuer %q to log out with", session.Issuer)
			SignedOut(w)

			return
		}

		opts := []oauth2.EndSessionOption{oauth2.WithPostLogoutRedirect(returnURI)}

		if session.Result.IDToken != nil {
			opts = append(opts, oauth2.WithIDTokenHint(session.Result.IDToken.Raw))
		}

		request, err := client.EndSession(r.Context(), opts...)
		if err != nil {
			log.Printf("failed to log out of the provider: %v", err)
			SignedOut(w)

			return
		}

		state, err := json.Marshal(request.State)
		if err != nil {
			log.Printf("failed to store the state of the logout: %v", err)
			SignedOut(w)

			return
		}

		http.SetCookie(w, &http.Cookie{
			Name: LogoutCookie, Value: base64.RawURLEncoding.EncodeToString(state), Path: "/",
			Expires: request.State.ExpiresAt, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, request.URL, http.StatusSeeOther)
	}

	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(logout))
}

// LoggedOut is where the browser returns to after a logout at the server.
func LoggedOut(clients map[string]*oauth2.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cookie, err := r.Cookie(LogoutCookie); err == nil {
			http.SetCookie(w, &http.Cookie{Name: LogoutCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true}) //nolint:gosec // This deletes the cookie.

			if err = CheckReturn(clients, cookie.Value, r.URL.Query()); err != nil {
				log.Printf("the return from the logout is not as expected: %v", err)
			}
		}

		SignedOut(w)
	}
}

// CheckReturn compares the return from a logout with the state in the cookie.
func CheckReturn(clients map[string]*oauth2.Client, cookie string, parameters url.Values) error {
	data, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil {
		return err
	}

	var state oauth2.LogoutState

	if err = json.Unmarshal(data, &state); err != nil {
		return err
	}

	client, ok := clients[state.Issuer]
	if !ok {
		return errors.New("there is no client of the issuer of the state")
	}

	return client.EndSessionCallback(state, parameters)
}

// SignedOut says that the end user is signed out.
func SignedOut(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "You are signed out of this application.\n")
}

// BackChannelLogout ends sessions when the server sends a Logout Token.
func BackChannelLogout(client *oauth2.Client, end func(context.Context, oauth2.LogoutToken) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := oauth2.LogoutTokenFromRequest(r)
		if err == nil {
			err = client.BackChannelLogout(r.Context(), raw, end)
		}

		w.Header().Set("Cache-Control", "no-store")

		switch {
		case err == nil:
			w.WriteHeader(http.StatusOK)
		case errors.Is(err, oauth2.ErrLogoutTokenInvalid):
			log.Printf("a logout token was refused: %v", err)
			w.WriteHeader(http.StatusBadRequest)
		default:
			log.Printf("a logout failed: %v", err)
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}
}

// WatchedPage is a page which notices a logout at the server.
func WatchedPage(client *oauth2.Client, sessions *AppSessions) http.HandlerFunc {
	page := template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Signed in</title></head>
<body>
<p>You are signed in.</p>
{{ with . }}<iframe id="op" src="{{ .IframeURL }}" title="Session" hidden></iframe>
<script>
const check = {{ . }};
const op = document.getElementById("op");
const origin = new URL(check.iframe_url).origin;

function ask() {
	op.contentWindow.postMessage(check.message, origin);
}

const timer = setInterval(ask, 5000);

op.addEventListener("load", ask);
window.addEventListener("message", (event) => {
	if (event.origin !== origin || event.source !== op.contentWindow || event.data === "unchanged") {
		return;
	}

	clearInterval(timer);

	// After an "error" nothing more is asked, as another login would not help and could repeat for ever.
	if (event.data === "changed") {
		location.assign("/recheck");
	}
});
</script>{{ end }}
</body>
</html>
`))

	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := sessions.find(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)

			return
		}

		check, err := client.SessionCheck(r.Context(), session.Result.SessionState)
		if err != nil {
			log.Printf("the session at the server cannot be watched: %v", err)
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")

		if err = page.Execute(w, check); err != nil {
			log.Printf("the page could not be written: %v", err)
		}
	}
}

// FrontChannelLogout ends sessions when the server opens it in the browser.
func FrontChannelLogout(end func(context.Context, oauth2.LogoutToken) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		logout, err := oauth2.FrontChannelLogoutFromRequest(r)

		switch {
		case err != nil:
			log.Printf("a front-channel logout was refused: %v", err)
			http.Error(w, "the request is invalid", http.StatusBadRequest)

			return
		case logout.SessionID == "":
			http.Error(w, "the session is missing", http.StatusBadRequest)

			return
		}

		if err = end(r.Context(), oauth2.LogoutToken{Issuer: logout.Issuer, SessionID: logout.SessionID}); err != nil {
			log.Printf("a front-channel logout failed: %v", err)
			http.Error(w, "the logout failed", http.StatusServiceUnavailable)

			return
		}

		w.WriteHeader(http.StatusOK)
	}
}
