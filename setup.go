package main

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

// First-run setup: while there are no users, the dashboard can create the first
// admin, but only for someone holding the one-time code from the router's log.
type setupGate struct {
	mu   sync.Mutex
	code string // empty when setup is closed; a restart makes a new one
}

var errSetupDone = errors.New("setup is already done")

// OpenSetup makes a new code of 80 random bits and returns it for the log.
func (rt *Router) OpenSetup() string {
	t := rand.Text()
	code := t[0:4] + "-" + t[4:8] + "-" + t[8:12] + "-" + t[12:16]
	rt.setup.mu.Lock()
	defer rt.setup.mu.Unlock()
	rt.setup.code = code
	return code
}

// plainCode makes typing forgiving: case, dashes and spaces do not matter.
func plainCode(s string) []byte {
	return []byte(strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s)))
}

func (rt *Router) setupState(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	st, err := rt.store.View()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "state_unavailable", "The router's data could not be read.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"needed": len(st.Users) == 0})
}

// completeSetup creates the first admin, signs them in and returns the unified
// key. It works once.
func (rt *Router) completeSetup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var in struct{ Code, User, Password string }
	if !sameOrigin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "Cross-site request refused.")
		return
	}
	if !readInput(w, r, &in) {
		writeError(w, http.StatusBadRequest, "invalid_json", "The request body is not valid JSON.")
		return
	}
	addr := rt.clientAddr(r)
	if rt.sessions.locked(addr) {
		writeError(w, http.StatusTooManyRequests, "locked", "Too many wrong codes. Try again in 15 minutes.")
		return
	}

	// One setup at a time, so the code cannot be used twice.
	rt.setup.mu.Lock()
	defer rt.setup.mu.Unlock()
	st, err := rt.store.View()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "state_unavailable", "The router's data could not be read.")
		return
	}
	if len(st.Users) > 0 || rt.setup.code == "" {
		writeError(w, http.StatusConflict, "setup_done", "Setup is already done. Sign in instead.")
		return
	}
	rt.sessions.attempt(addr)
	if subtle.ConstantTimeCompare(plainCode(in.Code), plainCode(rt.setup.code)) != 1 {
		writeError(w, http.StatusForbidden, "bad_code", "Wrong setup code. Use the newest one in the router's log.")
		return
	}
	rt.sessions.succeeded(addr)

	hash, err := HashPassword(in.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	unified := ""
	err = rt.store.Update(func(st *State) error {
		if len(st.Users) > 0 { // the command line got there first
			return errSetupDone
		}
		if err := SaveUser(st, in.User, Admin, hash); err != nil {
			return err
		}
		unified = EnsureUnifiedKey(st)
		return nil
	})
	var invalid httpError
	switch {
	case errors.Is(err, errSetupDone):
		writeError(w, http.StatusConflict, "setup_done", "Setup is already done. Sign in instead.")
		return
	case errors.As(err, &invalid):
		writeError(w, invalid.status, "invalid_request", invalid.msg)
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	rt.setup.code = ""
	rt.setCookie(w, r, rt.sessions.create(in.User, hash), int(sessionLife.Seconds()))
	rt.audit.Write(Audit{time.Now(), in.User, "completed first-time setup", addr})
	writeJSON(w, http.StatusOK, map[string]any{"user": in.User, "role": Admin, "key": unified})
}
