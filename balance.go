package main

// The balance watch covers what a reply cannot: money taken without saying so.
// It reads the balance behind each key of a funded account, with that key and
// through its proxy, and stops the provider if the balance falls.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const balanceEvery = time.Minute

// balanceRead is the last attempt to read one key's balance.
type balanceRead struct {
	balance float64
	problem string
}

// Balance reads the credit left on the account behind key.
func (c *Catalog) Balance(ctx context.Context, p *Provider, key string, proxy *url.URL) (float64, error) {
	ctx, cancel := context.WithTimeout(withProxy(ctx, proxy), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+p.balancePath, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := c.client.Do(req)
	if err != nil {
		if proxy != nil {
			return 0, errors.New("through the proxy: " + redactProxyErr(err, proxy))
		}
		return 0, errors.New("could not reach the provider")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, errors.New("HTTP " + strconv.Itoa(resp.StatusCode))
	}
	// The reply also names the account, which is neither kept nor logged.
	var b struct {
		Balance *json.Number `json:"credit_balance"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&b) != nil || b.Balance == nil {
		return 0, errors.New("the reply held no credit_balance")
	}
	return b.Balance.Float64()
}

// watchBalances checks the funded accounts until ctx ends.
func (rt *Router) watchBalances(ctx context.Context) {
	tick := time.NewTicker(balanceEvery)
	defer tick.Stop()
	for {
		rt.checkBalances(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// checkBalances reads every funded key once.
func (rt *Router) checkBalances(ctx context.Context) {
	st, err := rt.store.View()
	if err != nil {
		return
	}
	for _, k := range st.ProviderKeys {
		p := rt.catalog.Get(k.Provider)
		if p == nil || p.balancePath == "" {
			continue
		}
		var balance float64
		secret, _, proxy, err := rt.providerKey(st, p.ID, k.ID)
		if err == nil {
			balance, err = rt.catalog.Balance(ctx, p, secret, proxy)
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			old, _ := rt.balances.Swap(k.ID, balanceRead{problem: err.Error()})
			if old == nil || old.(balanceRead).problem == "" {
				slog.Warn("cannot watch the account balance", "provider", p.ID, "key", k.Label, "err", err)
			}
			continue
		}
		rt.balances.Store(k.ID, balanceRead{balance: balance})
		rt.compareBalance(p, k, balance)
	}
}

// restartsItself ends the reason of a stop that a returning balance undoes.
const restartsItself = " It starts again by itself if the balance returns to what it was."

// compareBalance stops the provider if a balance fell since it was last seen,
// and starts it again once the balance is back at exactly what it was, as when
// a hold is released. Only a stop made here is undone that way. The last balance
// is saved, so a fall or a return during a restart is noticed too.
func (rt *Router) compareBalance(p *Provider, k ProviderKey, balance float64) {
	st, err := rt.store.View()
	if err != nil {
		return
	}
	if before, known := st.Balances[k.ID]; known && balance == before {
		return
	}
	var before float64
	var known, again bool
	var reason string
	err = rt.store.Update(func(st *State) error {
		before, known = st.Balances[k.ID]
		st.Balances[k.ID] = balance
		level, waiting := st.SpendResume[k.ID]
		switch {
		case waiting && math.Abs(balance-level) < 1e-9:
			delete(st.SpendResume, k.ID)
			if st.SpendStop[p.ID] != "" && !waitingForBalance(st, p.ID) {
				delete(st.SpendStop, p.ID)
				again = true
			}
		case waiting && balance > level:
			// Money was added, so what happened is for the admin to judge.
			forgetResume(st, p.ID)
			if why := st.SpendStop[p.ID]; why != "" {
				st.SpendStop[p.ID] = strings.TrimSuffix(why, restartsItself)
			}
		case known && balance < before-1e-9:
			reason = "the balance of key " + strconv.Quote(k.Label) + " fell from " + dollars(before) + " to " + dollars(balance) + ". Check the provider account's activity."
			if st.SpendStop[p.ID] == "" {
				forgetResume(st, p.ID)
			}
			// A stop for another reason goes on waiting for an admin.
			if st.SpendStop[p.ID] == "" || waitingForBalance(st, p.ID) {
				if !waiting {
					st.SpendResume[k.ID] = before
				}
				reason += restartsItself
			}
			st.SpendStop[p.ID] = reason
		}
		return nil
	})
	if err != nil {
		slog.Error("cannot save the balance", "err", err)
		return // compare again next time
	}
	if known && balance != before {
		change := "balance changed from " + dollars(before) + " to " + dollars(balance)
		slog.Info("account "+change, "provider", p.ID, "key", k.Label)
		rt.audit.Write(Audit{time.Now(), "system", change, k.Label})
	}
	if reason != "" {
		rt.audit.Write(Audit{time.Now(), "system", "spend guard stopped forwarding", k.Label})
		slog.Error("SPEND GUARD: "+reason, "provider", p.ID)
	}
	if again {
		rt.audit.Write(Audit{time.Now(), "system", "spend guard started forwarding again", k.Label})
		slog.Warn("SPEND GUARD: the balance is back, so forwarding has started again", "provider", p.ID)
	}
}

// waitingForBalance reports whether a balance coming back would undo the
// provider's stop.
func waitingForBalance(st *State, provider string) bool {
	return slices.ContainsFunc(st.ProviderKeys, func(k ProviderKey) bool {
		_, waiting := st.SpendResume[k.ID]
		return waiting && k.Provider == provider
	})
}

// forgetResume leaves any stop of the provider for an admin to undo.
func forgetResume(st *State, provider string) {
	for _, k := range st.ProviderKeys {
		if k.Provider == provider {
			delete(st.SpendResume, k.ID)
		}
	}
}

// spendStop stops all forwarding to a provider until an admin starts it again.
func (rt *Router) spendStop(p *Provider, reason, target string) {
	err := rt.store.Update(func(st *State) error {
		st.SpendStop[p.ID] = reason
		forgetResume(st, p.ID)
		return nil
	})
	if err != nil {
		slog.Error("cannot save spend stop", "err", err)
	}
	rt.audit.Write(Audit{time.Now(), "system", "spend guard stopped forwarding", target})
	slog.Error("SPEND GUARD: "+reason, "provider", p.ID)
}

// balanceStatus tells the dashboard whether the watch is working.
func (rt *Router) balanceStatus(st *State, p *Provider) (watch, problem string) {
	if p.balancePath == "" {
		return "", ""
	}
	var seen []string
	for _, k := range st.ProviderKeys {
		if k.Provider != p.ID {
			continue
		}
		v, ok := rt.balances.Load(k.ID)
		switch {
		case !ok:
			seen = append(seen, k.Label+": not read yet")
		case v.(balanceRead).problem != "":
			problem = "The balance behind " + k.Label + " cannot be read (" + v.(balanceRead).problem + "), so a charge is only noticed if a reply reports it."
		default:
			seen = append(seen, k.Label+": "+dollars(v.(balanceRead).balance))
		}
	}
	if len(seen) > 0 {
		watch = "Balance, checked every minute. " + strings.Join(seen, ", ")
	}
	return watch, problem
}

func dollars(v float64) string { return "$" + strconv.FormatFloat(v, 'f', -1, 64) }
