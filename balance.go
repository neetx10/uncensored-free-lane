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
	"net/http"
	"net/url"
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

// compareBalance stops the provider if a balance fell since it was last seen.
// The last one is saved, so a fall during a restart is noticed too.
func (rt *Router) compareBalance(p *Provider, k ProviderKey, balance float64) {
	st, err := rt.store.View()
	if err != nil {
		return
	}
	before, known := st.Balances[k.ID]
	if known && balance == before {
		return
	}
	if known && balance < before-1e-9 {
		reason := "the balance of key " + strconv.Quote(k.Label) + " fell from " + dollars(before) + " to " + dollars(balance) + ". Check the provider account's activity."
		if rt.spendStop(p, reason, k.Label) != nil {
			return // compare again next time
		}
	}
	if err := rt.store.Update(func(st *State) error { st.Balances[k.ID] = balance; return nil }); err != nil {
		slog.Error("cannot save the balance", "err", err)
	}
}

// spendStop stops all forwarding to a provider until an admin starts it again.
func (rt *Router) spendStop(p *Provider, reason, target string) error {
	err := rt.store.Update(func(st *State) error { st.SpendStop[p.ID] = reason; return nil })
	if err != nil {
		slog.Error("cannot save spend stop", "err", err)
	}
	rt.audit.Write(Audit{time.Now(), "system", "spend guard stopped forwarding", target})
	slog.Error("SPEND GUARD: "+reason, "provider", p.ID)
	return err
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
