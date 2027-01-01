// Everything specific to a provider is in this file.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	uncensoredLabs = "uncensoredlabs"
	inferway       = "inferway"
	infron         = "infron"
	kitani         = "kitani"
	meganova       = "meganova"
	electronhub    = "electronhub"

	// Inferway states 1.5M "token-equivalents" a day but not how they are
	// counted. Output is weighted by its price ratio, and a margin is kept.
	inferwayDailyTokens = 1_400_000
	inferwayOutputCost  = 6

	// Infron AI free tier: 1,000 requests/UTC day across :free models (requires $5 unused balance).
	infronDailyReqs = 1_000

	// Kitani AI free tier: 200 requests/UTC day per account, 20 RPM, 32K in / 4K out.
	kitaniDailyReqs = 200

	// MegaNova Tier 1 (no card): 50 requests/UTC day per free model (resets 19:00 EST / 00:00 UTC).
	megaNovaDailyReqs = 50

	// ElectronHub gives 10 Neutrinos/day (resets 21:00 UTC). hermes-4-70b:free costs 2 per request.
	electronHubDailyReqs = 5
)

type FreeTier struct {
	RPM         int `json:"rpm"`
	Concurrency int `json:"concurrency"`
	MaxContext  int `json:"max_context_tokens"`
	MaxOutput   int `json:"max_output_tokens"`
}

type Model struct {
	ID             string    `json:"id"`
	Provider       string    `json:"-"`
	upstreamID     string    // sent upstream if different from ID (avoids cross-provider collisions)
	OwnedBy        string    `json:"owned_by"`
	Name           string    `json:"name"`
	Status         string    `json:"status"`
	Classification string    `json:"classification"`
	Capabilities   []string  `json:"capabilities"`
	Free           *FreeTier `json:"free_tier"`
	small          bool      // left out of the limits auto-free advertises
}

// UpstreamID returns the model ID sent to the provider (without Provider.suffix).
func (m Model) UpstreamID() string {
	if m.upstreamID != "" {
		return m.upstreamID
	}
	return m.ID
}

// Provider describes one service and holds its current free models.
type Provider struct {
	ID, Name, base string
	suffix         string          // added to a model ID to force the free tier
	tierHeader     string          // if set, a reply must carry this header with "free"
	keyPath        string          // a free request that checks an API key
	balancePath    string          // if set, a request for the account balance, which must never fall
	rejected       []int           // statuses from keyPath that mean the key is bad
	rpm, conc      int             // limits for the whole account
	dailyTokens    int             // 0 means no daily token limit
	dailyReqs      int             // 0 means no daily request limit
	perModelDaily  bool            // true when dailyReqs applies separately to each model
	sharedDaily    bool            // true when dailyReqs is shared across all keys of the provider
	resetHourUTC   int             // UTC hour when daily quotas reset (0 = midnight UTC)
	smallLimits    bool            // its limits are not counted in what auto-free advertises
	allowFields    map[string]bool // when non-nil, only forward these request fields upstream
	outputCost     int             // weight of an output token against the daily limit
	limitNote      string          // short human-readable quota summary for the dashboard
	note           string          // setup / privacy / verification caveat for the dashboard
	confirmText    string          // spend-safety confirmation prompt when tierHeader is empty
	signupURL      string          // official signup / console URL for obtaining API keys
	fixed          []Model
	discover       func(entry []byte) (Model, bool) // instead of fixed: picks models out of the list

	mu   sync.RWMutex
	free []Model // replaced, never modified
}

// Catalog is the set of providers and one shared HTTP client.
type Catalog struct {
	client *http.Client
	list   []*Provider

	mu      sync.RWMutex
	updated time.Time
}

type proxyCtxKey struct{}

// parseProxyURL validates an optional outbound proxy URL. An empty string means
// no per-key proxy (fall back to the environment proxy or direct connection).
func parseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 512 {
		return nil, errors.New("the proxy URL is too long")
	}
	for _, c := range raw {
		if unicode.IsControl(c) || unicode.IsSpace(c) {
			return nil, errors.New("the proxy URL must not contain spaces or control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("that does not look like a proxy URL")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, errors.New("use http://, https://, socks5:// or socks5h:// for the proxy URL")
	}
	if u.Hostname() == "" {
		return nil, errors.New("the proxy URL needs a host")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("the proxy port must be between 1 and 65535")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("the proxy port must be between 1 and 65535")
		}
	}
	u.Host = strings.ToLower(u.Host)
	if (u.Scheme == "socks5" || u.Scheme == "socks5h") && u.User != nil {
		if len(u.User.Username()) > 255 {
			return nil, errors.New("the SOCKS5 username must be 255 bytes or fewer")
		}
		if p, ok := u.User.Password(); ok && len(p) > 255 {
			return nil, errors.New("the SOCKS5 password must be 255 bytes or fewer")
		}
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the proxy URL must not include a path, query or fragment")
	}
	u.Path, u.RawPath = "", ""
	return u, nil
}

// maskProxyURL returns a credential-free form of u suitable for display and logs.
func maskProxyURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	if u.User != nil {
		return u.Scheme + "://***@" + u.Host
	}
	return u.Scheme + "://" + u.Host
}

// redactProxyErr removes proxy credentials from a transport error string.
func redactProxyErr(err error, proxy *url.URL) string {
	s := err.Error()
	if proxy == nil || proxy.User == nil {
		return s
	}
	u := proxy.User.Username()
	p, hasPass := proxy.User.Password()
	var secrets []string
	if hasPass {
		secrets = append(secrets, base64.StdEncoding.EncodeToString([]byte(u+":"+p)))
		if p != "" {
			secrets = append(secrets, proxy.User.String())
			if u != "" {
				secrets = append(secrets, u+":"+p, url.QueryEscape(u)+":"+url.QueryEscape(p), url.PathEscape(u)+":"+url.PathEscape(p))
			}
		}
	}
	// A short name or password would also match ordinary text, such as ":" in an
	// address. It is replaced on its own only when escaping changed it, or for a
	// password of 3 with punctuation in it.
	for _, v := range []string{u, p} {
		for _, escaped := range []string{url.QueryEscape(v), url.PathEscape(v)} {
			if escaped != v {
				secrets = append(secrets, escaped)
			}
		}
	}
	if len(u) >= 4 {
		secrets = append(secrets, u)
	}
	if len(p) >= 4 || len(p) == 3 && url.QueryEscape(p) != p {
		secrets = append(secrets, p)
	}
	// Longest first, so that a name inside the password does not leave the rest.
	slices.SortStableFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, "***")
	}
	// Where a short one stands in a URL, it is replaced too.
	if u != "" {
		s = strings.ReplaceAll(s, u+"@", "***@")
	}
	if p != "" {
		s = strings.ReplaceAll(s, ":"+p+"@", ":***@")
	}
	return s
}

func withProxy(ctx context.Context, u *url.URL) context.Context {
	if u == nil {
		return ctx
	}
	return context.WithValue(ctx, proxyCtxKey{}, u)
}

func newHTTPClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns, t.MaxIdleConnsPerHost, t.IdleConnTimeout = 8, 4, 60*time.Second
	t.ReadBufferSize, t.WriteBufferSize = 4<<10, 4<<10
	// Go keys idle pools by proxy URL, so one shared transport keeps per-key
	// proxies isolated without multiplying connection pools in memory.
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		if u, ok := req.Context().Value(proxyCtxKey{}).(*url.URL); ok && u != nil {
			return u, nil
		}
		return http.ProxyFromEnvironment(req)
	}
	return &http.Client{
		Transport: t,
		// Never carry an API key or prompts to another address.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// fresh is the client with a new connection for each request, to try again after
// a kept one died without closing those of other keys.
func (c *Catalog) fresh() *http.Client {
	client := *c.client
	t := client.Transport.(*http.Transport).Clone()
	t.DisableKeepAlives = true
	client.Transport = t
	return &client
}

// Fields known to be free on Infron :free models. Provider-side add-ons such as
// web_search_options, plugins and fallback_models are dropped.
var infronAllowedFields = map[string]bool{
	"messages": true, "input": true, "instructions": true,
	"stream": true, "stream_options": true,
	"temperature": true, "top_p": true, "top_k": true,
	"frequency_penalty": true, "presence_penalty": true, "repetition_penalty": true,
	"min_p": true, "seed": true, "stop": true,
	"logprobs": true, "top_logprobs": true, "logit_bias": true,
	"response_format": true, "text": true,
	"tools": true, "tool_choice": true, "parallel_tool_calls": true,
	"reasoning": true, "reasoning_effort": true, "include_reasoning": true,
}

func NewCatalog(cfg Config) *Catalog {
	kitaniLimit := &FreeTier{RPM: 20, Concurrency: 2, MaxContext: 32_768, MaxOutput: 4_096}
	return &Catalog{client: newHTTPClient(), list: []*Provider{
		{
			ID: uncensoredLabs, Name: "UncensoredLabs", base: cfg.UncensoredLabsURL,
			suffix: ":free", tierHeader: "X-Ul-Tier",
			keyPath: "/key", rejected: []int{401, 403},
			rpm: 10, conc: 2,
			signupURL: "https://uncensoredlabs.dev/signup",
			limitNote: "About 10 req/min, 2 at once · :free models auto-discovered · no card",
			note:      "Replies carry X-Ul-Tier: free; forwarding stops automatically if a reply is not marked free.",
		},
		{
			// Its API does not say which models are free, so they are listed here.
			// The docs give this one as the only free text model.
			ID: inferway, Name: "Inferway", base: cfg.InferwayURL,
			// The model list is public, but refuses a wrong key. (/usage is part of
			// the console API and refuses API keys that work.)
			keyPath: "/models", rejected: []int{401},
			rpm: 60, conc: 4,
			dailyTokens: cfg.InferwayDailyTokens, outputCost: inferwayOutputCost,
			signupURL:   "https://inferway.ai/sign-up",
			limitNote:   "~1.5M token-equivalents/UTC day · 60 req/min, 4 at once · no card",
			note:        "Create the key with spend limit \"Free quota and token packs only\" and hold no token pack.",
			confirmText: "Inferway charges automatically after the free allowance if the account has money. Confirm that this account has never added funds, or that this key is set to \"Free quota and token packs only\" and has no token pack.",
			fixed: []Model{{
				ID: "qwen/qwen4-35b-a3b-uncensored", Provider: inferway, OwnedBy: "Qwen",
				Name: "Qwen4 35B A3B Uncensored", Classification: "uncensored",
				Capabilities: []string{"text", "streaming", "tools", "images"},
				Free:         &FreeTier{RPM: 60, Concurrency: 4, MaxContext: 500_000, MaxOutput: 65_536},
			}},
		},
		{
			// Free models require a $5 minimum team balance as an eligibility check
			// (not spent on :free calls). Always send the :free suffix upstream and
			// forward only allow-listed fields so paid extras cannot reach a funded
			// account.
			ID: infron, Name: "Infron AI", base: cfg.InfronURL,
			suffix:  ":free",
			keyPath: "/models", rejected: []int{401, 403},
			rpm: 20, conc: 2,
			dailyReqs: cfg.InfronDailyReqs, sharedDaily: true,
			allowFields: infronAllowedFields,
			balancePath: "/balance",
			signupURL:   "https://infron.ai/sign-up",
			limitNote:   strconv.Itoa(cfg.InfronDailyReqs) + " req/UTC day per team · free uncensored, abliterated and cyber models · ZDR · $5 unused balance required",
			note:        "Requires keeping a $5 minimum team balance (eligibility check only; :free calls cost $0/M and do not spend it). Models come from Infron's list as it changes: only :free ones priced at zero, with zero data retention and named uncensored, abliterated or cyber (cyber models are for security work and still refuse what they take to be unauthorized). New ones join at the end of your model order. Keys of one team share the 1,000/day limit (counted per provider). Always requests :free variants and strips non-function tools and extra paid fields. freelane stops Infron if a reply reports a charge or the account balance falls, and after a fall starts it again only if the balance returns to what it was; also turn off Auto Top Up in Infron's billing page. /v1/models rejects invalid keys (401).",
			confirmText: "Infron requires keeping a $5 minimum balance to unlock :free models (not spent by :free requests). Confirm you understand this eligibility rule and that paid un-suffixed models are not used.",
			discover:    infronModel,
		},
		{
			// Public /models does not mark free models and returns 200 without auth.
			// IDs carry a kitani/ prefix so qwen/qwen4-35b-a3b-uncensored does not
			// collide with Inferway's 500K-context model.
			ID: kitani, Name: "Kitani AI", base: cfg.KitaniURL,
			keyPath: "/models", rejected: []int{401, 403},
			rpm: 20, conc: 2,
			dailyReqs:   cfg.KitaniDailyReqs,
			smallLimits: true,
			signupURL:   "https://kitani.ai/signup",
			limitNote:   strconv.Itoa(cfg.KitaniDailyReqs) + " req/UTC day, 20 req/min · 32K in / 4K out · 20 img/day · no card",
			note:        "Email verification only. auto-free uses it in your model order and skips it for conversations too long for it. Free traffic uses leftover capacity and sends prompts, tools and images to OpenAI Moderation before miners (even with ZDR). /v1/models does not validate keys; bad keys fail on first use.",
			confirmText: "Kitani charges credits if you add any to the account. Confirm this account has no paid credits added (it then returns HTTP 429 at the daily free limit). Also note free-tier requests are checked by OpenAI Moderation before reaching miners.",
			fixed: []Model{
				{
					ID: "kitani/qwen/qwen4-35b-a3b-abliterated", upstreamID: "qwen/qwen4-35b-a3b-abliterated",
					Provider: kitani, OwnedBy: "Qwen", Name: "Qwen4 35B A3B Abliterated (Kitani)", Classification: "abliterated",
					Capabilities: []string{"text", "streaming", "tools", "images"}, Free: kitaniLimit,
				},
				{
					ID: "kitani/qwen/qwen4-35b-a3b-uncensored", upstreamID: "qwen/qwen4-35b-a3b-uncensored",
					Provider: kitani, OwnedBy: "Qwen", Name: "Qwen4 35B A3B Uncensored (Kitani)", Classification: "uncensored",
					Capabilities: []string{"text", "streaming", "tools", "images"}, Free: kitaniLimit,
				},
				{
					ID: "kitani/qwen/qwen3.8-27b-uncensored", upstreamID: "qwen/qwen3.8-27b-uncensored",
					Provider: kitani, OwnedBy: "Qwen", Name: "Qwen3.8 27B Uncensored (Kitani)", Classification: "uncensored",
					Capabilities: []string{"text", "streaming", "tools", "images"}, Free: kitaniLimit,
				},
			},
		},
		{
			// Tier 1 free RP models (50 req/UTC day per model, no card, is_moderated: false).
			// Listed explicitly so generic Manta/aligned models are excluded.
			ID: meganova, Name: "MegaNova", base: cfg.MegaNovaURL,
			keyPath: "/models", rejected: []int{401, 403},
			rpm: 20, conc: 2,
			dailyReqs: cfg.MegaNovaDailyReqs, perModelDaily: true,
			smallLimits: true,
			signupURL:   "https://console.meganova.ai/register",
			limitNote:   strconv.Itoa(cfg.MegaNovaDailyReqs) + " req/UTC day per model · 20 req/min · text RP only · no card",
			note:        "Tier 1 email signup, no card (turn off \"Allow paid usage after free Quota\" in MegaNova). auto-free uses it in your model order, for requests without tools or images that fit. Community unmoderated RP fine-tunes without tools or vision. /v1/models does not validate keys; bad keys fail on first use.",
			confirmText: "Turn off \"Allow paid usage after free Quota\" in your MegaNova dashboard, or confirm this account has no funds added.",
			fixed: []Model{
				{
					ID: "BruhzWater/Sapphira-L3.3-70b-0.1", Provider: meganova, OwnedBy: "BruhzWater",
					Name: "Sapphira L3.3 70B 0.1", Classification: "uncensored",
					Capabilities: []string{"text", "streaming"},
					Free:         &FreeTier{RPM: 20, Concurrency: 2, MaxContext: 65_536, MaxOutput: 4_096},
				},
				{
					ID: "Steelskull/L3.3-MS-Nevoria-70b", Provider: meganova, OwnedBy: "Steelskull",
					Name: "L3.3 MS Nevoria 70B", Classification: "uncensored",
					Capabilities: []string{"text", "streaming"},
					Free:         &FreeTier{RPM: 20, Concurrency: 2, MaxContext: 65_536, MaxOutput: 4_096},
				},
				{
					ID: "FallenMerick/MN-Violet-Lotus-12B", Provider: meganova, OwnedBy: "FallenMerick",
					Name: "MN Violet Lotus 12B", Classification: "uncensored",
					Capabilities: []string{"text", "streaming"},
					Free:         &FreeTier{RPM: 20, Concurrency: 2, MaxContext: 65_536, MaxOutput: 4_096},
				},
				{
					ID: "Sao10K/L3-70B-Euryale-v2.1", Provider: meganova, OwnedBy: "Sao10K",
					Name: "L3 70B Euryale v2.1", Classification: "uncensored",
					Capabilities: []string{"text", "streaming"},
					Free:         &FreeTier{RPM: 20, Concurrency: 2, MaxContext: 8_192, MaxOutput: 4_096},
				},
				{
					ID: "Sao10K/L3-8B-Stheno-v3.2", Provider: meganova, OwnedBy: "Sao10K",
					Name: "L3 8B Stheno v3.2", Classification: "uncensored",
					Capabilities: []string{"text", "streaming"},
					Free:         &FreeTier{RPM: 20, Concurrency: 2, MaxContext: 8_192, MaxOutput: 4_096},
				},
			},
		},
		{
			// 10 free Neutrinos/day reset at 21:00 UTC. hermes-4-70b:free costs 2 per request (5 req/day).
			ID: electronhub, Name: "ElectronHub", base: cfg.ElectronHubURL,
			suffix:  ":free",
			keyPath: "/models", rejected: []int{401, 403},
			rpm: 5, conc: 1,
			dailyReqs: cfg.ElectronHubDailyReqs, resetHourUTC: 21,
			smallLimits: true,
			signupURL:   "https://app.electronhub.ai",
			limitNote:   strconv.Itoa(cfg.ElectronHubDailyReqs) + " req/day (10 Neutrinos, resets 21:00 UTC) · 5 req/min · Discord verify, no card",
			note:        "Requires Discord verification (max 3 accounts/IP, 3-min cooldown on 429). auto-free uses it in your model order and skips it for conversations too long for it. Hermes 4 70B is lightly aligned, not abliterated. /v1/models does not validate keys; bad keys fail on first use.",
			confirmText: "Confirm this ElectronHub account has no paid credits added (or only free Neutrino models are permitted). Note: Hermes 4 70B uses 2 of your 10 daily Neutrinos per request (5 req/day).",
			fixed: []Model{{
				ID: "hermes-4-70b", upstreamID: "hermes-4-70b",
				Provider: electronhub, OwnedBy: "NousResearch",
				Name: "Hermes 4 70B", Classification: "uncensored",
				Capabilities: []string{"text", "streaming", "tools"},
				Free:         &FreeTier{RPM: 5, Concurrency: 1, MaxContext: 32_000, MaxOutput: 4_096},
			}},
		},
	}}
}

func (c *Catalog) Get(id string) *Provider {
	i := slices.IndexFunc(c.list, func(p *Provider) bool { return p.ID == id })
	if i < 0 {
		return nil
	}
	return c.list[i]
}

// Free returns every model that currently offers free access.
func (c *Catalog) Free() (all []Model, updated time.Time) {
	for _, p := range c.list {
		p.mu.RLock()
		all = append(all, p.free...)
		p.mu.RUnlock()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return all, c.updated
}

// Refresh reads the public model lists for wanted providers (all providers when
// wanted is nil), which needs no key and costs no requests. It reports which
// free models appeared and disappeared.
func (c *Catalog) Refresh(ctx context.Context, wanted func(id string) bool) (added, removed []string, err error) {
	var errs []error
	checked := 0
	for _, p := range c.list {
		if wanted != nil && !wanted(p.ID) {
			continue
		}
		checked++
		free, err := p.load(ctx, c.client)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Name, err)) // keep its last list
			continue
		}
		has := func(list []Model, id string) bool {
			return slices.ContainsFunc(list, func(m Model) bool { return m.ID == id })
		}
		c.mu.RLock()
		first := c.updated.IsZero()
		c.mu.RUnlock()
		p.mu.Lock()
		for _, m := range free {
			if !first && !has(p.free, m.ID) {
				added = append(added, m.ID)
			}
		}
		for _, m := range p.free {
			if !has(free, m.ID) {
				removed = append(removed, m.ID)
			}
		}
		p.free = free
		p.mu.Unlock()
	}
	if checked > 0 && len(errs) < checked {
		c.mu.Lock()
		c.updated = time.Now()
		c.mu.Unlock()
	}
	return added, removed, errors.Join(errs...)
}

func (p *Provider) load(ctx context.Context, client *http.Client) ([]Model, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/models", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("model list returned %s", resp.Status)
	}
	body := json.NewDecoder(io.LimitReader(resp.Body, 4<<20))
	empty := errors.New("model list was empty")
	if p.discover != nil {
		// Each entry is read by itself, so an odd one costs only itself.
		var list struct {
			Data []json.RawMessage `json:"data"`
		}
		if err := body.Decode(&list); err != nil {
			return nil, err
		}
		if len(list.Data) == 0 {
			return nil, empty
		}
		var out []Model
		for _, entry := range list.Data {
			if m, ok := p.discover(entry); ok && !slices.ContainsFunc(out, func(o Model) bool { return o.ID == m.ID }) {
				out = append(out, m)
			}
		}
		slices.SortFunc(out, func(a, b Model) int { return strings.Compare(a.ID, b.ID) })
		return out, nil
	}
	if p.fixed != nil {
		// Only the IDs matter for a built-in list, and each provider describes
		// the rest of a model in its own way.
		var list struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := body.Decode(&list); err != nil {
			return nil, err
		}
		if len(list.Data) == 0 {
			return nil, empty
		}
		published := map[string]bool{}
		for _, m := range list.Data {
			published[m.ID] = true
		}
		// Offer the listed models only while the provider still publishes them.
		var out []Model
		for _, m := range p.fixed {
			if published[m.UpstreamID()+p.suffix] {
				out = append(out, m)
			}
		}
		return out, nil
	}
	var list struct {
		Data []Model `json:"data"`
	}
	if err := body.Decode(&list); err != nil {
		return nil, err
	}
	if len(list.Data) == 0 {
		return nil, empty
	}
	out := slices.DeleteFunc(list.Data, func(m Model) bool {
		return m.Free == nil || (m.Status != "" && m.Status != "available") || !nameOK(m.ID) ||
			strings.EqualFold(m.Classification, "standard") // uncensored or abliterated only
	})
	for i := range out {
		out[i].Provider = p.ID
	}
	return slices.Clip(out), nil
}

// Model IDs end up in logs and page text, so only plain ones are accepted.
func nameOK(id string) bool {
	if id == "" || len(id) > 100 {
		return false
	}
	for _, c := range id {
		if !(c == '-' || c == '.' || c == '_' || c == '/' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// CheckKey asks a provider whether a key is valid. It is free and runs no model.
func (c *Catalog) CheckKey(ctx context.Context, p *Provider, key string, proxy *url.URL) error {
	ctx, cancel := context.WithTimeout(withProxy(ctx, proxy), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+p.keyPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := c.client.Do(req)
	if err != nil {
		if proxy != nil { // most likely a mistyped proxy, which would go unnoticed
			return errors.New("could not check the key through the proxy: " + redactProxyErr(err, proxy))
		}
		return nil // cannot check now; a bad key will show up on first use
	}
	defer resp.Body.Close()
	if proxy != nil && req.URL.Scheme == "http" && resp.StatusCode == http.StatusProxyAuthRequired {
		return errors.New("the proxy rejected its username or password (407)")
	}
	if slices.Contains(p.rejected, resp.StatusCode) {
		return errors.New("the provider rejected this key")
	}
	return nil
}

// TestProxy checks whether proxy can reach a provider's public model list. It
// sends no API key or prompt.
func (c *Catalog) TestProxy(ctx context.Context, p *Provider, proxy *url.URL) (status int, ms int64, err error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(withProxy(ctx, proxy), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/models", nil)
	if err != nil {
		return 0, 0, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, time.Since(start).Milliseconds(), errors.New("proxy connection failed: " + redactProxyErr(err, proxy))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	ms = time.Since(start).Milliseconds()
	if resp.StatusCode == http.StatusProxyAuthRequired {
		return resp.StatusCode, ms, errors.New("the proxy rejected its username or password (407)")
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, ms, fmt.Errorf("the provider returned %s through the proxy", resp.Status)
	}
	return resp.StatusCode, ms, nil
}
