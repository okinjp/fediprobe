package discover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/okinjp/fediprobe"
)

// sourceLimit caps one source response (a FediDB software list, a page of
// 100 Misskey instances).
const sourceLimit = 16 << 20

// errStop is a source answer that ends that source (429, 5xx, any non-2xx).
type errStop struct {
	url    string
	status int
	body   string // the start of the answer, for the report
}

func (e *errStop) Error() string {
	if e.body == "" {
		return fmt.Sprintf("%s: HTTP %d", e.url, e.status)
	}
	return fmt.Sprintf("%s: HTTP %d: %s", e.url, e.status, e.body)
}

func isNonPublic(err error) bool { return errors.Is(err, fediprobe.ErrNonPublic) }

// getJSON sends one request to a source and decodes its JSON answer.
func (d *run) getJSON(ctx context.Context, method, rawURL string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", d.cfg.UserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.sourceClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return &errStop{url: rawURL, status: resp.StatusCode, body: strings.Join(strings.Fields(string(b)), " ")}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, sourceLimit+1))
	if err != nil {
		return err
	}
	if len(b) > sourceLimit {
		return fmt.Errorf("%s: response over %d bytes", rawURL, sourceLimit)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s: %w", rawURL, err)
	}
	return nil
}

// sameHost: u is an absolute https (or the base's scheme) URL on base's host.
// URLs a source returns are used only when they stay on that source.
func sameHost(base, u string) bool {
	b, err1 := url.Parse(base)
	x, err2 := url.Parse(u)
	return err1 == nil && err2 == nil && x.Host != "" && strings.EqualFold(x.Host, b.Host) && x.Scheme == b.Scheme
}

// candidate is one host a source reports for a software name.
type candidate struct {
	Host     string
	Sources  []string // "fedidb", "misskey"
	LastSeen time.Time
	Version  string // as the source reported it
}

// --- FediDB -------------------------------------------------------------

type fedidbSoftware struct {
	Name          string `json:"name"`
	URL           string `json:"url"`         // https://fedidb.org/software/<slug>
	DetailsURL    string `json:"details_url"` // https://api.fedidb.org/v1/software/<slug>
	UserCount     int64  `json:"user_count"`
	InstanceCount int64  `json:"instance_count"`
}

func (s fedidbSoftware) slug() string {
	u := strings.TrimRight(s.URL, "/")
	if i := strings.LastIndex(u, "/"); i >= 0 {
		return u[i+1:]
	}
	return ""
}

// fedidbSoftwareList is GET /v1/software: every software in one array.
func (d *run) fedidbSoftwareList(ctx context.Context) ([]fedidbSoftware, error) {
	var l []fedidbSoftware
	err := d.getJSON(ctx, http.MethodGet, strings.TrimRight(d.cfg.FediDB, "/")+"/v1/software", nil, &l)
	return l, err
}

type fedidbServers struct {
	Data []struct {
		Domain   string `json:"domain"`
		Software struct {
			Version string `json:"version"`
		} `json:"software"`
		LastSeenAt string `json:"last_seen_at"`
	} `json:"data"`
	Links struct {
		Next string `json:"next"`
	} `json:"links"`
}

// fedidbServerPages is how many pages of one software's servers are read
// at most (largest first; 3 hosts from different domains are wanted), and
// fedidbServerLimit the page size (FediDB's maximum is 20).
const (
	fedidbServerPages = 3
	fedidbServerLimit = 20
)

// fedidbCandidates reads the servers of one software from its details_url
// (+ "/servers"), following links.next on the same host. notHosts counts
// the listed domains that are not usable host names, so the report can
// count them as excluded the same way the Misskey side does.
func (d *run) fedidbCandidates(ctx context.Context, s fedidbSoftware) (out []candidate, notHosts int, err error) {
	if !sameHost(d.cfg.FediDB, s.DetailsURL) {
		return nil, 0, fmt.Errorf("fedidb: details_url %q is not on %s", s.DetailsURL, d.cfg.FediDB)
	}
	next := fmt.Sprintf("%s/servers?limit=%d", strings.TrimRight(s.DetailsURL, "/"), fedidbServerLimit)
	for page := 0; page < fedidbServerPages && next != ""; page++ {
		var r fedidbServers
		d.report.Sources.FediDB.Requests++
		if err := d.getJSON(ctx, http.MethodGet, next, nil, &r); err != nil {
			return out, notHosts, err
		}
		for _, x := range r.Data {
			h, err := fediprobe.NormalizeHost(x.Domain)
			if err != nil || h != strings.ToLower(x.Domain) {
				notHosts++
				continue
			}
			t, _ := time.Parse(time.RFC3339Nano, x.LastSeenAt)
			out = append(out, candidate{Host: h, Sources: []string{"fedidb"}, LastSeen: t, Version: x.Software.Version})
		}
		next = r.Links.Next
		if next != "" && !sameHost(d.cfg.FediDB, next) {
			next = ""
		}
		if d.eligibleDomains(out) >= d.cfg.PerName {
			break
		}
	}
	return out, notHosts, nil
}

// --- Misskey federation/instances ---------------------------------------

type misskeyInstance struct {
	Host                    string  `json:"host"`
	SoftwareName            *string `json:"softwareName"`
	SoftwareVersion         *string `json:"softwareVersion"`
	IsNotResponding         bool    `json:"isNotResponding"`
	IsSuspended             bool    `json:"isSuspended"`
	SuspensionState         string  `json:"suspensionState"`
	IsBlocked               bool    `json:"isBlocked"`
	LastCommunicatedAt      string  `json:"lastCommunicatedAt"`
	LatestRequestReceivedAt string  `json:"latestRequestReceivedAt"`
	InfoUpdatedAt           string  `json:"infoUpdatedAt"`
}

// misskeyPage is the page size (the API's maximum).
const misskeyPage = 100

// misskeyInstances pages through POST /api/federation/instances (no
// credential) in first-retrieved order, so instances added meanwhile land
// at the end. pages 0 reads all.
func (d *run) misskeyInstances(ctx context.Context) ([]misskeyInstance, error) {
	u := strings.TrimRight(d.cfg.Misskey, "/") + "/api/federation/instances"
	var all []misskeyInstance
	for page := 0; d.cfg.MisskeyPages == 0 || page < d.cfg.MisskeyPages; page++ {
		var l []misskeyInstance
		body := map[string]any{"limit": misskeyPage, "offset": page * misskeyPage, "sort": "-firstRetrievedAt"}
		d.report.Sources.Misskey.Pages++
		if err := d.getJSON(ctx, http.MethodPost, u, body, &l); err != nil {
			return all, err
		}
		all = append(all, l...)
		if len(l) < misskeyPage {
			return all, nil
		}
	}
	d.report.Sources.Misskey.Partial = true
	return all, nil
}

// usable: not suspended or blocked by the Misskey server.
func (m misskeyInstance) usable() bool {
	return !m.IsSuspended && !m.IsBlocked && (m.SuspensionState == "" || m.SuspensionState == "none")
}

// lastSeen is the latest of the communication times the API gives.
func (m misskeyInstance) lastSeen() time.Time {
	var t time.Time
	for _, s := range []string{m.LastCommunicatedAt, m.LatestRequestReceivedAt, m.InfoUpdatedAt} {
		if x, err := time.Parse(time.RFC3339Nano, s); err == nil && x.After(t) {
			t = x
		}
	}
	return t
}
