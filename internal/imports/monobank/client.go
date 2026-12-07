package monobank

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/econumo/econumo/internal/imports"
	"github.com/econumo/econumo/internal/model"
	"github.com/shopspring/decimal"
)

type Options struct {
	AllowHTTP bool
	// AllowPrivateHosts lifts the SSRF guard below. Off in production: a
	// self-hosted bridge on a LAN needs it on.
	AllowPrivateHosts bool
	Client            *http.Client
}

type accounts struct {
	Errors   []json.RawMessage `json:"errors"`
	Accounts []struct {
		ID           string   `json:"id"`
		IBAN         string   `json:"iban"`
		MaskedPan    []string `json:"maskedPan"`
		Type         string   `json:"type"`
		CurrencyCode int      `json:"currencyCode"`
		Balance      int64    `json:"balance"`
	} `json:"accounts"`
}

type transaction struct {
	Errors []json.RawMessage `json:"errors"`
	// Documentation: https://api.monobank.ua/docs/index.html#tag/Kliyentski-personalni-dani/paths/~1personal~1statement~1{account}~1{from}~1{to}/get
	ID              string `json:"id"`
	Time            int64  `json:"time"`
	Description     string `json:"description"`
	Amount          int    `json:"amount"`
	OperationAmount int64  `json:"operationAmount"`
	CommissionRate  int    `json:"commissionRate"`
	CurrencyCode    int    `json:"currencyCode"`
	CashbackAmount  int    `json:"cashbackAmount"`
	Balance         int    `json:"balance"`
	Comment         string `json:"comment"`
	CounterIban     string `json:"counterIban"`
	CounterName     string `json:"counterName"`
}

type Client struct {
	http      *http.Client
	allowHTTP bool
}

const maxBody = 16 << 20

func New(opts Options) *Client {
	c := opts.Client
	if c == nil {
		c = &http.Client{
			Timeout: 60 * time.Second,
			// A redirect could send the Basic credentials to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &Client{http: c, allowHTTP: opts.AllowHTTP}
}

func (c *Client) fetchUrl(ctx context.Context, endpointUrl string, apiKey string) (*http.Response, error) {
	endpoint, err := url.Parse(endpointUrl)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, imports.ErrCredentialInvalid
	}

	req.Header.Set("X-Token", apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		// never wrap err: url.Error carries the full URL, credentials included
		return nil, imports.ErrProviderUnavailable
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		slog.Error("Monobank API error", "status_code", resp.StatusCode)
		// The bridge answers these once the access URL is revoked or its
		// credentials stop matching: retrying never recovers, the user has to
		// reconnect, so this must not read as a transient outage.
		drain(resp.Body)
		return nil, imports.ErrCredentialInvalid
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		slog.Error("Monobank API error", "status_code", resp.StatusCode)
		drain(resp.Body)
		return nil, fmt.Errorf("%w: status %d", imports.ErrProviderUnavailable, resp.StatusCode)
	}
	return resp, nil
}

// Call endpoint https://api.monobank.ua/personal/client-info and parse JSON output
// Documentation https://api.monobank.ua/docs/index.html#tag/Kliyentski-personalni-dani/paths/~1personal~1client-info/get
func (c *Client) fetchAccounts(ctx context.Context, apiKey string) (*imports.FetchResult, error) {
	resp, err := c.fetchUrl(ctx, "https://api.monobank.ua/personal/client-info", apiKey) // TODO move to a constant
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var doc accounts
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&doc); err != nil {
		slog.Error("Monobank API accounts JSON parsing error", slog.String("err", err.Error()))
		return nil, imports.ErrProviderUnavailable
	}
	slog.Info("Parsed Monobank API accounts response", "accounts_count", len(doc.Accounts))
	out := &imports.FetchResult{Accounts: []model.ExternalAccount{}, Transactions: []model.ExternalTransaction{}, Warnings: []string{}}
	for _, a := range doc.Accounts {
		balanceDecimal := decimal.NewFromInt(a.Balance)
		balanceDecimal = balanceDecimal.Div(decimal.NewFromInt(100))

		var fullName string = a.Type
		if a.MaskedPan != nil && len(a.MaskedPan) > 0 {
			// Append PANs if available
			fullName = fullName + " (" + (strings.Join(a.MaskedPan, ", ")) + ")"
		}

		// Get 3 letter currency code from 3 digits
		currency, ok := ISO4217[a.CurrencyCode]
		if !ok {
			currency = fmt.Sprint(a.CurrencyCode)
		}

		out.Accounts = append(out.Accounts, model.ExternalAccount{ID: a.ID,
			Name:     fullName,
			Currency: currency,
			Balance:  balanceDecimal.String(),
			OrgName:  "Monobank"})
	}
	return out, nil
}

// Call endpoint https: //api.monobank.ua/personal/statement/{account}/{from}/{to} and parse JSON output
// Documentation https://api.monobank.ua/docs/index.html#tag/Kliyentski-personalni-dani/paths/~1personal~1statement~1{account}~1{from}~1{to}/get
func (c *Client) fetchTransactions(ctx context.Context, apiKey string, accountIds []string, date time.Time, endDate time.Time) (*imports.FetchResult, error) {
	fromSeconds := date.Unix()
	toSeconds := endDate.Unix()
	out := &imports.FetchResult{Accounts: []model.ExternalAccount{}, Transactions: []model.ExternalTransaction{}, Warnings: []string{}}

	for _, accId := range accountIds {
		// TODO move URL to a constant
		endpointUrl := fmt.Sprintf("https://api.monobank.ua/personal/statement/%s/%d/%d", accId, fromSeconds, toSeconds)
		resp, err := c.fetchUrl(ctx, endpointUrl, apiKey)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var transactions []transaction
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&transactions); err != nil {
			slog.Error("Monobank API transactions JSON parsing error", slog.String("err", err.Error()))
			return nil, imports.ErrProviderUnavailable
		}
		slog.Info("Parsed Monobank API transactions response", "transactions_count", len(transactions))
		for _, t := range transactions {
			amount := decimal.NewFromInt(t.OperationAmount)
			amount = amount.Div(decimal.NewFromInt(100))
			raw, _ := json.Marshal(t)

			out.Transactions = append(out.Transactions, model.ExternalTransaction{
				ExternalAccountID: accId,
				ID:                t.ID,
				Amount:            amount.String(),
				Posted:            t.Time,
				Payee:             t.CounterName,
				Description:       t.Description,
				Raw:               raw,
			})
		}
	}
	return out, nil
}

// drain keeps the connection reusable: an unread body forces a new one.
func drain(body io.Reader) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4<<10))
}

func (c *Client) ListAccounts(ctx context.Context, cred imports.Credential) ([]model.ExternalAccount, error) {
	slog.Info("Start list of Monobank accounts")
	res, err := c.fetchAccounts(ctx, cred.AccessURL)
	if err != nil {
		return nil, err
	}
	return res.Accounts, nil
}

func (c *Client) FetchTransactions(ctx context.Context, cred imports.Credential, req imports.FetchRequest) (*imports.FetchResult, error) {
	slog.Info("Start fetch of Monobank transactions.", "accounts_count", len(req.ExternalAccountIds))
	resAccounts, err := c.fetchAccounts(ctx, cred.AccessURL)
	if err != nil {
		return nil, err
	}

	resTransactions, err := c.fetchTransactions(ctx, cred.AccessURL, req.ExternalAccountIds, req.StartDate, req.EndDate)
	if err != nil {
		return nil, err
	}

	// Copy accounts data to resTransactions as required by imports.Service.Sync()
	resTransactions.Accounts = resAccounts.Accounts
	return resTransactions, nil
}
