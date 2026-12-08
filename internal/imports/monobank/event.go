package monobank

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/econumo/econumo/internal/imports"
	"github.com/econumo/econumo/internal/model"
	"github.com/econumo/econumo/internal/shared/reqctx"
	"github.com/shopspring/decimal"
)

type Parser struct{}

func (Parser) ParseEvent(ctx context.Context, ev *model.ImportEvent) (model.IngestEvent, error) {
	return Parse([]byte(ev.Payload), reqctx.Location(ctx))
}

func Parse(payload []byte, loc *time.Location) (model.IngestEvent, error) {
	var event imports.PullEvent
	if err := json.Unmarshal(payload, &event); err != nil {
		return model.IngestEvent{}, errors.New("invalid JSON")
	}
	account := imports.NormalizeExternalAccountID(event.ExternalAccountID)
	if account == "" {
		return model.IngestEvent{}, errors.New("externalAccountId is required")
	}
	var tx transaction
	if err := json.Unmarshal(event.Transaction, &tx); err != nil {
		slog.Error("Error parsing Monobank transaction JSON")
		return model.IngestEvent{}, errors.New("invalid transaction")
	}
	id := strings.TrimSpace(tx.ID)
	if id == "" {
		return model.IngestEvent{}, errors.New("id is required")
	}
	if tx.Time <= 0 {
		return model.IngestEvent{}, errors.New("posted is required")
	}

	amount := decimal.NewFromInt(tx.Amount)
	amount = amount.Div(decimal.NewFromInt(100))
	if tx.Amount != tx.OperationAmount {
		// This could mean that transaction currency doesn't match account currency.
		// Let's add OperationAmount and currency to the description.
		operationCurrency, ok := ISO4217[tx.CurrencyCode]
		if !ok {
			operationCurrency = fmt.Sprint(tx.CurrencyCode)
		}
		tx.Description = fmt.Sprintf("%s (%d %s)",
			tx.Description,
			tx.OperationAmount,
			operationCurrency,
		)
	}

	typ := model.TransactionTypeIncome
	if amount.IsNegative() {
		typ = model.TransactionTypeExpense
		amount = amount.Abs()
	}
	payee := strings.TrimSpace(tx.CounterName)
	description := strings.TrimSpace(tx.Description)
	if payee == "" {
		payee = description
	}
	if runes := []rune(payee); len(runes) > 255 {
		payee = string(runes[:255])
	}
	return model.IngestEvent{
		ExternalAccountID: account, ExternalTransactionID: id, Type: typ, Amount: amount.String(),
		PostedAt: time.Unix(tx.Time, 0).In(loc), Payee: payee, Description: description,
	}, nil
}
