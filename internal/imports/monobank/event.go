package monobank

import (
	"context"
	"encoding/json"
	"errors"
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
	var env imports.PullEvent
	if err := json.Unmarshal(payload, &env); err != nil {
		return model.IngestEvent{}, errors.New("invalid JSON")
	}
	account := imports.NormalizeExternalAccountID(env.ExternalAccountID)
	if account == "" {
		return model.IngestEvent{}, errors.New("externalAccountId is required")
	}
	var tx transaction
	if err := json.Unmarshal(env.Transaction, &tx); err != nil {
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

	amount := decimal.NewFromInt(tx.OperationAmount)
	amount = amount.Div(decimal.NewFromInt(100))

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
