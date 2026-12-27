package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	mcpadapter "github.com/stefano478/AEGIS/gateway/internal/adapter/mcp"
	"github.com/stefano478/AEGIS/gateway/internal/domain"
	"github.com/stefano478/AEGIS/gateway/internal/mediation"
)

type mediationBridge struct {
	svc *mediation.Service
}

var (
	_ mcpadapter.ToolService         = (*mediationBridge)(nil)
	_ mcpadapter.CallOutcomeRecorder = (*mediationBridge)(nil)
)

func (b *mediationBridge) ListApprovedTools(ctx context.Context, _ mcpadapter.RequestMeta) ([]domain.Tool, error) {
	return b.svc.DiscoverTools(ctx)
}

func (b *mediationBridge) AuthorizeCall(ctx context.Context, meta mcpadapter.RequestMeta, name string) (domain.Tool, error) {
	return b.authorizeCall(ctx, meta, name, nil)
}

func (b *mediationBridge) authorizeCall(ctx context.Context, meta mcpadapter.RequestMeta, name string, check func() error) (domain.Tool, error) {
	tool, err := b.svc.AuthorizeCallWithDetectorCheck(ctx, toMediationMeta(meta), name, check)
	if err != nil {
		// Traduce il sentinel error del core in quello atteso da mcpadapter.Server.
		if errors.Is(err, mediation.ErrToolBlocked) {
			return domain.Tool{}, fmt.Errorf("%w: %w", mcpadapter.ErrToolBlocked, err)
		}
		return domain.Tool{}, err
	}
	return tool, nil
}

func (b *mediationBridge) RecordCallOutcome(ctx context.Context, meta mcpadapter.RequestMeta, tool domain.Tool, reason string, dur time.Duration, err error) {
	fp, _ := tool.Fingerprint()
	b.svc.RecordCallOutcome(ctx, toMediationMeta(meta), tool, fp, reason, dur, err)
}

func toMediationMeta(m mcpadapter.RequestMeta) mediation.CallMeta {
	return mediation.CallMeta{
		RequestID:       m.RequestID,
		ProtocolVersion: m.ProtocolVersion,
		ClientName:      m.ClientName,
		ClientVersion:   m.ClientVersion,
		ArgsSHA256:      m.ArgsSHA256,
		ArgsBytes:       m.ArgsBytes,
	}
}
