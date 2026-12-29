package httpserver

import (
	"context"

	"icloud-api/internal/domain"
	"icloud-api/internal/hmesync"
)

func safeAccountSessionInfo(ctx context.Context, raw any, accountID int64) (info hmesync.SessionInfo, ok bool) {
	service, hasMethod := raw.(interface {
		GetAccountSession(context.Context, int64) (hmesync.SessionInfo, error)
	})
	if !hasMethod || service == nil {
		return hmesync.SessionInfo{}, false
	}
	defer func() {
		if recover() != nil {
			info, ok = hmesync.SessionInfo{}, false
		}
	}()
	got, err := service.GetAccountSession(ctx, accountID)
	if err != nil {
		return hmesync.SessionInfo{}, false
	}
	return got, true
}

type webSessionExpiry struct {
	web, account bool
}

func expiredRecord(record domain.AppleWebSession) bool {
	return hmesync.SessionRejected(record.RefreshState) || !record.Authenticated && record.LastValidatedAt != nil
}
