package store

import (
	"context"
	"encoding/json"
	"errors"
	"icloud-api/internal/domain"
	"icloud-api/internal/mail"
	"log/slog"
	"strings"
	"time"
)

// Poll only accounts with active subscriptions. Establish a fresh baseline
// on startup and after UIDVALIDITY changes; never replay old inbox contents.
func (s *Store) RunLiveWebhooks(ctx context.Context, logger *slog.Logger) {
	cursors := map[int64][2]uint32{}
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		if err := s.pollLiveWebhooks(ctx, cursors); err != nil && ctx.Err() == nil {
			logger.Warn("iCloud Webhook 订阅检查未完成，稍后重试")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
func (s *Store) pollLiveWebhooks(ctx context.Context, cursors map[int64][2]uint32) error {
	rows, err := s.queryContext(ctx, `SELECT DISTINCT a.account_id,a.id FROM aliases a JOIN (
 SELECT client_id,alias_id FROM pool_project_aliases UNION
 SELECT client_id,alias_id FROM pool_leases WHERE state='used' OR (state='leased' AND expires_at>?)
 ) x ON x.alias_id=a.id JOIN pool_clients c ON c.id=x.client_id
 WHERE a.enabled AND c.enabled AND c.webhook_enabled AND c.webhook_url<>'' AND (c.expires_at=0 OR c.expires_at>?)`, timestamp(s.now()), timestamp(s.now()))
	if err != nil {
		return err
	}
	targets := map[int64]map[int64]bool{}
	for rows.Next() {
		var account, id int64
		if err := rows.Scan(&account, &id); err != nil {
			rows.Close()
			return err
		}
		if targets[account] == nil {
			targets[account] = map[int64]bool{}
		}
		targets[account][id] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for id := range cursors {
		if targets[id] == nil {
			delete(cursors, id)
		}
	}
	var failure error
	for account, ids := range targets {
		box, err := s.Live.Headers(ctx, account)
		if err != nil {
			failure = err
			continue
		}
		last := cursors[account]
		if last[0] == box.Validity && last[1] < box.Next {
			if err := s.queueLiveMessages(ctx, ids, box, last[1]); err != nil {
				failure = err
				continue
			}
		}
		cursors[account] = [2]uint32{box.Validity, box.Next}
	}
	return failure
}
func (s *Store) queueLiveMessages(ctx context.Context, ids map[int64]bool, box domain.LiveMailbox, first uint32) error {
	for _, header := range box.Messages {
		if !ids[header.AliasID] || header.UID < first {
			continue
		}
		messages, err := s.Live.Read(ctx, header.AliasID, 0, true)
		if err != nil {
			return err
		}
		for i, m := range messages.Messages {
			if m.UID != header.UID || m.UIDValidity != header.UIDValidity {
				continue
			}
			full, err := s.Live.Read(ctx, m.AliasID, i+1, false)
			if err != nil {
				return err
			}
			if i >= len(full.Messages) || m.Token != full.Messages[i].Token {
				return mail.ErrLiveChanged
			}
			if err := s.enqueueLiveMessage(ctx, full.Messages[i]); err != nil {
				return err
			}
			break
		}
	}
	return nil
}
func (s *Store) enqueueLiveMessage(ctx context.Context, m domain.LiveMessage) error {
	tx, err := s.webhookWriteTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	from, _ := json.Marshal(m.From)
	to, _ := json.Marshal(m.To)
	cc, _ := json.Marshal(m.CC)
	otp := mail.ExtractOTP(m.Subject, m.TextBody, m.HTMLBody)
	if err := s.enqueueAliasWebhookEventsTx(ctx, tx, m.AliasID, 0, domain.IsSixDigitOTP(otp), string(from), string(to), string(cc), m.Subject, s.now(), m.Token); err != nil {
		return err
	}
	return tx.Commit()
}

// Resolve the exact upstream identity before each send. A different message
// (including a newer OTP) must never be substituted on retry.
func (s *Store) ResolveLiveWebhook(ctx context.Context, src *PoolWebhookPayloadSource) error {
	d := src.Delivery
	if d.EventType == "webhook.test" || d.AliasID == 0 || d.MessageID != 0 {
		return nil
	}
	if s.Live == nil {
		return ErrNotFound
	}
	_, token, ok := strings.Cut(d.EventID, "_live_")
	if !ok || len(token) != 64 {
		return ErrNotFound
	}
	alias, err := s.GetAlias(ctx, d.AliasID)
	if err != nil {
		return err
	}
	box, err := s.Live.Read(ctx, d.AliasID, 0, false)
	if err != nil {
		return err
	}
	for i, m := range box.Messages {
		if m.Token != token {
			continue
		}
		src.Email = alias.Address
		if d.EventType == "otp.extracted" {
			full, err := s.Live.Read(ctx, d.AliasID, i+1, false)
			if err != nil {
				return err
			}
			if i >= len(full.Messages) || full.Messages[i].Token != token {
				return errors.New("mailbox changed")
			}
			msg := full.Messages[i]
			src.OTP = mail.ExtractOTP(msg.Subject, msg.TextBody, msg.HTMLBody)
		}
		return nil
	}
	return ErrNotFound
}
