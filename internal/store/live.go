package store

import (
	"context"
	"encoding/json"
	"icloud-api/internal/domain"
	"icloud-api/internal/mail"
	"strings"
	"time"
)

type LiveReader interface {
	Headers(context.Context, int64) (domain.LiveMailbox, error)
	Recent(context.Context, int64) (domain.LiveMailbox, error)
	Read(context.Context, int64, int, bool) (domain.LiveMailbox, error)
	ReadAfter(context.Context, int64, int, *time.Time) (domain.LiveMailbox, error)
	RefreshOTP(context.Context, int64, *time.Time) error
	Raw(context.Context, int64, uint32, uint32, string) ([]byte, error)
	Trash(context.Context, int64, uint32, uint32, string) error
}

func (s *Store) LiveEnabled() bool { return s.Live != nil }
func (s *Store) LiveRaw(ctx context.Context, m domain.ArchivedMailboxMessage) ([]byte, error) {
	if s.Live == nil || m.LiveToken == "" {
		return nil, ErrNotFound
	}
	return s.Live.Raw(ctx, m.AliasID, m.UIDValidity, m.MailboxUID, m.LiveToken)
}
func (s *Store) liveSnapshot(ctx context.Context, id int64) ([]domain.ArchivedMailboxMessage, map[uint32]bool, uint32, uint32, error) {
	box, err := s.Live.Read(ctx, id, 0, false)
	if err != nil {
		return nil, nil, 0, 0, err
	}
	rows := make([]domain.ArchivedMailboxMessage, 0, len(box.Messages))
	seen := make(map[uint32]bool)
	for i := len(box.Messages) - 1; i >= 0; i-- {
		m := box.Messages[i]
		state := domain.ArchiveContentAvailable
		if m.Oversized {
			state = domain.ArchiveContentOversized
		}
		rows = append(rows, domain.ArchivedMailboxMessage{AliasID: id, MailboxUID: m.UID, UIDValidity: m.UIDValidity, MessageID: m.MessageID, InternalDate: m.InternalDate, HeaderDate: m.HeaderDate, From: m.From, To: m.To, CC: m.CC, Subject: m.Subject, ContentBytes: m.Size, ContentState: state, LiveToken: m.Token})
		seen[m.UID] = m.Seen
	}
	return rows, seen, box.Validity, box.Next, nil
}
func (s *Store) liveOTPs(ctx context.Context, id int64, root string, f OTPQueryFilter, limit int) ([]domain.OTPRecord, error) {
	tag := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(f.Tag, "+")))
	var result []domain.OTPRecord
	for start := 0; start < 100; {
		box, err := s.Live.ReadAfter(ctx, id, min(100, start+5), f.After)
		if err != nil {
			return nil, err
		}
		end := min(len(box.Messages), start+5)
		for ; start < end; start++ {
			m := box.Messages[start]
			if f.After != nil && !m.InternalDate.After(*f.After) {
				continue
			}
			otp := mail.ExtractOTP(m.Subject, m.TextBody, m.HTMLBody)
			if !domain.IsSixDigitOTP(otp) {
				continue
			}
			from, _ := json.Marshal(m.From)
			to, _ := json.Marshal(m.To)
			cc, _ := json.Marshal(m.CC)
			if !messageMatchesOTPFilterGroups(root, string(from), string(to), string(cc), m.Subject, splitFilterTokens(f.ProjectSenderFilter), splitFilterTokens(f.ProjectSubjectFilter), splitFilterTokens(f.SenderFilter), splitFilterTokens(f.SubjectFilter), tag) {
				continue
			}
			result = append(result, domain.OTPRecord{OTP: otp, Time: m.InternalDate})
			if len(result) >= limit {
				return result, nil
			}
		}
		if end >= len(box.Messages) {
			break
		}
	}
	return result, nil
}
