package mail

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	imap "github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"icloud-api/internal/domain"
)

// LiveReadTimeout covers a cold IMAP connection, native authentication and
// mailbox access. A foreground warm-up needs the same budget as a live read.
const LiveReadTimeout = 45 * time.Second

const liveTrashTimeout = 15 * time.Second

var ErrLiveUnavailable = errors.New("iCloud IMAP unavailable")
var ErrLiveChanged = errors.New("iCloud mailbox changed, refresh required")

type LiveRepository interface {
	GetAccount(context.Context, int64) (domain.Account, error)
	GetAlias(context.Context, int64) (domain.Alias, error)
	ListEnabledAliasesByAccount(context.Context, int64) ([]domain.Alias, error)
}
type Live struct {
	acquire func(context.Context, int64, string, string, string, string, fetchSettings) (*imapclient.Client, bool, func(bool), error)
	repo    LiveRepository
	fetcher *Fetcher
	decrypt func(int64, string) (string, error)
	slot    func(context.Context, int64, func() error) error
	cache   liveCache
}

func NewLive(ctx context.Context, r LiveRepository, f *Fetcher, decrypt func(int64, string) (string, error), slot func(context.Context, int64, func() error) error, limit int) *Live {
	l := &Live{acquire: acquireArchiveConnection, repo: r, fetcher: f, decrypt: decrypt, slot: slot}
	l.cache.limit = limit
	go l.cache.sweep(ctx)
	return l
}
func (l *Live) Invalidate(ctx context.Context, id int64) error {
	return l.slot(ctx, id, func() error { l.cache.invalidate(id); return nil })
}

type liveOTPKey struct{}

// WithLiveOTP selects the same header view for demand sync and code lookup.
// Other consumers require mutable IMAP flags and use their own list.
func WithLiveOTP(ctx context.Context) context.Context {
	return context.WithValue(ctx, liveOTPKey{}, true)
}

func (l *Live) Warm(ctx context.Context, id int64) error {
	if otp, _ := ctx.Value(liveOTPKey{}).(bool); otp {
		_, err := l.ReadAfter(ctx, id, 0, nil)
		return err
	}
	_, err := l.Read(ctx, id, 0, false)
	return err
}

type liveRequest struct {
	account       int64
	limit         int
	after         *time.Time
	otp           bool
	recheck       bool
	force         bool
	validity, uid uint32
	token         string
	raw           []byte
}

func (l *Live) Headers(ctx context.Context, account int64) (domain.LiveMailbox, error) {
	if account < 1 {
		return domain.LiveMailbox{}, ErrLiveChanged
	}
	return l.run(ctx, 0, &liveRequest{account: account})
}
func (l *Live) Recent(ctx context.Context, account int64) (domain.LiveMailbox, error) {
	if account < 1 {
		return domain.LiveMailbox{}, ErrLiveChanged
	}
	return l.run(ctx, 0, &liveRequest{account: account, limit: 50})
}
func (l *Live) Read(ctx context.Context, id int64, limit int, force bool) (domain.LiveMailbox, error) {
	return l.run(ctx, id, &liveRequest{limit: limit, force: force})
}

// ReadAfter limits body downloads to eligible messages. The shared header
// cache stays complete for history, other filters and raw message access.
func (l *Live) ReadAfter(ctx context.Context, id int64, limit int, after *time.Time) (domain.LiveMailbox, error) {
	return l.run(ctx, id, &liveRequest{limit: limit, after: after, otp: true})
}

// RefreshOTP searches unconditionally without evicting the previous generation.
// EXISTS/EXPUNGE and disconnects still invalidate immediately.
func (l *Live) RefreshOTP(ctx context.Context, id int64, after *time.Time) error {
	_, err := l.run(ctx, id, &liveRequest{limit: 5, after: after, otp: true, recheck: true})
	return err
}

func (r *liveRequest) listScope(k liveKey) liveKey {
	if r.otp {
		// Alias IDs are positive. Separate OTP lists from the mutable flag
		// view without changing body keys or mailbox tokens.
		k.alias = -k.alias
	}
	return k
}

func (r *liveRequest) filter(box *domain.LiveMailbox) {
	if r.after != nil {
		box.Messages = slices.DeleteFunc(box.Messages, func(m domain.LiveMessage) bool {
			return !m.InternalDate.After(*r.after)
		})
	}
}

func (l *Live) Raw(ctx context.Context, id int64, validity, uid uint32, token string) ([]byte, error) {
	if uid == 0 || validity == 0 || token == "" {
		return nil, ErrLiveChanged
	}
	r := &liveRequest{validity: validity, uid: uid, token: token}
	_, err := l.run(ctx, id, r)
	return r.raw, err
}
func (l *Live) Trash(ctx context.Context, id int64, validity, uid uint32, token string) error {
	if validity == 0 || uid == 0 || token == "" {
		return ErrLiveChanged
	}
	// Bound queueing and cold TLS retries for this interactive action only.
	ctx, cancel := context.WithTimeout(ctx, liveTrashTimeout)
	defer cancel()
	_, err := l.run(ctx, id, &liveRequest{validity: validity, uid: uid, token: token, force: true})
	return err
}
func liveScope(a domain.Account, b domain.Alias) liveKey {
	return liveKey{account: a.ID, alias: b.ID, revision: sha256.Sum256([]byte(fmt.Sprintf("%q/%q/%q/%q/%q/%d/%d/%d/%d/%d", a.Email, a.IMAPUsername, a.IMAPHost, a.ReceiveMode, b.Address, a.MailboxConfigVersion, a.MailTransportVersion, a.UpdatedAt.UnixNano(), b.UpdatedAt.UnixNano(), b.CredentialVersion)))}
}
func liveToken(k liveKey, v, u uint32) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%v/%d/%d", k, v, u))))
}
func liveDirect(a domain.Account) bool {
	mode := domain.NormalizeReceiveMode(a.ReceiveMode)
	return a.Enabled && a.ReceiverID == nil && domain.NormalizeMailboxType(a.MailboxType) == domain.MailboxTypeICloud && (mode == domain.ReceiveModeIMAP || mode == domain.ReceiveModeNative) && !domain.UsesForwardedICloudIMAP(a)
}
func (l *Live) run(ctx context.Context, id int64, r *liveRequest) (out domain.LiveMailbox, err error) {
	ctx, cancel := context.WithTimeout(ctx, LiveReadTimeout)
	defer cancel()
	load := func() (domain.Alias, error) {
		if r.account != 0 {
			return domain.Alias{AccountID: r.account, Enabled: true}, nil
		}
		return l.repo.GetAlias(ctx, id)
	}
	initial, err := load()
	if err != nil {
		return out, err
	}
	// A cached, read-only alias snapshot needs no IMAP slot. Check ownership
	// and the current account revision before reading, then recheck the list
	// generation so an arrival during decoding forces a serialized refresh.
	if id > 0 && initial.Enabled && !r.recheck && !r.force && r.uid == 0 && l.cache.watching(initial.AccountID) {
		a, e := l.repo.GetAccount(ctx, initial.AccountID)
		if e != nil {
			return out, e
		}
		if a.ID == initial.AccountID && liveDirect(a) {
			k := liveScope(a, initial)
			list := l.cache.listKey(r.listScope(k))
			var cached domain.LiveMailbox
			if list.uid != 0 && l.cache.get(list, &cached) {
				r.filter(&cached)
				if l.cachedBodies(k, &cached, r.limit) &&
					l.cache.currentList(list) && ctx.Err() == nil {
					return cached, nil
				}
			}
		}
	}
	timing := &liveTiming{start: time.Now(), ms: make(map[string]int64)}
	var cause error
	defer func() {
		if cause == nil {
			cause = err
		}
		timing.finish(initial.AccountID, id, cause)
	}()
	timing.enter("queue")
	err = l.slot(ctx, initial.AccountID, func() error {
		timing.enter("lookup")
		b, e := load()
		if e != nil {
			return e
		}
		if !b.Enabled || initial.AccountID != b.AccountID || initial.Address != b.Address {
			return ErrLiveChanged
		}
		a, e := l.repo.GetAccount(ctx, b.AccountID)
		if e != nil {
			return e
		}
		if !liveDirect(a) {
			return domain.ErrReceiveModeUnconfigured
		}
		k := liveScope(a, b)
		if r.uid != 0 && r.token != liveToken(k, r.validity, r.uid) {
			return ErrLiveChanged
		}
		if r.force && r.uid == 0 {
			l.cache.invalidate(a.ID)
		}
		listKey := l.cache.listKey(r.listScope(k))
		hit := !r.recheck && r.uid == 0 && l.cache.get(listKey, &out)
		r.filter(&out)
		if hit && l.cachedBodies(k, &out, r.limit) {
			return nil
		}
		known, e := l.repo.ListEnabledAliasesByAccount(ctx, a.ID)
		if e != nil {
			return e
		}
		aliases, e := prepareAliases(a, known, l.fetcher.MaxAliases)
		if e != nil || id != 0 && !slices.Contains(aliases[domain.NormalizeEmail(b.Address)], id) {
			return ErrLiveChanged
		}
		password := ""
		if domain.NormalizeReceiveMode(a.ReceiveMode) != domain.ReceiveModeNative {
			password, e = l.decrypt(a.ID, a.PasswordCiphertext)
			if e != nil {
				return ErrLiveUnavailable
			}
		}
		timing.enter("settings")
		a, s, e := l.fetcher.resolveIMAPSettings(ctx, a, password, l.fetcher.settings())
		if e != nil {
			cause = e
			return ErrLiveUnavailable
		}
		host, address, user, e := accountEndpoint(a)
		if e != nil || !domain.IsDirectICloudIMAPHost(host) {
			return ErrLiveUnavailable
		}
		s.liveTiming = timing
		timing.enter("acquire")
		client, reused, release, e := l.acquire(ctx, a.ID, address, host, user, password, s)
		timing.reused = reused
		if e != nil {
			cause = e
			return ErrLiveUnavailable
		}
		write := r.uid != 0 && r.force
		reuse := false
		defer func() { release(reuse) }()
		timing.enter("select")
		box, e := client.Select("INBOX", &imap.SelectOptions{ReadOnly: !write}).Wait()
		if e != nil || box == nil || box.UIDValidity == 0 || box.UIDNext == 0 {
			cause = e
			return ErrLiveUnavailable
		}
		timing.enter("message")
		s.targetAliasID = id
		if r.uid != 0 {
			if r.validity != box.UIDValidity || r.uid >= uint32(box.UIDNext) {
				return ErrLiveChanged
			}
			if write {
				s.allowWeakRecipientHeaders = false
				s.targetAliasID = 0
			}
			found, e := fetchArchiveCandidateHeaders(client, []uint32{r.uid}, aliases, a, s)
			if write && isLiveTimeout(e) {
				cause = e
				return ErrLiveUnavailable
			}
			if e != nil || len(found) != 1 || found[0].uid != r.uid || !slices.Equal(found[0].aliasIDs, []int64{id}) {
				return ErrLiveChanged
			}
			if write {
				if found[0].upstreamDeleted {
					l.cache.invalidate(a.ID)
					reuse = true
					return ErrLiveChanged
				}
				trash, e := liveTrashTarget(client, box, found[0].flagsKnown, timing)
				if e != nil {
					reuse = errors.Is(e, ErrTrashUnsupported) || errors.Is(e, ErrTrashFolder)
					return e
				}
				timing.enter("trash_recheck")
				current, e := l.repo.GetAlias(ctx, id)
				if e != nil || !current.Enabled || current.AccountID != a.ID {
					return ErrLiveChanged
				}
				original, e := l.repo.GetAccount(ctx, current.AccountID)
				if e != nil || !liveDirect(original) || liveScope(original, current) != k {
					return ErrLiveChanged
				}
				// Don't start a write at the end of a slow cold connection.
				if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 3*time.Second {
					reuse = true
					return context.DeadlineExceeded
				}
				defer l.cache.invalidate(a.ID)
				e = moveLiveTrash(ctx, client, r.uid, trash, timing)
				reuse = e == nil
				return e
			}
			r.raw, e = liveRaw(client, r.uid, found[0].rawSize, s.maxMessageBytes)
			reuse = e == nil
			return e
		}
		if !hit || out.Validity != box.UIDValidity || out.Next != uint32(box.UIDNext) {
			timing.enter("search")
			out, e = l.liveList(client, box, k, b.Address, host, aliases, a, s, r.otp)
			if e != nil {
				cause = e
				return ErrLiveUnavailable
			}
			ttl := 15 * time.Second
			if len(out.Messages) == 0 {
				ttl = 5 * time.Second
			}
			if listKey.uid != 0 && id != 0 {
				ttl = watchedListTTL
			}
			l.cache.put(listKey, out, ttl)
			r.filter(&out)
		}
		timing.enter("bodies")
		if e = l.fetchBodies(client, k, &out, r.limit, s); e != nil {
			l.cache.invalidate(a.ID)
			return e
		}
		reuse = true
		return nil
	})
	if err != nil {
		if r.uid != 0 && r.force && !errors.Is(err, ErrTrashUnconfirmed) &&
			(errors.Is(ctx.Err(), context.DeadlineExceeded) || isLiveTimeout(cause)) {
			return domain.LiveMailbox{}, context.DeadlineExceeded
		}
		return domain.LiveMailbox{}, err
	}
	return out, nil
}
func (l *Live) cachedBodies(k liveKey, out *domain.LiveMailbox, limit int) bool {
	k.validity = out.Validity
	for i := range min(len(out.Messages), limit) {
		m := &out.Messages[i]
		k.uid = m.UID
		if !m.Oversized && !l.cache.get(k, &m.LatestMessage) {
			return false
		}
	}
	return true
}
func (l *Live) liveList(c *imapclient.Client, box *imap.SelectData, k liveKey, address, host string, aliases map[string][]int64, a domain.Account, s fetchSettings, otp bool) (domain.LiveMailbox, error) {
	out := domain.LiveMailbox{Validity: box.UIDValidity, Next: uint32(box.UIDNext)}
	if box.NumMessages == 0 || box.UIDNext <= 1 {
		return out, nil
	}
	var criteria imap.SearchCriteria
	capRows := 100
	if k.alias == 0 {
		capRows = 50
	} else {
		criteria = aliasRecipientSearch(address, host)
	}
	criteria.UID = []imap.UIDSet{{{Start: 1, Stop: box.UIDNext - 1}}}
	criteria.Not = []imap.SearchCriteria{{Flag: []imap.Flag{imap.FlagDeleted}}}
	data, err := c.UIDSearch(&criteria, nil).Wait()
	if err != nil {
		return out, err
	}
	uids, err := validateArchiveUIDSearch(data.AllUIDs(), 0, out.Next-1)
	if err != nil {
		return out, err
	}
	if len(uids) == 0 {
		return out, nil
	}
	out.Capped = len(uids) > capRows
	uids = uids[max(0, len(uids)-capRows):]
	// Only the fresh SEARCH decides membership. A nonzero UIDVALIDITY and
	// zero UID identify immutable headers, never a body or a result list.
	index := k
	index.validity = out.Validity
	var previous map[uint32]domain.LiveMessage
	if otp {
		index.revision = sha256.Sum256([]byte(fmt.Sprintf("%x/%v/%t", k.revision, aliases, s.allowWeakRecipientHeaders)))
		l.cache.get(index, &previous)
	}
	headers := make(map[uint32]domain.LiveMessage, len(uids))
	var missing []uint32
	for _, uid := range uids {
		if m, ok := previous[uid]; ok {
			headers[uid] = m
		} else {
			// A recipient SEARCH is broader than verified delivery. Cache
			// exclusions too, scoped to the identical set of aliases. The
			// marker is published only after a complete successful FETCH.
			headers[uid] = domain.LiveMessage{}
			missing = append(missing, uid)
		}
	}
	var candidates []archiveCandidate
	if len(missing) > 0 {
		s.liveTiming.enter("headers")
		candidates, err = fetchArchiveCandidateHeaders(c, missing, aliases, a, s)
		if err != nil {
			return out, err
		}
	}
	for _, item := range candidates {
		if len(item.aliasIDs) == 0 {
			continue
		}
		p := item.parsed
		m := domain.LatestMessage{AliasID: item.aliasIDs[0], UIDValidity: out.Validity, UID: item.uid, MessageID: p.messageID, InternalDate: item.internalDate, HeaderDate: p.headerDate, From: p.from, To: p.to, CC: p.cc, Subject: p.subject, SyncedAt: time.Now().UTC()}
		headers[item.uid] = domain.LiveMessage{LatestMessage: m, Size: item.rawSize, Seen: item.upstreamSeen, Oversized: messageExceedsArchiveLimit(item.rawSize, s.maxMessageBytes), Token: liveToken(k, out.Validity, item.uid)}
	}
	if otp {
		l.cache.put(index, headers, 5*time.Minute)
	}
	for _, uid := range slices.Backward(uids) {
		if m, ok := headers[uid]; ok && m.UID == uid {
			out.Messages = append(out.Messages, m)
		}
	}
	return out, nil
}
func liveRaw(c *imapclient.Client, uid uint32, size int64, limit int) ([]byte, error) {
	if size <= 0 || messageExceedsArchiveLimit(size, limit) {
		return nil, ErrLiveUnavailable
	}
	cmd := c.Fetch(imap.UIDSetNum(imap.UID(uid)), &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{{Peek: true}}})
	defer cmd.Close()
	var raw []byte
	var got uint32
	msg := cmd.Next()
	if msg == nil {
		return nil, ErrLiveChanged
	}
	for part := msg.Next(); part != nil; part = msg.Next() {
		switch v := part.(type) {
		case imapclient.FetchItemDataUID:
			got = uint32(v.UID)
		case imapclient.FetchItemDataBodySection:
			if v.Literal == nil || v.Literal.Size() != size {
				return nil, ErrLiveUnavailable
			}
			var err error
			raw, err = io.ReadAll(io.LimitReader(v.Literal, size+1))
			if err != nil {
				return nil, ErrLiveUnavailable
			}
		}
	}
	if cmd.Next() != nil || cmd.Close() != nil || got != uid || int64(len(raw)) != size {
		return nil, ErrLiveUnavailable
	}
	return raw, nil
}

// Batch missing UIDs, parsing each literal as it arrives. Neither raw MIME
// nor attachment bytes enter the cache or the archive staging directory.
func (l *Live) fetchBodies(c *imapclient.Client, k liveKey, box *domain.LiveMailbox, limit int, s fetchSettings) error {
	k.validity = box.Validity
	var set imap.UIDSet
	pending := map[uint32]*domain.LiveMessage{}
	for i := range min(limit, len(box.Messages)) {
		m := &box.Messages[i]
		k.uid = m.UID
		if m.Oversized || l.cache.get(k, &m.LatestMessage) {
			continue
		}
		pending[m.UID] = m
		set.AddNum(imap.UID(m.UID))
	}
	if len(pending) == 0 {
		return nil
	}
	cmd := c.Fetch(set, &imap.FetchOptions{UID: true, BodySection: []*imap.FetchItemBodySection{{Peek: true}}})
	defer cmd.Close()
	for msg := cmd.Next(); msg != nil; msg = cmd.Next() {
		var uid uint32
		var content domain.ArchivedMessage
		var size int64
		for part := msg.Next(); part != nil; part = msg.Next() {
			switch v := part.(type) {
			case imapclient.FetchItemDataUID:
				uid = uint32(v.UID)
			case imapclient.FetchItemDataBodySection:
				if size != 0 || v.Literal == nil || v.Literal.Size() <= 0 || v.Literal.Size() > int64(s.maxMessageBytes) {
					return ErrLiveUnavailable
				}
				size = v.Literal.Size()
				parsed, err := parseMIMEMessageReader(v.Literal, size, defaultMIMELimits(int64(s.maxBodyBytes), int64(s.maxParsedMessageBytes)))
				if _, e := io.Copy(io.Discard, v.Literal); e != nil || applyParsedArchiveResult(&content, parsed, err) != nil {
					return ErrLiveUnavailable
				}
			}
		}
		m := pending[uid]
		if m == nil || size == 0 || m.Size != size {
			return ErrLiveChanged
		}
		delete(pending, uid)
		m.TextBody, m.HTMLBody, m.Attachments, m.BodyTruncated = content.TextBody, content.HTMLBody, content.Attachments, content.BodyTruncated
		k.uid = uid
		l.cache.put(k, m.LatestMessage, 5*time.Minute)
	}
	if cmd.Close() != nil || len(pending) > 0 {
		return ErrLiveChanged
	}
	return nil
}
