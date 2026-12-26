package mail

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2/imapclient"
	"icloud-api/internal/domain"
)

type liveFixture struct {
	a domain.Account
	b domain.Alias
}

func (r *liveFixture) GetAlias(context.Context, int64) (domain.Alias, error)     { return r.b, nil }
func (r *liveFixture) GetAccount(context.Context, int64) (domain.Account, error) { return r.a, nil }
func (r *liveFixture) ListEnabledAliasesByAccount(context.Context, int64) ([]domain.Alias, error) {
	return []domain.Alias{r.b}, nil
}

func TestLiveMailbox(t *testing.T) {
	ctx := t.Context()
	f := NewFetcher()
	defer f.Close()
	f.ArchiveTempDir = t.TempDir()
	repo := &liveFixture{domain.Account{ID: 7, Email: "owner@icloud.com", Enabled: true}, domain.Alias{ID: 5, AccountID: 7, Enabled: true, Address: "private@icloud.com"}}
	var lock sync.Mutex
	l := NewLive(ctx, repo, f, func(int64, string) (string, error) { return "test", nil }, func(_ context.Context, _ int64, fn func() error) error { lock.Lock(); defer lock.Unlock(); return fn() }, 1<<20)
	var calls, moves, reads atomic.Int32
	var changed, unsupported, wrongRecipient atomic.Bool
	l.acquire = func(context.Context, int64, string, string, string, string, fetchSettings) (*imapclient.Client, bool, func(bool), error) {
		calls.Add(1)
		left, right := net.Pipe()
		left.SetDeadline(time.Now().Add(4 * time.Second))
		go func() {
			defer right.Close()
			caps := "IMAP4rev1 MOVE"
			if unsupported.Load() {
				caps = "IMAP4rev1"
			}
			fmt.Fprintf(right, "* PREAUTH [CAPABILITY %s] ready\r\n", caps)
			reader := bufio.NewReader(right)
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				tag, command, _ := strings.Cut(strings.TrimSpace(line), " ")
				recipient := "private@icloud.com"
				if wrongRecipient.Load() {
					recipient = "other@icloud.com"
				}
				header := "Delivered-To: " + recipient + "\r\nTo: " + recipient + "\r\nFrom: sender@example.org\r\nSubject: hello\r\n\r\n"
				raw := header + "Code 123456\r\n"
				switch {
				case strings.HasPrefix(command, "EXAMINE "), strings.HasPrefix(command, "SELECT "):
					validity := 7
					if changed.Load() {
						validity++
					}
					fmt.Fprintf(right, "* 1 EXISTS\r\n* OK [UIDVALIDITY %d] ok\r\n* OK [UIDNEXT 43] ok\r\n", validity)
				case strings.HasPrefix(command, "UID SEARCH "):
					fmt.Fprint(right, "* SEARCH 42\r\n")
				case strings.HasPrefix(command, "UID FETCH 42 ") && strings.Contains(command, "HEADER.FIELDS"):
					fmt.Fprintf(right, "* 1 FETCH (UID 42 RFC822.SIZE %d BODY[HEADER] {%d}\r\n%s)\r\n", len(raw), len(header), header)
				case strings.HasPrefix(command, "UID FETCH 42 ") && strings.Contains(command, "BODY.PEEK[]"):
					reads.Add(1)
					fmt.Fprintf(right, "* 1 FETCH (UID 42 BODY[] {%d}\r\n%s)\r\n", len(raw), raw)
				case strings.HasPrefix(command, "LIST "):
					fmt.Fprint(right, "* LIST (\\Trash) \"/\" \"Deleted Messages\"\r\n")
				case command == "UID MOVE 42 \"Deleted Messages\"":
					moves.Add(1)
				default:
					t.Errorf("unexpected command %s", command)
					return
				}
				fmt.Fprintf(right, "%s OK done\r\n", tag)
			}
		}()
		client := imapclient.New(left, nil)
		return client, false, func(bool) { client.Close() }, nil
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			box, err := l.Read(ctx, 5, 5, false)
			if err != nil || len(box.Messages) != 1 || !strings.Contains(box.Messages[0].TextBody, "123456") {
				t.Errorf("read: %+v %v", box, err)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 || reads.Load() != 1 {
		t.Fatalf("connections=%d reads=%d", calls.Load(), reads.Load())
	}
	box, err := l.Read(ctx, 5, 1, true)
	if err != nil || len(box.Messages) != 1 || reads.Load() != 2 {
		t.Fatalf("refresh: %v", err)
	}
	msg := box.Messages[0]
	raw, err := l.Raw(ctx, 5, 7, 42, msg.Token)
	if err != nil || len(raw) == 0 || reads.Load() != 3 {
		t.Fatal("raw fetch", err)
	}
	trash := func() error { return l.Trash(ctx, 5, 7, 42, msg.Token) }
	changed.Store(true)
	if !errors.Is(trash(), ErrLiveChanged) {
		t.Fatal("stale generation")
	}
	changed.Store(false)
	wrongRecipient.Store(true)
	if !errors.Is(trash(), ErrLiveChanged) {
		t.Fatal("other recipient")
	}
	wrongRecipient.Store(false)
	unsupported.Store(true)
	if !errors.Is(trash(), ErrLiveUnavailable) {
		t.Fatal("unsafe fallback")
	}
	unsupported.Store(false)
	if err := trash(); err != nil || moves.Load() != 1 || l.cache.used != 0 {
		t.Fatalf("move: %v moves=%d cached=%d", err, moves.Load(), l.cache.used)
	}
	entries, err := os.ReadDir(f.ArchiveTempDir)
	if err != nil || len(entries) != 0 {
		t.Fatal("unexpected staging file")
	}
	repo.a.IMAPHost = "mail.example.org"
	if _, err := l.Read(ctx, 5, 1, false); !errors.Is(err, domain.ErrReceiveModeUnconfigured) {
		t.Fatal("forwarding allowed")
	}
}

func TestLiveCacheIsolation(t *testing.T) {
	c := liveCache{limit: 1024}
	a := liveKey{account: 1, alias: 2}
	b := liveKey{account: 2, alias: 2}
	c.put(a, "expired", -time.Second)
	var v string
	if c.get(a, &v) {
		t.Fatal("expired cache hit")
	}
	c.put(a, strings.Repeat("a", 400), time.Minute)
	c.put(b, strings.Repeat("b", 400), time.Minute)
	if c.used > c.limit || c.get(a, &v) || !c.get(b, &v) {
		t.Fatal("LRU")
	}
	c.invalidate(1)
	if !c.get(b, &v) {
		t.Fatal("cross-account eviction")
	}
}

func TestLiveAttachment(t *testing.T) {
	raw := []byte("Content-Type: multipart/mixed; boundary=parts\r\n\r\n--parts\r\nContent-Type: text/plain\r\n\r\nhello\r\n--parts\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=test.txt\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJj\r\n--parts--\r\n")
	name, data, err := LiveAttachment(raw, 0)
	if err != nil || name != "test.txt" || string(data) != "abc" {
		t.Fatal(name, string(data), err)
	}
	if _, _, err := LiveAttachment(raw, 1); err == nil {
		t.Fatal("missing attachment")
	}
}
