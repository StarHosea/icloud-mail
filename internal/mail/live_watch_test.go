package mail

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2/imapclient"

	"icloud-api/internal/domain"
)

func TestLiveListNotificationIsolation(t *testing.T) {
	cache := liveCache{limit: 1 << 20}
	a, b := liveKey{account: 1, alias: 3}, liveKey{account: 2, alias: 4}
	body := liveKey{account: 1, alias: 3, validity: 7, uid: 8}
	cache.changeWatch(a.account, true)
	old := cache.listKey(a)
	cache.put(b, "other", time.Minute)
	cache.put(body, "body", time.Minute)
	cache.changeWatch(a.account, true)
	cache.put(old, "old", time.Minute)
	var value string
	if cache.get(cache.listKey(a), &value) || !cache.get(b, &value) || value != "other" ||
		!cache.get(body, &value) || value != "body" {
		t.Fatal("notification leaked a stale list or discarded independent data")
	}
	cache.put(cache.listKey(a), "new", time.Minute)
	cache.changeWatch(a.account, false)
	if cache.listKey(a) != a || cache.get(a, &value) {
		t.Fatal("detached watcher left a long-lived list behind")
	}
}

func TestLiveIdleReusesConnectionAndInvalidatesLists(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f := NewFetcher()
	defer f.Close()
	repo := &liveFixture{a: domain.Account{ID: 81, Email: "test@icloud.com", Enabled: true, ReceiveMode: domain.ReceiveModeIMAP},
		b: domain.Alias{ID: 1, AccountID: 81, Address: "alias@icloud.com", Enabled: true}}
	l := NewLive(ctx, repo, f, func(int64, string) (string, error) { return "secret", nil }, func(_ context.Context, _ int64, fn func() error) error { return fn() }, 1<<20)
	host, addr, user, err := accountEndpoint(repo.a)
	if err != nil {
		t.Fatal(err)
	}
	session, err := f.connections.acquire(repo.a.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	_ = right.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		defer right.Close()
		fmt.Fprint(right, "* PREAUTH [CAPABILITY IMAP4rev1 IDLE] ready\r\n")
		r := bufio.NewReader(right)
		var idleTag string
		header := "Delivered-To: alias@icloud.com\r\nTo: alias@icloud.com\r\nFrom: sender@example.org\r\nSubject: verification\r\n\r\n"
		raw := header + "Code 123456\r\n"
		selects := 0
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			tag, cmd, _ := strings.Cut(strings.TrimSpace(line), " ")
			switch {
			case tag == "DONE":
				fmt.Fprintf(right, "%s OK done\r\n", idleTag)
			case cmd == "IDLE":
				idleTag = tag
				fmt.Fprint(right, "+ idling\r\n")
			case strings.HasPrefix(cmd, "EXAMINE "):
				selects++
				if selects == 3 {
					fmt.Fprintf(right, "* 1 EXISTS\r\n* OK [UIDVALIDITY 10] ok\r\n* OK [UIDNEXT 2] ok\r\n%s OK selected\r\n", tag)
					continue
				}
				fmt.Fprintf(right, "* 0 EXISTS\r\n* OK [UIDVALIDITY 10] ok\r\n* OK [UIDNEXT 1] ok\r\n%s OK selected\r\n", tag)
			case strings.HasPrefix(cmd, "UID SEARCH "):
				fmt.Fprintf(right, "* SEARCH 1\r\n%s OK searched\r\n", tag)
			case strings.HasPrefix(cmd, "UID FETCH 1 ") && strings.Contains(cmd, "HEADER.FIELDS"):
				fmt.Fprintf(right, "* 1 FETCH (UID 1 RFC822.SIZE %d BODY[HEADER] {%d}\r\n%s)\r\n%s OK headers\r\n", len(raw), len(header), header, tag)
			case strings.HasPrefix(cmd, "UID FETCH 1 ") && strings.Contains(cmd, "BODY.PEEK[]"):
				fmt.Fprintf(right, "* 1 FETCH (UID 1 BODY[] {%d}\r\n%s)\r\n%s OK body\r\n", len(raw), raw, tag)
			default:
				t.Errorf("unexpected command %q", cmd)
				return
			}
		}
	}()
	conn := &idleDeadlineConn{Conn: left}
	session.conn = conn
	session.client = imapclient.New(conn, &imapclient.Options{UnilateralDataHandler: session.mailboxNotifications()})
	session.identity = sha256.Sum256([]byte(fmt.Sprintf("%q", []string{addr, host, user, "secret", ""})))
	events := make(chan struct{}, 2)
	done := make(chan error, 1)
	go func() { done <- l.WatchMailbox(ctx, repo.a, "secret", func() { events <- struct{}{} }) }()
	awaitEvent := func() {
		t.Helper()
		select {
		case <-events:
		case err := <-done:
			t.Fatalf("watch failed: %v", err)
		case <-ctx.Done():
			t.Fatal("no IDLE event")
		}
	}
	awaitEvent()
	if err := l.Warm(ctx, 1); err != nil {
		t.Fatal(err)
	}
	hits := f.ConnectionMetrics().ReuseHits
	if hits < 2 {
		t.Fatal("watch and warm-up did not share the session")
	}
	if err := l.Warm(ctx, 1); err != nil || f.ConnectionMetrics().ReuseHits != hits {
		t.Fatal("cache hit contacted IMAP", err)
	}
	if _, err := fmt.Fprint(right, "* 1 EXISTS\r\n"); err != nil {
		t.Fatal(err)
	}
	awaitEvent()
	box, err := l.Read(ctx, 1, 5, false)
	if err != nil || len(box.Messages) != 1 || ExtractOTP("", box.Messages[0].TextBody, "") != "123456" || f.ConnectionMetrics().ReuseHits != hits+1 {
		t.Fatal("notification failed to refresh", err)
	}
	if _, err := fmt.Fprint(right, "* 1 EXPUNGE\r\n"); err != nil {
		t.Fatal(err)
	}
	awaitEvent()
	if box, err := l.Read(ctx, 1, 5, false); err != nil || len(box.Messages) != 0 {
		t.Fatal("removed message remained visible", err)
	}
	cancel()
	<-done
	if l.cache.listKey(liveScope(repo.a, repo.b)).uid != 0 {
		t.Fatal("watcher not detached")
	}
}
