package mail

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2/imapclient"
	"icloud-api/internal/domain"
)

func TestLiveTrashProtocol(t *testing.T) {
	const (
		folder  = "* LIST (\\Trash) \"/\" \"Deleted Messages\"\r\n"
		receipt = "OK [COPYUID 9 42 83] copied"
		stored  = "* 1 FETCH (UID 42 FLAGS (\\Seen \\Deleted))\r\n"
	)
	for _, tc := range []struct {
		name, caps, folders, copyReply, storeReply string
		deleted, readOnly, omitFlags, dropMove     bool
		want                                       error
		wantWrites                                 string
	}{
		{name: "native preferred", caps: "MOVE UIDPLUS", folders: folder, wantWrites: "M"},
		{name: "lost native response", caps: "MOVE UIDPLUS", folders: folder, dropMove: true, want: ErrTrashUnconfirmed, wantWrites: "M"},
		{name: "flags not returned", caps: "UIDPLUS", folders: folder, omitFlags: true, want: ErrTrashUnsupported},
		{name: "verified copy", caps: "UIDPLUS", folders: folder, copyReply: receipt, storeReply: stored, wantWrites: "CS"},
		{name: "no receipt", caps: "UIDPLUS", folders: folder, copyReply: "OK copied", want: ErrTrashUnconfirmed, wantWrites: "C"},
		{name: "wrong source", caps: "UIDPLUS", folders: folder, copyReply: "OK [COPYUID 9 41 83] copied", want: ErrTrashUnconfirmed, wantWrites: "C"},
		{name: "multiple destinations", caps: "UIDPLUS", folders: folder, copyReply: "OK [COPYUID 9 42 83:84] copied", want: ErrTrashUnconfirmed, wantWrites: "C"},
		{name: "copy disconnected", caps: "UIDPLUS", folders: folder, want: ErrTrashUnconfirmed, wantWrites: "C"},
		{name: "store unconfirmed", caps: "UIDPLUS", folders: folder, copyReply: receipt, want: ErrTrashUnconfirmed, wantWrites: "CS"},
		{name: "already deleted", caps: "UIDPLUS", folders: folder, deleted: true, want: ErrLiveChanged},
		{name: "read only", caps: "MOVE", folders: folder, readOnly: true, want: ErrTrashUnsupported},
		{name: "no safe extension", caps: "IDLE", want: ErrTrashUnsupported},
		{name: "missing folder", caps: "UIDPLUS", folders: "* LIST (\\Noselect \\Trash) \"/\" Trash\r\n", want: ErrTrashFolder},
		{name: "ambiguous folder", caps: "MOVE", folders: folder + "* LIST (\\Trash) \"/\" Bin\r\n", want: ErrTrashFolder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := NewFetcher()
			defer f.Close()
			repo := &liveFixture{domain.Account{ID: 7, Email: "owner@icloud.com", Enabled: true}, domain.Alias{ID: 5, AccountID: 7, Enabled: true, Address: "alias@icloud.com"}}
			l := NewLive(ctx, repo, f, func(int64, string) (string, error) { return "test", nil }, func(_ context.Context, _ int64, fn func() error) error { return fn() }, 1<<20)
			key := liveScope(repo.a, repo.b)
			l.cache.put(key, "cached", time.Minute)
			var writes string
			var reusable bool
			done := make(chan struct{})
			l.acquire = func(ctx context.Context, _ int64, _, _, _, _ string, _ fetchSettings) (*imapclient.Client, bool, func(bool), error) {
				if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 15*time.Second {
					t.Fatal("trash request lacks a bounded deadline")
				}
				left, right := net.Pipe()
				_ = right.SetDeadline(time.Now().Add(3 * time.Second))
				go func() {
					defer close(done)
					defer right.Close()
					fmt.Fprintf(right, "* PREAUTH [CAPABILITY IMAP4rev1 %s] ready\r\n", tc.caps)
					r := bufio.NewReader(right)
					for {
						line, err := r.ReadString('\n')
						if err != nil {
							return
						}
						tag, cmd, _ := strings.Cut(strings.TrimSpace(line), " ")
						switch {
						case strings.HasPrefix(cmd, "SELECT "):
							fmt.Fprint(right, "* 1 EXISTS\r\n* OK [UIDVALIDITY 7] ok\r\n* OK [UIDNEXT 43] ok\r\n")
							if tc.readOnly {
								fmt.Fprintf(right, "%s OK [READ-ONLY] selected\r\n", tag)
								continue
							}
						case strings.HasPrefix(cmd, "UID FETCH 42 ") && strings.Contains(cmd, "HEADER.FIELDS"):
							header := "Delivered-To: alias@icloud.com\r\nTo: alias@icloud.com\r\n\r\n"
							flags := "\\Seen"
							if tc.deleted {
								flags += " \\Deleted"
							}
							flags = "FLAGS (" + flags + ") "
							if tc.omitFlags {
								flags = ""
							}
							fmt.Fprintf(right, "* 1 FETCH (UID 42 %sRFC822.SIZE 250 BODY[HEADER] {%d}\r\n%s)\r\n", flags, len(header), header)
						case strings.HasPrefix(cmd, "LIST "):
							fmt.Fprint(right, tc.folders)
						case cmd == `UID MOVE 42 "Deleted Messages"`:
							writes += "M"
							if tc.dropMove {
								return
							}
						case cmd == `UID COPY 42 "Deleted Messages"`:
							writes += "C"
							if tc.copyReply == "" {
								return
							}
							fmt.Fprintf(right, "%s %s\r\n", tag, tc.copyReply)
							continue
						case cmd == `UID STORE 42 +FLAGS (\Deleted)`:
							writes += "S"
							fmt.Fprint(right, tc.storeReply)
						default:
							t.Errorf("unexpected command %s", cmd)
							return
						}
						fmt.Fprintf(right, "%s OK done\r\n", tag)
					}
				}()
				client := imapclient.New(left, nil)
				return client, true, func(healthy bool) { reusable = healthy; client.Close() }, nil
			}
			err := l.Trash(ctx, 5, 7, 42, liveToken(key, 7, 42))
			select {
			case <-done:
			case <-time.After(4 * time.Second):
				t.Fatalf("IMAP exchange did not finish: %v", err)
			}
			if !errors.Is(err, tc.want) || writes != tc.wantWrites || reusable != (tc.want != ErrTrashUnconfirmed) {
				t.Fatalf("err=%v writes=%q reusable=%v", err, writes, reusable)
			}
			var cached string
			if l.cache.get(key, &cached) != (tc.wantWrites == "" && !tc.deleted) {
				t.Error("wrong cache invalidation")
			}
		})
	}
}

func TestLiveTrashConnectionTimeout(t *testing.T) {
	f := NewFetcher()
	defer f.Close()
	repo := &liveFixture{domain.Account{ID: 7, Email: "owner@icloud.com", Enabled: true}, domain.Alias{ID: 5, AccountID: 7, Enabled: true, Address: "alias@icloud.com"}}
	l := NewLive(t.Context(), repo, f, func(int64, string) (string, error) { return "test", nil }, func(_ context.Context, _ int64, fn func() error) error { return fn() }, 1<<20)
	var attempts int
	l.acquire = func(ctx context.Context, _ int64, _, _, _, _ string, s fetchSettings) (*imapclient.Client, bool, func(bool), error) {
		attempts++
		s.liveTiming.enter("tls")
		return nil, false, nil, fmt.Errorf("handshake: %w", context.DeadlineExceeded)
	}
	key := liveScope(repo.a, repo.b)
	l.cache.put(key, "cached", time.Minute)
	err := l.Trash(t.Context(), 5, 7, 42, liveToken(key, 7, 42))
	var cached string
	if !errors.Is(err, context.DeadlineExceeded) || attempts != 1 || !l.cache.get(key, &cached) {
		t.Fatalf("timeout before mutation: %v attempts=%d cached=%q", err, attempts, cached)
	}
}
