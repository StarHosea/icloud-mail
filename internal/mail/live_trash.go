package mail

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	imap "github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

var (
	ErrTrashUnsupported = fmt.Errorf("%w: no safe IMAP move available", ErrLiveUnavailable)
	ErrTrashFolder      = fmt.Errorf("%w: cannot identify a unique trash mailbox", ErrLiveUnavailable)
	ErrTrashUnconfirmed = errors.New("iCloud trash operation unconfirmed")
)

func liveTrashTarget(c *imapclient.Client, box *imap.SelectData, flagsKnown bool, timing *liveTiming) (string, error) {
	timing.enter("trash_capability")
	caps := c.Caps()
	if len(caps) == 0 {
		return "", ErrLiveUnavailable
	}
	// COPY preserves flags. Never copy a message whose Deleted flag we
	// couldn't check, or mark a source that can't persist that flag.
	canMark := box.PermanentFlags == nil || slices.Contains(box.PermanentFlags, imap.FlagDeleted)
	canCopy := caps.Has(imap.CapUIDPlus) && flagsKnown && canMark
	if box.ReadOnly || !caps.Has(imap.CapMove) && !canCopy {
		return "", ErrTrashUnsupported
	}

	timing.enter("trash_list")
	var options *imap.ListOptions
	if caps.Has(imap.CapSpecialUse) && caps.Has(imap.CapListExtended) {
		options = &imap.ListOptions{SelectSpecialUse: true}
	}
	list := c.List("", "*", options)
	trash := ""
	ambiguous := false
	for m := list.Next(); m != nil; m = list.Next() {
		if m.Mailbox == "" || strings.EqualFold(m.Mailbox, "INBOX") ||
			!slices.Contains(m.Attrs, imap.MailboxAttrTrash) || slices.Contains(m.Attrs, imap.MailboxAttrNoSelect) {
			continue
		}
		if trash != "" && trash != m.Mailbox {
			ambiguous = true
		}
		trash = m.Mailbox
	}
	if err := list.Close(); err != nil {
		return "", ErrLiveUnavailable
	}
	if trash == "" || ambiguous {
		return "", ErrTrashFolder
	}
	return trash, nil
}

func moveLiveTrash(ctx context.Context, c *imapclient.Client, uid uint32, trash string, timing *liveTiming) error {
	if uid == 0 || trash == "" || strings.EqualFold(trash, "INBOX") {
		return ErrLiveChanged
	}
	set := imap.UIDSetNum(imap.UID(uid))
	caps := c.Caps()
	if err := ctx.Err(); err != nil {
		return err
	}
	// Never let go-imap emulate MOVE: its fallback includes EXPUNGE.
	if caps.Has(imap.CapMove) {
		timing.enter("trash_move")
		if _, err := c.Move(set, trash).Wait(); err != nil {
			return ErrTrashUnconfirmed
		}
		return nil
	}
	if !caps.Has(imap.CapUIDPlus) {
		return ErrTrashUnsupported
	}

	// Without MOVE, insist on a one-to-one COPYUID receipt before touching
	// the source. Do not expand arbitrary UID ranges or replay a lost reply.
	timing.enter("trash_copy")
	receipt, err := c.Copy(set, trash).Wait()
	if err != nil || receipt == nil || receipt.UIDValidity == 0 ||
		!slices.Equal(receipt.SourceUIDs, set) || len(receipt.DestUIDs) != 1 ||
		receipt.DestUIDs[0].Start == 0 || receipt.DestUIDs[0].Start != receipt.DestUIDs[0].Stop || ctx.Err() != nil {
		return ErrTrashUnconfirmed
	}
	// Live searches exclude Deleted. Leave physical removal to iCloud.
	timing.enter("trash_store")
	flags := &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagDeleted}}
	updated, err := c.Store(set, flags, nil).Collect()
	if err != nil || len(updated) != 1 || updated[0].UID != imap.UID(uid) || !slices.Contains(updated[0].Flags, imap.FlagDeleted) {
		return ErrTrashUnconfirmed
	}
	return nil
}
