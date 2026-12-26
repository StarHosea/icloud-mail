package domain

// LiveMailbox is a bounded newest-first view of the upstream INBOX.
type LiveMailbox struct {
	Capped         bool
	Validity, Next uint32
	Messages       []LiveMessage
}
type LiveMessage struct {
	LatestMessage
	Size            int64
	Seen, Oversized bool
	Token           string
}
