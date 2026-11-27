package unblock

import (
	"time"

	"github.com/nyelonong/unblock/classify"
)

// MaxRetryAfter caps upstream Retry-After headers so a malformed or hostile
// value cannot park a host indefinitely.
const MaxRetryAfter = classify.MaxRetryAfter

// Block describes a single WAF or anti-bot blocking event.
type Block = classify.Block

// Classify inspects a response and reports whether it is a WAF/anti-bot block.
// It returns nil when the response is not a block.
func Classify(r *Response) *Block {
	if r == nil {
		return nil
	}
	return classify.Classify(r.StatusCode, r.Header, r.Body)
}

func classifyAt(r *Response, now time.Time) *Block {
	if r == nil {
		return nil
	}
	return classify.ClassifyAt(r.StatusCode, r.Header, r.Body, now)
}
