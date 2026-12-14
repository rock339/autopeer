// Package mail defines the outbound notification boundary.
//
// The built-in sender writes messages to the process log so a fresh install
// works without SMTP. Deployments can plug in their own Sender (SMTP, API,
// queue) without touching the portal.
package mail

import (
	"context"
	"log"
)

// Message is one outbound email.
type Message struct {
	To      string
	Subject string
	Text    string
}

// Sender delivers messages. Implementations must be safe for concurrent use.
type Sender interface {
	Send(ctx context.Context, message Message) error
}

// LogSender writes messages through Logf, which defaults to the standard
// logger. It never fails, which keeps registration working when mail is not
// configured yet.
type LogSender struct {
	Logf func(format string, args ...any)
}

// Send implements Sender.
func (s LogSender) Send(ctx context.Context, message Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	logf := s.Logf
	if logf == nil {
		logf = log.Printf
	}
	logf("outbound mail to=%s subject=%q\n%s", message.To, message.Subject, message.Text)
	return nil
}

// Default returns the log-only sender used when none is configured.
func Default() Sender { return LogSender{} }
