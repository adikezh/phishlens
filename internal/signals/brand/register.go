// Package brand implements F-4.3.2/F-4.3.3: brand matching from domains,
// keywords, logo pHash, and extracted image colour palettes, followed by the
// strong signal for an unofficial sender.
package brand

import (
	"context"
	"strings"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
	"github.com/phishlens/phishlens/internal/signals/content"
)

// IDSenderMismatch is the strong brand impersonation signal.
const IDSenderMismatch = "brand.sender_mismatch"

// Register adds brand checks.
func Register(r *signals.Registry) {
	r.Register(signals.NewFunc(IDSenderMismatch, domain.CategoryBrand, senderMismatch))
}

// mentionDiscount scales the signal when the brand is only mentioned in the text.
const mentionDiscount = 0.6

// letterheadConfidence applies when a message that presses the reader about an
// account carries the brand in its subject or opening words: "PayPal: Dear Customer,
// we have limited your account". The display name may say anything, or nothing.
const letterheadConfidence = 0.8

func letterhead(in *signals.Input) bool {
	opening := []rune(strings.TrimSpace(in.Mail.Text()))
	if len(opening) > 80 {
		opening = opening[:80]
	}
	return in.Brands != nil && in.Brands.Mentions(in.Brand.Name, &domain.ParsedMail{Subject: in.Mail.Subject, TextBody: string(opening)})
}

// leadsElsewhere is true when the message has links and none of them belongs to
// the mentioned brand.
func leadsElsewhere(in *signals.Input) bool {
	hosts := in.Mail.LinkDomains()
	for _, h := range hosts {
		if in.Brands != nil && in.Brands.IsOfficial(in.Brand.Name, h) {
			return false
		}
	}
	return len(hosts) > 0
}

func senderMismatch(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	b := in.Brand
	if b == nil || b.Official || in.Mail.From.Domain == "" {
		return nil, nil
	}
	conf := b.Score
	if b.Method == "keyword" && in.InternalSender() {
		return nil, nil // a colleague writing about Kaspi, e.g. the security team's own warning
	}
	if b.Method == "keyword" && letterhead(in) && content.PressesAccount(in) {
		conf = letterheadConfidence
	} else if b.Method == "keyword" {
		// Naming a brand is not claiming to be it: people ask to be paid "на Kaspi",
		// shops link to their Instagram. The mention matters only when the message
		// leads somewhere else and nowhere to the brand itself.
		if !leadsElsewhere(in) {
			return nil, nil
		}
		conf *= mentionDiscount
	}
	return []domain.Signal{signals.New(IDSenderMismatch, domain.CategoryBrand, 40, conf,
		b.Name+" via "+b.Method+", From: "+in.Mail.From.Domain, in.Lang, b.Name, in.Mail.From.Domain)}, nil
}
