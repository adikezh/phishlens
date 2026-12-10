package domainsig

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/netutil"
	"github.com/phishlens/phishlens/internal/signals"
	"github.com/phishlens/phishlens/internal/similarity"
	"github.com/phishlens/phishlens/internal/textmatch"
)

// D-04 for the organisation itself: the sender's domain imitates the recipient's
// (aidia-corp.com or aidja.kz writing to aidia.kz). This is how an attacker poses as
// a colleague, and the brand base cannot know about it. A display name that spells out
// the organisation's domain is the same claim.
func recipientLookalike(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	from := in.Mail.From.Domain
	if from == "" || in.FreeMailSender() {
		return nil, nil
	}
	recipients := append(append([]domain.Address{}, in.Mail.To...), in.Mail.CC...)
	for _, to := range recipients {
		if netutil.SameRegistrable(to.Domain, from) {
			return nil, nil // genuinely the same organisation
		}
	}
	var table map[rune]rune
	if in.Data != nil {
		table = in.Data.Homoglyphs
	}
	for _, to := range recipients {
		if _, public := freeMail(in)[to.Domain]; public {
			continue
		}
		conf := imitation(from, to.Domain, table)
		if own := netutil.RegistrableDomain(to.Domain); strings.Contains(own, ".") && textmatch.HasName(strings.ToLower(in.Mail.From.Display), own) {
			conf = 0.95 // "aidia.kz" <x@elsewhere.example>: the name itself claims to be the organisation
		}
		if conf > 0 {
			return []domain.Signal{signals.New(IDRecipientLookalike, domain.CategoryDomain, 45, conf,
				from+" ~ "+to.Domain, in.Lang, from, to.Domain)}, nil
		}
	}
	return nil, nil
}

func freeMail(in *signals.Input) map[string]struct{} {
	if in.Data == nil {
		return nil
	}
	return in.Data.FreeMailDomains
}

// imitation rates how closely sender copies the organisation's name.
func imitation(sender, own string, table map[rune]rune) float64 {
	name := registrableLabel(own)
	if utf8.RuneCountInString(name) < 4 {
		return 0 // "ibm", "ta": too short to tell imitation from coincidence
	}
	raw := registrableLabel(sender)
	if raw == name {
		return 0.3 // company.com next to company.kz is often the same group
	}
	label := similarity.NormalizeHomoglyphs(raw, table)
	if label == similarity.NormalizeHomoglyphs(name, table) {
		return 1
	}
	if similarity.ContainsToken(strings.FieldsFunc(label, func(r rune) bool { return r == '-' || r == '_' }), name) {
		return 0.7 // company-corp.com: an impostor, or a sister company
	}
	if utf8.RuneCountInString(name) >= 5 && similarity.DamerauLevenshtein(label, name) == 1 {
		return 0.95 // nobody registers a misspelling of their own name
	}
	return 0
}

func registrableLabel(host string) string {
	reg := netutil.RegistrableDomain(host)
	label, _, _ := strings.Cut(reg, ".")
	return label
}
