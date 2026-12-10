package content

import (
	"context"
	"regexp"
	"strings"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
)

var reGenericGreeting = regexp.MustCompile(`(?:^|\n)[\s>*]*(уважаем(?:ый|ая|ые) (?:клиент|пользователь|абонент|гражданин)|дорог(?:ой|ая) (?:клиент|пользователь)|` +
	`dear (?:valued )?(?:\p{L}+ )?(?:customer|user|client|member|account holder|sir/madam)|құрметті (?:клиент|пайдаланушы))`)

// C-03: the sender does not know who the reader is. Addressing a person by their
// e-mail address is telling on its own; "Dear customer" matters mostly when the
// message imitates a brand that knows its customers by name.
func genericGreeting(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	if verifiedOfficial(in) || in.InternalSender() {
		return nil, nil
	}
	text := norm(in.Mail.Text())
	if m := reAddressGreeting.FindString(text); m != "" {
		m = strings.TrimSpace(m)
		return []domain.Signal{signals.New(IDGenericGreeting, domain.CategoryContent, 15, 1, m, in.Lang, m, in.Mail.From.Domain)}, nil
	}
	for _, to := range in.Mail.To {
		if to.Addr != "" && strings.Contains(strings.ToLower(in.Mail.Subject), to.Addr) {
			return []domain.Signal{signals.New(IDGenericGreeting, domain.CategoryContent, 15, 1, in.Mail.Subject, in.Lang, to.Addr, in.Mail.From.Domain)}, nil
		}
	}
	m := reGenericGreeting.FindStringSubmatch(text)
	if m == nil {
		return nil, nil
	}
	conf, who := 0.3, in.Mail.From.Domain
	if in.Brand != nil {
		conf, who = 0.6, in.Brand.Name
	}
	return []domain.Signal{signals.New(IDGenericGreeting, domain.CategoryContent, 15, conf, m[1], in.Lang, m[1], who)}, nil
}
