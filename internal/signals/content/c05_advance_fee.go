package content

import (
	"context"
	"regexp"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
)

// Patterns run on normalised text (lower case, ё → е).
var (
	reFortune = regexp.MustCompile(`next of kin|inherit|deceased|beneficiary|barrister|late (?:husband|father|client|wife)|foreign (?:account|partner)|fund transfer|transfer (?:of )?(?:the |this )?(?:fund|money|sum)|contract sum|consignment|` +
		`наследств|покойн|бенефициар|завещан|мұрагер`)
	reMillions = regexp.MustCompile(`million|[$£€]\s?\d{1,3}(?:[.,]\d{3}){2}|\d{1,3}(?:[.,]\d{3}){2}|миллион|млн`)
	// what separates a personal offer from a news story about somebody's millions
	reProposal = regexp.MustCompile(`confidential|your (?:assistance|consent|bank account|full name|co-?operation)|business proposal|percent|\d ?%|assist me|contact me|reply|utmost|` +
		`конфиденциальн|ваш\p{L}* (?:помощ|согласи|счет|паспорт)|процент|ответьте|свяжитесь`)
)

// Advance-fee fraud ("nigerian letters"): a stranger's fortune, millions, and a
// personal proposal.
func advanceFee(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	text := fullText(in)
	m := reFortune.FindString(text)
	if m == "" || !reMillions.MatchString(text) || !reProposal.MatchString(text) {
		return nil, nil
	}
	return []domain.Signal{signals.New(IDAdvanceFee, domain.CategoryContent, 50, 0.9, m, in.Lang, m)}, nil
}
