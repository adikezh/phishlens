package content

import (
	"context"
	"regexp"
	"strings"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
)

// C-02: asks for password / SMS code / card data. Clauses that warn against
// sharing secrets do not count.
func credentialRequest(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	if in.Data == nil {
		return nil, nil
	}
	text := fullText(in)
	hits := matchAll(strings.Join(requestClauses(text), "\n"), pickCredential, in.Data.AllKeywords(), 5)
	if len(hits) == 0 {
		for _, re := range []*regexp.Regexp{smsCodePattern, cardDataPattern} {
			if c := askedFor(text, re); c != "" {
				hits = append(hits, c)
				break
			}
		}
	}
	if len(hits) == 0 {
		return nil, nil
	}
	conf := 0.7
	if len(hits) >= 2 || len(in.Mail.Links) > 0 {
		conf = 0.95
	}
	return []domain.Signal{signals.New(IDCredentialRequest, domain.CategoryContent, 20, conf,
		strings.Join(hits, ", "), in.Lang, strings.Join(hits, ", "))}, nil
}
