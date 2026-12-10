package content

import (
	"context"
	"fmt"
	"strings"
	"unicode"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
	"github.com/phishlens/phishlens/internal/similarity"
)

// invisible are characters that a reader cannot see but a keyword filter trips over:
// soft hyphen, zero-width space and joiners, word joiner, byte-order mark.
func invisible(r rune) bool {
	switch r {
	case 0x00AD, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF:
		return true
	}
	return false
}

// visible returns the text as the reader sees it.
func visible(s string) string {
	return strings.Map(func(r rune) rune {
		if invisible(r) {
			return -1
		}
		return r
	}, s)
}

// minBrokenWords separates an evasion from a stray soft hyphen or a Russian word typed
// with a Latin "c".
const minBrokenWords = 3

// C-07: words broken by invisible characters ("Pass-word" with a hidden hyphen) or
// spelled with look-alike letters of another alphabet ("Yоur" with a Cyrillic "о").
func textObfuscation(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	broken, sample := 0, ""
	for _, w := range strings.Fields(in.Mail.Subject + " " + in.Mail.Text()) {
		if !hidesInside(w) && !similarity.HasMixedScript(lettersOnly(w)) {
			continue
		}
		broken++
		if sample == "" {
			sample = visible(w)
		}
	}
	if broken < minBrokenWords {
		return nil, nil
	}
	return []domain.Signal{signals.New(IDTextObfuscation, domain.CategoryContent, 35, 0.95,
		fmt.Sprintf("%d: %s", broken, sample), in.Lang, broken, sample)}, nil
}

// hidesInside is true when an invisible character sits between two letters.
func hidesInside(w string) bool {
	r := []rune(w)
	for i := 1; i+1 < len(r); i++ {
		if invisible(r[i]) && unicode.Is(unicode.Latin, r[i-1]) && unicode.Is(unicode.Latin, r[i+1]) ||
			invisible(r[i]) && unicode.Is(unicode.Cyrillic, r[i-1]) && unicode.Is(unicode.Cyrillic, r[i+1]) {
			return true
		}
	}
	return false
}

// lettersOnly keeps hyphenated compounds ("IT-отдел", "web-страница") apart, so that
// only a mix inside one part counts.
func lettersOnly(w string) string {
	for _, part := range strings.FieldsFunc(w, func(r rune) bool { return !unicode.IsLetter(r) }) {
		if len([]rune(part)) >= 3 && similarity.HasMixedScript(part) {
			return part
		}
	}
	return ""
}
