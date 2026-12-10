// Package textmatch finds dictionary terms in free text on word boundaries.
// Plain substring search is wrong for this job ("актив" in "активировать",
// "wire" in "wireless", "срочно" in "бессрочно"), and Go's \b and \w are
// ASCII-only, so they silently never match next to Cyrillic letters.
package textmatch

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// wholeWordMax is the length up to which a stem is too short to be matched as a
// prefix: "otp" must not match "otpravka", while "оплат" must match "оплатить".
const wholeWordMax = 4

// maxInflection is how many trailing letters a Cyrillic name may gain when it is
// declined ("Билайн" → "Билайном").
const maxInflection = 2

// HasStem reports whether term starts a word in text. Terms are dictionary stems,
// so any ending is accepted unless the term is very short. Both arguments must
// already be normalised to the same case.
func HasStem(text, term string) bool {
	whole := utf8.RuneCountInString(term) <= wholeWordMax
	return find(text, term, func(tail int) bool { return tail == 0 || !whole })
}

// HasName reports whether a proper name occurs in text as a separate word.
// Cyrillic names of five letters or more may be declined.
func HasName(text, name string) bool {
	allowed := 0
	if last, _ := utf8.DecodeLastRuneInString(name); unicode.Is(unicode.Cyrillic, last) && utf8.RuneCountInString(name) > wholeWordMax {
		allowed = maxInflection
	}
	return find(text, name, func(tail int) bool { return tail <= allowed })
}

// find looks for term at the start of a word; tailOK receives the number of word
// characters that follow the match.
func find(text, term string, tailOK func(int) bool) bool {
	if term == "" {
		return false
	}
	for from := 0; from < len(text); {
		i := strings.Index(text[from:], term)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(term)
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		first, size := utf8.DecodeRuneInString(term)
		if (start == 0 || !isWord(before) || !isWord(first)) && tailOK(wordTail(text[end:])) {
			return true
		}
		from = start + size
	}
	return false
}

func wordTail(s string) int {
	n := 0
	for _, r := range s {
		if !isWord(r) {
			break
		}
		n++
	}
	return n
}

func isWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
