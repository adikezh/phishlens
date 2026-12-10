package content

import (
	"regexp"
	"strings"

	"github.com/phishlens/phishlens/internal/refdata"
	"github.com/phishlens/phishlens/internal/signals"
)

// reClauseEnd splits text into clauses. A colon is kept: in "введите код: 1234"
// both halves belong together.
var reClauseEnd = regexp.MustCompile(`[.!?;\n]+`)

// reSafetyAdvice matches warnings: a bank telling customers never to share a code
// uses the same nouns as a thief asking for it.
var reSafetyAdvice = regexp.MustCompile(`никогда не|никому не|не сообщайте|не передавайте|не вводите|не называйте|не запрашива|не просит|не просим|` +
	`never ask|never share|never request|do not share|don't share|do not enter|will not ask|won't ask|` +
	`ешқашан|ешкімге|айтпаңыз|бермеңіз|сұрамайды`)

// reAsk matches requests to hand something over, in the imperative or as
// "потребуется номер карты".
var reAsk = regexp.MustCompile(`(?:^|[^\p{L}])(?:введи|введите|укажи|укажите|подтверди|подтвердите|сообщи|сообщите|отправь|отправьте|пришли|пришлите|продиктуй|потребуется|понадобится|необходимо ввести|` +
	`enter|provide|confirm|verify|submit|send|reply with|pay with|update|you will need|` +
	`енгізіңіз|енгіз|растаңыз|жіберіңіз|көрсетіңіз)(?:[^\p{L}]|$)`)

// requestClauses returns the clauses of normalised text that are not safety advice.
// A clause that both warns and asks is kept, otherwise a warning would be a bypass.
func requestClauses(text string) []string {
	var out []string
	for _, c := range reClauseEnd.Split(text, -1) {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if reSafetyAdvice.MatchString(c) && !asksElsewhere(c) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// requestText is the message without its safety advice, one clause per line.
func requestText(in *signals.Input) string {
	return in.Derived("content.requests", func() string { return strings.Join(requestClauses(fullText(in)), "\n") })
}

// asksElsewhere looks for a request outside the part of the clause that holds the
// advice: "never ask you to confirm your password" is still advice, while "tell nobody,
// except us: enter your password" is not.
func asksElsewhere(clause string) bool {
	for _, part := range rePart.Split(clause, -1) {
		if !reSafetyAdvice.MatchString(part) && reAsk.MatchString(part) {
			return true
		}
	}
	return false
}

var rePart = regexp.MustCompile(`[,:—–]`)

// askedFor returns the first clause that asks for what re describes.
func askedFor(in *signals.Input, re *regexp.Regexp) string {
	for _, c := range strings.Split(requestText(in), "\n") {
		if re.MatchString(c) && reAsk.MatchString(c) {
			return c
		}
	}
	return ""
}

// The dictionary pickers below keep call sites readable.
func pickUrgency(k *refdata.KeywordSet) []string    { return k.Urgency }
func pickThreat(k *refdata.KeywordSet) []string     { return k.Threat }
func pickFinance(k *refdata.KeywordSet) []string    { return k.Finance }
func pickCredential(k *refdata.KeywordSet) []string { return k.Credential }
func pickBEC(k *refdata.KeywordSet) []string        { return k.BEC }
func pickBusy(k *refdata.KeywordSet) []string       { return k.Busy }
func pickGift(k *refdata.KeywordSet) []string       { return k.Gift }
