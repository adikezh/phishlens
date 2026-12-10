package content

import (
	"context"
	"regexp"
	"strings"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
)

var reExecTitle = regexp.MustCompile(`(?i)(?:^|[^\p{L}])(?:ceo|cfo|founder|president|managing director|директор|руководител|бас директор)`)

// rePayroll matches requests to redirect a salary to another card or account.
var rePayroll = regexp.MustCompile(`(?:измен|смен|помен|обнов)\p{L}*[^.!?\n]{0,60}(?:карт|счет)\p{L}*[^.!?\n]{0,60}(?:зарплат|заработн)|` +
	`(?:change|update)[^.!?\n]{0,60}(?:direct deposit|payroll)|жалақы[^.!?\n]{0,60}(?:картамды|шотымды)`)

// C-05: business e-mail compromise. Technical checks stay silent on it (a real
// mailbox, no links), so the evidence is the combination of
//   - isolation: "не могу говорить", "никому не сообщай", "напиши в WhatsApp";
//   - money: a payment, gift cards, new bank details, a redirected salary;
//   - authority: an executive title in the display name or the signature.
//
// Being in a meeting is ordinary on its own and counts only next to authority and money.
func becPattern(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	if in.Data == nil {
		return nil, nil
	}
	text := fullText(in)
	sets := in.Data.AllKeywords()
	isolation := matchAll(text, pickBEC, sets, 6)
	busy := matchAll(text, pickBusy, sets, 2)
	gift := matchAll(text, pickGift, sets, 2)
	money := matchAll(text, pickFinance, sets, 3)
	for _, re := range []*regexp.Regexp{rePayroll, reBankChange} {
		if m := re.FindString(text); m != "" {
			money = append(money, strings.TrimSpace(m))
		}
	}
	authority := reExecTitle.MatchString(in.Mail.From.Display) || reExecTitle.MatchString(lastPart(in.Mail.Text()))

	conf := 0.0
	switch {
	case len(gift) > 0 && (len(isolation) > 0 || len(busy) > 0 || authority):
		conf = 1
	case len(isolation) > 0 && len(money) > 0 && authority:
		conf = 1
	case len(isolation) > 0 && len(money) > 0:
		conf = 0.8
	case len(busy) > 0 && len(money) > 0 && authority:
		conf = 0.8
	case rePayroll.MatchString(text) && in.FreeMailSender():
		conf = 0.8
	}
	if conf == 0 {
		return nil, nil
	}
	if in.InternalSender() {
		conf /= 2 // the same words from the director's real, authenticated mailbox
	}
	phrases := append(append(append([]string{}, isolation...), busy...), gift...)
	if len(phrases) == 0 {
		phrases = money
	}
	ev := strings.Join(append(append([]string{}, phrases...), money...), ", ")
	if authority {
		ev += " | signature: executive"
	}
	return []domain.Signal{signals.New(IDBECPattern, domain.CategoryContent, 40, conf, ev, in.Lang, strings.Join(phrases, ", "))}, nil
}

// lastPart returns the tail of the text where a signature is expected.
func lastPart(s string) string {
	if r := []rune(s); len(r) > 200 {
		return string(r[len(r)-200:])
	}
	return s
}
