package content

import (
	"context"
	"regexp"
	"strings"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
)

// reUnexpectedMoney matches the two classic hooks: a small fee that holds up something
// of yours, and money that fell from the sky. Runs on normalised text.
var reUnexpectedMoney = regexp.MustCompile(`(?:parcel|package|shipment|delivery)[^\n]{0,160}(?:unpaid|not (?:been )?paid|(?:shipping|customs|delivery|redelivery) (?:fee|cost|charge)|pay (?:the )?fee)|` +
	`(?:you have won|you are eligible|eligible to receive|claim your (?:prize|refund|reward)|tax refund|unclaimed (?:funds|refund))|` +
	`(?:посылк|доставк|отправлени)\p{L}*[^\n]{0,160}(?:доплат|оплатит|пошлин|неоплач)|` +
	`(?:вам|на ваше имя)[^.!?\n]{0,30}(?:назначен|начислен|одобрен|положен|полагается)\p{L}*[^.!?\n]{0,60}(?:выплат|компенсац|возврат|грант|кредит|бонус|пособи)|вы выиграли|возврат\p{L}* (?:излишне|налог)|` +
	`сізге[^.!?\n]{0,60}(?:төлем|өтемақы|бонус|сыйлық)[^.!?\n]{0,40}(?:тағайынд|берілд|есептелд)`)

// C-06: unexpected fee or windfall. Loyalty programmes write in the same way, so alone
// it does not change the verdict.
func unexpectedMoney(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	text := fullText(in)
	m := reUnexpectedMoney.FindString(text)
	if m == "" || verifiedOfficial(in) || in.InternalSender() || !callsToAction(in, text) {
		return nil, nil
	}
	m = strings.Join(strings.Fields(m), " ")
	return []domain.Signal{signals.New(IDUnexpectedMoney, domain.CategoryContent, 25, 0.8, m, in.Lang, signals.Truncate(m, 120))}, nil
}
