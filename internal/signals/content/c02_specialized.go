package content

import (
	"context"
	"regexp"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
)

// Patterns run on normalised text (lower case, ё → е).
var (
	smsCodePattern = regexp.MustCompile(`(?:^|[^\p{L}])(?:код(?:а|ом|ы)? (?:из |от )?(?:sms|смс|telegram|whatsapp)|(?:sms|смс)[- ]код|код (?:подтверждения|доступа)|одноразов\p{L}+ (?:код|парол)|придет код|` +
		`otp(?:[^\p{L}]|$)|one[- ]time (?:code|password|passcode)|verification code|security code|` +
		`(?:sms|смс) код|растау код)`)
	cardDataPattern = regexp.MustCompile(`номер\p{L}* (?:вашей )?карт|данные карт|срок действия|карту для (?:зачислен|получен|возврат)|(?:^|[^\p{L}])(?:cvv2?|cvc2?)(?:[^\p{L}]|$)|` +
		`card (?:number|details|data)|(?:with|your) (?:credit |debit |payment )?card(?:[^\p{L}]|$)|expiration date|` +
		`карта (?:нөмірі|деректері)`)
)

func smsCodeRequest(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	c := askedFor(fullText(in), smsCodePattern)
	if c == "" {
		return nil, nil
	}
	return []domain.Signal{signals.New(IDSMSCodeRequest, domain.CategoryContent, 12, 0.85, c, in.Lang)}, nil
}

func cardDataRequest(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	c := askedFor(fullText(in), cardDataPattern)
	if c == "" {
		return nil, nil
	}
	return []domain.Signal{signals.New(IDCardDataRequest, domain.CategoryContent, 12, 0.8, c, in.Lang)}, nil
}
