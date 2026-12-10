package content

import (
	"context"
	"regexp"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
)

// Patterns run on normalised text (lower case, ё → е).
var (
	reCrypto = regexp.MustCompile(`(?:^|[^\p{L}\d])(?:bitcoins?|btc|usdt|ethereum|monero|биткоин\p{L}*|биткойн\p{L}*|криптовалют\p{L}*|bc1[a-z0-9]{20,60}|0x[0-9a-f]{40})(?:[^\p{L}\d]|$)`)
	rePayUp  = regexp.MustCompile(`(?:^|[^\p{L}])(?:send|pay|transfer|переведи|переведите|отправь|отправьте|заплати|заплатите|оплатите|аударыңыз|төлеңіз)(?:[^\p{L}]|$)`)
	reHarm   = regexp.MustCompile(`recorded (?:a video|you)|webcam|all your contacts|access to your (?:device|computer|account)|hacked|will be (?:published|leaked)|i will (?:publish|send)|ddos|` +
		`взлом|веб-?камер|ваши контакты|вашим контактам|будут опубликован|опубликуем|скачали базу|зашифрова|записал\p{L}* (?:вас|видео)|` +
		`жарияла|бұзып кірд`)
)

// Extortion: a threat of exposure or damage plus a demand to pay in cryptocurrency.
// All three parts are required, so crypto newsletters and breach notices stay quiet.
func extortion(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	text := fullText(in)
	harm := reHarm.FindString(text)
	if harm == "" || !reCrypto.MatchString(text) || !rePayUp.MatchString(text) {
		return nil, nil
	}
	return []domain.Signal{signals.New(IDExtortion, domain.CategoryContent, 60, 0.95, harm, in.Lang, harm)}, nil
}
