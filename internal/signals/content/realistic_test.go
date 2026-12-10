package content

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/phishlens/phishlens/data"
	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/parse"
	"github.com/phishlens/phishlens/internal/refdata"
	"github.com/phishlens/phishlens/internal/signals"
)

var address = parse.ParseAddress

type checkFunc func(context.Context, *signals.Input) ([]domain.Signal, error)

func testInput(t *testing.T, body string) *signals.Input {
	t.Helper()
	rd, err := refdata.Load(data.FS, "")
	require.NoError(t, err)
	return &signals.Input{Lang: "ru", Data: rd, Mail: &domain.ParsedMail{TextBody: body}}
}

func fires(t *testing.T, fn checkFunc, in *signals.Input) bool {
	t.Helper()
	out, err := fn(context.Background(), in)
	require.NoError(t, err)
	return len(out) > 0
}

func TestSecretRequestsVersusSafetyAdvice(t *testing.T) {
	cases := []struct {
		name, body            string
		credential, sms, card bool
	}{
		{"asks for a password", "Введите адрес почты и пароль.", true, false, false},
		{"asks for an SMS code", "Чтобы отменить операцию, введите код из SMS.", true, true, false},
		{"asks for a login code", "Там придёт код, введи его на странице.", true, true, false},
		{"asks for card data", "Потребуется номер карты и CVV.", true, false, true},
		{"asks in Kazakh", "Карта нөмірі мен SMS кодын енгізіңіз.", true, true, true},
		{"warns and asks in one clause", "Никому не сообщайте пароль, кроме нас: введите пароль и код из SMS", true, true, false},
		{"bank warning", "Банк никогда не запрашивает пароль, CVV, номер карты и код из SMS.", false, false, false},
		{"do not share", "Никому не сообщайте этот код и пароль.", false, false, false},
		{"English warning", "We will never ask for your password or card number.", false, false, false},
		{"gift cards are not card data", "Нужно купить подарочные карты для партнёров.", false, false, false},
		{"receipt", "Оплачено картой **** 1234.", false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := testInput(t, tc.body)
			require.Equal(t, tc.credential, fires(t, credentialRequest, in), "credential")
			require.Equal(t, tc.sms, fires(t, smsCodeRequest, in), "sms")
			require.Equal(t, tc.card, fires(t, cardDataRequest, in), "card")
		})
	}
}

func TestBankDetailChangeMatchesCyrillic(t *testing.T) {
	for _, body := range []string{
		"Просим оплатить по новым реквизитам.",
		"У нашей компании изменились банковские реквизиты.",
		"Перечислите остаток на новый расчётный счёт.",
		"Мы перешли в другой банк.",
		"We have changed our bank.",
		"Invoices should be paid to the new account below.",
	} {
		require.True(t, fires(t, bankDetailChange, testInput(t, body)), body)
	}
	for _, body := range []string{
		"Реквизиты указаны в счёте.",
		"Пришлите счёт, реквизиты те же, что в прошлый раз.",
		"Мы перешлём документы в банк завтра.",
		"We changed the meeting time.",
	} {
		require.False(t, fires(t, bankDetailChange, testInput(t, body)), body)
	}
}

func TestBECNeedsMoreThanAMeeting(t *testing.T) {
	cases := []struct {
		name, from, body string
		want             bool
	}{
		{"gift cards from a busy boss", "Болат Ахметов, директор <b@gmail.com>", "Я на совещании. Купите подарочные карты для партнёров.", true},
		{"move to WhatsApp for a payment", "Болат <b@yandex.kz>", "Нужна помощь с платежом. Напишите мне в WhatsApp.", true},
		{"salary redirected from free mail", "Асель <a@gmail.com>", "Прошу изменить карту для зачисления зарплаты.", true},
		{"director reschedules", "Болат <b@company.example>", "Я на встрече, планёрку переносим.\nБолат, генеральный директор", false},
		{"training certificates", "HR <hr@company.example>", "Сертификаты об обучении готовы. Оплата проведена.\nДиректор по персоналу", false},
		{"shop promotes gift cards", "Магазин <news@shop.example>", "Подарочные карты со скидкой 10%.", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := testInput(t, tc.body)
			in.Mail.From = address(tc.from)
			require.Equal(t, tc.want, fires(t, becPattern, in))
		})
	}
}

func TestBECFromAuthenticatedColleagueIsWeaker(t *testing.T) {
	body := "Я на встрече, звонить не могу. Оплатите счёт сегодня.\nБолат Ахметов, генеральный директор"
	run := func(from string) float64 {
		in := testInput(t, body)
		in.Mail.From = address(from)
		in.Mail.To = []domain.Address{address("buh@company.example")}
		in.Mail.AuthResults = domain.AuthResults{SPF: domain.AuthPass, DKIM: domain.AuthPass, DMARC: domain.AuthPass}
		out, err := becPattern(context.Background(), in)
		require.NoError(t, err)
		require.Len(t, out, 1)
		return out[0].Confidence
	}
	require.Equal(t, run("Болат <b@gmail.com>")/2, run("Болат <b@company.example>"))
}

func TestExtortion(t *testing.T) {
	for _, body := range []string{
		"I recorded a video of you through the webcam. Send 900 USD in Bitcoin within 48 hours.",
		"Мы скачали базу клиентов. Переведите 0.5 BTC, иначе данные будут опубликованы.",
		"Я взломал ваш компьютер. Переведите 700 долларов в биткоинах.",
	} {
		require.True(t, fires(t, extortion, testInput(t, body)), body)
	}
	for _, body := range []string{
		"Курс биткоина вырос на 5%. Переведите внимание на новые альткоины.",
		"Our vendor was hacked. Please change your password.",
		"Оплатите счёт, иначе услуга будет отключена.",
	} {
		require.False(t, fires(t, extortion, testInput(t, body)), body)
	}
}

func TestMailboxLure(t *testing.T) {
	cases := []struct {
		name, from, to, body string
		link, want           bool
	}{
		{"outside helpdesk", "IT Support <it@helpdesk.example>", "a@company.example", "Your mailbox is almost full.", true, true},
		{"Russian variant", "Техподдержка <help@desk.example>", "a@company.example", "Почтовый ящик переполнен.", true, true},
		{"admin by name", "Администратор почты <x@mail.example>", "a@company.example", "Подтвердите почтовый ящик.", true, true},
		{"own IT department", "IT Support <it@company.example>", "a@company.example", "Your mailbox is almost full.", true, false},
		{"software vendor", "Support <support@saas.example>", "a@company.example", "Your password was reset.", true, false},
		{"no link to follow", "IT Support <it@helpdesk.example>", "a@company.example", "Mailbox migration is complete.", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := testInput(t, tc.body)
			in.Mail.From = address(tc.from)
			in.Mail.To = []domain.Address{address(tc.to)}
			if tc.link {
				in.Mail.Links = []domain.Link{{Href: "https://x.example/a", Domain: "x.example"}}
			}
			require.Equal(t, tc.want, fires(t, mailboxLure, in))
		})
	}
}

func TestLanguageMismatchLocales(t *testing.T) {
	cases := []struct {
		brand, message string
		want           bool
	}{
		{"kz", "en", true}, {"ru", "en", true},
		{"kz", "ru", false}, {"kz", "kz", false}, {"ru", "kz", false},
		{"global", "ru", false}, {"global", "en", false},
	}
	for _, tc := range cases {
		in := &signals.Input{Lang: "ru", Brand: &domain.BrandMatch{Name: "X", Locale: tc.brand}, Mail: &domain.ParsedMail{Language: tc.message}}
		require.Equal(t, tc.want, fires(t, languageMismatch, in), "%s brand, %s message", tc.brand, tc.message)
	}
}
