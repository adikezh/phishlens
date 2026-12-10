package content

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
)

// The wording below paraphrases patterns that dominate real phishing and are absent
// from real ordinary mail; see docs/corpus-provenance.md.

func fromOutside(t *testing.T, body string) *signals.Input {
	t.Helper()
	i := testInput(t, body)
	i.Mail.From = address("Service <info@elsewhere.example>")
	i.Mail.To = []domain.Address{address("a@company.example")}
	return i
}

func TestAccountAction(t *testing.T) {
	for _, body := range []string{
		"Please verify your account to continue.",
		"You must update your billing information.",
		"Click to re-validate your mailbox.",
		"Подтвердите учётную запись, чтобы продолжить.",
		"Обновите данные карты.",
		"Аккаунтыңызды растаңыз.",
	} {
		require.True(t, fires(t, accountAction, fromOutside(t, body)), body)
	}
	for _, body := range []string{
		"We will never ask you to confirm your password.",
		"Your booking is confirmed.",
		"I updated the report, please have a look.",
		"Никогда не подтверждайте данные карты по телефону.",
		"Обновили прайс, смотрите вложение.",
	} {
		require.False(t, fires(t, accountAction, fromOutside(t, body)), body)
	}
}

func TestMailboxStateNeedsNoHelpdeskName(t *testing.T) {
	for _, body := range []string{
		"Your mailbox is almost full. Click here to upgrade.",
		"Your web-mail account will expire in 10 days, kindly update below.",
		"Your incoming messages have been placed on hold. Click to release them.",
		"Password for a@company.example is due to expire. Use the button below.",
		"Ваш почтовый ящик переполнен. Перейдите по ссылке.",
	} {
		require.True(t, fires(t, mailboxLure, fromOutside(t, body)), body)
	}
	inside := testInput(t, "Your mailbox is almost full. Click here to upgrade.")
	inside.Mail.From, inside.Mail.To = address("IT <it@company.example>"), []domain.Address{address("a@company.example")}
	require.False(t, fires(t, mailboxLure, inside))
	require.False(t, fires(t, mailboxLure, fromOutside(t, "I cleaned up my mailbox filters yesterday, click rates look fine.")))
}

func TestGreetingByAddress(t *testing.T) {
	in := fromOutside(t, "Dear a@company.example,\nyour files are ready.")
	require.True(t, fires(t, genericGreeting, in))
	require.False(t, fires(t, genericGreeting, fromOutside(t, "Dear Asel,\nyour files are ready.")))
	named := fromOutside(t, "Files are ready.")
	named.Mail.Subject = "Verify your a@company.example account"
	require.True(t, fires(t, genericGreeting, named))
}

func TestAdvanceFee(t *testing.T) {
	require.True(t, fires(t, advanceFee, fromOutside(t, "I am the widow of a late client who left 8.2 million USD. He died without next of kin. I need your assistance, this is confidential.")))
	require.True(t, fires(t, advanceFee, fromOutside(t, "Покойный клиент оставил наследство 5 миллионов долларов. Ответьте, это конфиденциально.")))
	require.False(t, fires(t, advanceFee, fromOutside(t, "The company reported revenue of 8.2 million USD this quarter.")))
	require.False(t, fires(t, advanceFee, fromOutside(t, "Нотариус ждёт вас по делу о наследстве 19 сентября.")))
}

func TestTextObfuscation(t *testing.T) {
	hidden := string(rune(0x00AD)) // soft hyphen
	require.True(t, fires(t, textObfuscation, fromOutside(t, "Pass"+hidden+"word is d"+hidden+"ue to ex"+hidden+"pire")))
	cyrO := string(rune(0x043E)) // Cyrillic "o" inside Latin words
	require.True(t, fires(t, textObfuscation, fromOutside(t, "Y"+cyrO+"ur acc"+cyrO+"unt will be l"+cyrO+"cked")))
	for _, body := range []string{
		"IT-отдел обновил web-страницу и SMS-рассылку.",
		"Один c" + "чёт с латинской буквой.",
		"Plain English text with nothing hidden.",
	} {
		require.False(t, fires(t, textObfuscation, fromOutside(t, body)), body)
	}
	require.Equal(t, "password", norm("Pass"+hidden+"word"), "dictionaries see the word as the reader does")
}

func TestUnexpectedMoney(t *testing.T) {
	for _, body := range []string{
		"Your parcel is on hold, the shipping cost has not been paid. Click to pay.",
		"Вам назначена единовременная выплата. Перейдите по ссылке.",
		"Посылка прибыла, необходимо доплатить 350 тенге. Нажмите здесь.",
		"Сізге 85 000 теңге төлем тағайындалды. Сілтеме төменде.",
	} {
		require.True(t, fires(t, unexpectedMoney, fromOutside(t, body)), body)
	}
	for _, body := range []string{
		"Your shipment was delivered on 14 September.",
		"Оплата при получении, картой или наличными.",
		"Возврат по заказу оформлен, деньги поступят через 3 дня.",
	} {
		require.False(t, fires(t, unexpectedMoney, fromOutside(t, body)), body)
	}
}
