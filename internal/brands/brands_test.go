package brands

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/phishlens/phishlens/data"
	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/parse"
	"github.com/phishlens/phishlens/internal/refdata"
)

func matcher(t *testing.T) *Matcher {
	t.Helper()
	f, err := data.FS.Open("brands.yaml")
	require.NoError(t, err)
	defer f.Close()
	list, err := Load(f)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(list), 100)
	rd, err := refdata.Load(data.FS, "")
	require.NoError(t, err)
	m := NewMatcher(list, rd.Homoglyphs)
	m.SetFreeMail(rd.FreeMailDomains)
	return m
}

// A brand can be claimed (display name, lookalike) or merely mentioned; only the
// first is impersonation.
func TestMatchClaimVersusMention(t *testing.T) {
	m := matcher(t)
	cases := []struct {
		name, from, subject, body string
		wantBrand, wantMethod     string
	}{
		{"display name claims the brand", "Kaspi Bank <info@random.example>", "", "", "Kaspi", MethodDisplay},
		{"display name on a public mailbox", "Kaspi Bank <kaspi.support@yandex.kz>", "", "", "Kaspi", MethodDisplay},
		{"declined Cyrillic brand name", "От Билайна <a@random.example>", "", "", "Beeline Kazakhstan", MethodDisplay},
		{"mention in the body", "Мадина <m@company.example>", "Обед", "скиньте мне на Kaspi", "Kaspi", MethodKeyword},
		{"typo domain of a named brand", "Служба <a@kaspii.kz>", "Kaspi", "", "Kaspi", MethodSimilarity},
		{"spelling neighbour, brand not named", "Ольга <o@stream.example>", "Макеты", "", "", ""},
		{"common word in a private domain", "Tom <tom@slack.net>", "Goodbye", "see you", "", ""},
		{"common word when the brand is named", "Slack <a@slack-invite.example>", "Join Slack", "", "Slack", "typosquat"},
		{"person on a public mailbox", "Ольга <o@yandex.kz>", "Привет", "", "", ""},
		{"ordinary words that resemble brands", "Данияр <d@company.example>", "Активные задачи", "активировать метаданные, включить доступ, рахмет, крыша, салық", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mail := &domain.ParsedMail{From: parse.ParseAddress(tc.from), Subject: tc.subject, TextBody: tc.body}
			got := m.Match(mail)
			if tc.wantBrand == "" {
				require.Nil(t, got, "%+v", got)
				return
			}
			require.NotNil(t, got)
			require.Equal(t, tc.wantBrand, got.Name)
			require.Equal(t, tc.wantMethod, got.Method)
			require.False(t, got.Official)
		})
	}
}

// D-04 table: lookalike vs official vs unrelated.
func TestMatchDomain(t *testing.T) {
	m := matcher(t)
	cases := []struct {
		host         string
		wantBrand    string
		wantOfficial bool
	}{
		// official
		{"kaspi.kz", "Kaspi", true},
		{"mail.kaspi.kz", "Kaspi", true},
		{"notify.kaspi.kz", "Kaspi", true},
		{"halykbank.kz", "Halyk Bank", true},
		{"egov.kz", "eGov", true},
		{"microsoft.com", "Microsoft", true},
		// typosquat / brand token on a foreign domain
		{"kaspi-secure-login.com", "Kaspi", false},
		{"kaspi.bank-verify.top", "Kaspi", false},
		{"halyk.secure-login.ru", "Halyk Bank", false},
		{"egov-kz.site", "eGov", false},
		{"login-kaspi.xyz", "Kaspi", false},
		{"beeline-bonus.click", "Beeline Kazakhstan", false},
		// Damerau-Levenshtein ≤ 2
		{"kaspii.kz", "Kaspi", false},
		{"halykbnak.kz", "Halyk Bank", false},
		{"paypa1.com", "PayPal", false},
		{"micros0ft.com", "Microsoft", false},
		// homoglyphs (cyrillic а/р/с)
		{"kаspi.kz", "Kaspi", false},
		{"раypal.com", "PayPal", false},
		// unrelated
		{"company.kz", "", false},
		{"gmail.com", "", false},
		{"example.com", "", false},
		{"news.ycombinator.com", "", false},
		{"bank.kz", "", false},
		// generic words from official domains (market.kz, office.com) identify nobody
		{"office-market.kz", "", false},
		{"home-credit-consult.kz", "", false},
		{"city-telecom.kz", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			name, official, method, score := m.MatchDomain(tc.host)
			require.Equal(t, tc.wantBrand, name, "method=%s score=%.2f", method, score)
			require.Equal(t, tc.wantOfficial, official)
			if name != "" {
				require.Greater(t, score, 0.0)
			}
		})
	}
}

func TestMatchTextAndMail(t *testing.T) {
	m := matcher(t)
	name, score := m.MatchText("Ваш аккаунт Kaspi Gold заблокирован", "подтвердите данные в Kaspi.kz")
	require.Equal(t, "Kaspi", name)
	require.Greater(t, score, 0.5)

	name, _ = m.MatchText("Weekly digest", "nothing branded here")
	require.Equal(t, "", name)

	mail := &domain.ParsedMail{
		From:    parse.ParseAddress(`"Kaspi" <security@kaspi-secure.top>`),
		Subject: "Срочно",
		Links:   []domain.Link{{Href: "http://kaspi-secure.top/x", Domain: "kaspi-secure.top"}},
	}
	bm := m.Match(mail)
	require.NotNil(t, bm)
	require.Equal(t, "Kaspi", bm.Name)
	require.False(t, bm.Official)
	require.True(t, strings.HasPrefix(bm.Method, "typosquat") || bm.Method == "domain_similarity", bm.Method)

	mail = &domain.ParsedMail{From: parse.ParseAddress("noreply@halykbank.kz")}
	bm = m.Match(mail)
	require.NotNil(t, bm)
	require.True(t, bm.Official)
	require.Equal(t, "domain", bm.Method)
}

func TestCustomBrand(t *testing.T) {
	m := matcher(t)
	m.Add(Brand{Name: "Acme KZ", Domains: []string{"acme.kz"}, Keywords: []string{"acme"}, OrgID: "org1"})
	name, official, _, _ := m.MatchDomain("acme.kz")
	require.Equal(t, "Acme KZ", name)
	require.True(t, official)
	name, official, _, _ = m.MatchDomain("acme-portal.com")
	require.Equal(t, "Acme KZ", name)
	require.False(t, official)
}
