package domainsig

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

func TestRecipientLookalike(t *testing.T) {
	rd, err := refdata.Load(data.FS, "")
	require.NoError(t, err)
	cases := []struct {
		name, from, to string
		want           float64 // confidence, 0 = no signal
	}{
		{"one typo", "boss@aidja.kz", "buh@aidia.kz", 0.95},
		{"swapped letters", "boss@compnay.example", "buh@company.example", 0.95},
		{"digit instead of a letter", "boss@c0mpany.example", "buh@company.example", 1},
		{"extra word", "boss@aidia-corp.com", "buh@aidia.kz", 0.7},
		{"same name, other zone", "boss@aidia.com", "buh@aidia.kz", 0.3},
		{"same organisation", "boss@aidia.kz", "buh@aidia.kz", 0},
		{"subdomain of the organisation", "boss@mail.aidia.kz", "buh@aidia.kz", 0},
		{"unrelated supplier", "info@office-market.kz", "buh@aidia.kz", 0},
		{"short name", "info@ta-trade.kz", "buh@ta.kz", 0},
		{"display name spells the recipient's domain", `"aidia.kz" <x@elsewhere.example>`, "buh@aidia.kz", 0.95},
		{"recipient on free mail", "info@gmail-promo.example", "someone@gmail.com", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := &signals.Input{Lang: "ru", Data: rd, Mail: &domain.ParsedMail{
				From: parse.ParseAddress(tc.from), To: []domain.Address{parse.ParseAddress(tc.to)},
			}}
			out, err := recipientLookalike(context.Background(), in)
			require.NoError(t, err)
			if tc.want == 0 {
				require.Empty(t, out)
				return
			}
			require.Len(t, out, 1)
			require.Equal(t, tc.want, out[0].Confidence)
		})
	}
}
