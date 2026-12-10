package link

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/phishlens/phishlens/data"
	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/refdata"
	"github.com/phishlens/phishlens/internal/signals"
)

func TestRiskyDownload(t *testing.T) {
	rd, err := refdata.Load(data.FS, "")
	require.NoError(t, err)
	cases := []struct {
		name, href, body string
		want             float64
	}{
		{"installer", "https://it.example/files/client.msi", "", 0.9},
		{"script with a query", "https://x.example/a.js?id=1", "", 0.9},
		{"archive with its password", "https://x.example/akt.zip", "Пароль к архиву 2026.", 1},
		{"archive", "https://x.example/release-4.3.zip", "Changelog is online.", 0.4},
		{"web page", "https://x.example/index.html", "", 0},
		{"domain in .com", "https://example.com", "", 0},
		{"document", "https://x.example/report.pdf", "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := &signals.Input{Lang: "ru", Data: rd, Mail: &domain.ParsedMail{
				TextBody: tc.body, Links: []domain.Link{{Href: tc.href, Domain: "x.example"}},
			}}
			out, err := riskyDownload(context.Background(), in)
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
