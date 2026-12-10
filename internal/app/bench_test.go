package app

import (
	"context"
	"testing"

	"github.com/rs/zerolog"

	"github.com/phishlens/phishlens/internal/config"
	"github.com/phishlens/phishlens/internal/domain"
)

// BenchmarkOfflineText measures one analysis without storage, network or LLM, the unit
// behind the latency gate in performance_test.go.
func BenchmarkOfflineText(b *testing.B) {
	cfg := config.Default()
	cfg.Analysis.DataDir, cfg.Analysis.BrandsFile, cfg.Analysis.WeightsFile, cfg.Analysis.PromptsDir = "", "", "", ""
	a, err := New(context.Background(), cfg, zerolog.Nop(), Options{Offline: true, NoStore: true})
	if err != nil {
		b.Fatal(err)
	}
	input := []byte("From: security@example.test\nSubject: срочно подтвердите доступ\n\nОткройте https://login.example.test и подтвердите код.")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := a.Analyzer.Analyze(context.Background(), Request{Kind: domain.KindText, Data: input, NoStore: true}); err != nil {
			b.Fatal(err)
		}
	}
}
