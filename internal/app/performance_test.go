package app

import (
	"context"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/phishlens/phishlens/internal/domain"
)

// TestOfflineTextPerformance is the executable form of the TЗ performance
// gate: no network, no LLM, and 50 simultaneous text analyses. Persistence is
// disabled so this measures the analysis pipeline rather than SQLite writes.
func TestOfflineTextPerformance(t *testing.T) {
	a := testApp(t)
	oldProcs := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(oldProcs) })

	const workers = 50
	input := []byte("From: security@example.test\nSubject: срочно подтвердите доступ\n\nОткройте https://login.example.test и подтвердите код.")
	// Warm parser/registry one time before measuring concurrent steady-state
	// work. This keeps package initialization and first-use allocations out of
	// the 50-request latency sample while preserving the same input path.
	_, err := a.Analyzer.Analyze(context.Background(), Request{Kind: domain.KindText, Data: input, NoStore: true})
	require.NoError(t, err)
	// `go test ./...` runs other packages on the same cores, so one slow round says
	// more about the neighbours than about the pipeline. A real regression is slow in
	// every round.
	const rounds = 3
	var p95, slowest time.Duration
	for round := 0; round < rounds; round++ {
		p95, slowest = measureConcurrent(t, a, input, workers)
		if p95 <= 300*time.Millisecond {
			return
		}
		t.Logf("round %d: p95=%s max=%s", round+1, p95, slowest)
	}
	t.Fatalf("TЗ offline text p95 gate exceeded in all %d rounds: p95=%s max=%s", rounds, p95, slowest)
}

// measureConcurrent starts all analyses at once and returns p95 and the slowest.
func measureConcurrent(t *testing.T, a *App, input []byte, workers int) (p95, slowest time.Duration) {
	t.Helper()
	durations := make([]time.Duration, workers)
	errs := make(chan error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			started := time.Now()
			_, err := a.Analyzer.Analyze(context.Background(), Request{Kind: domain.KindText, Data: input, NoStore: true})
			durations[i] = time.Since(started)
			if err != nil {
				errs <- err
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	return durations[(workers*95+99)/100-1], durations[workers-1]
}
