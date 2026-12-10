package link

import (
	"context"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/signals"
)

var (
	archiveDownload = map[string]bool{"zip": true, "rar": true, "7z": true, "iso": true, "img": true, "cab": true, "gz": true}
	// reArchivePassword: the password travels next to the link so that scanners
	// cannot open the archive.
	reArchivePassword = regexp.MustCompile(`(?i)(?:пароль|password|құпия ?сөз)[^.!?\n]{0,40}(?:архив|файл|archive|file|zip|мұрағат)|(?:архив|archive|zip)[^.!?\n]{0,40}(?:пароль|password)`)
)

// Links that download a file able to carry code: the same risk as an attachment
// (A-01/A-02), moved behind a URL to get past attachment filters.
func riskyDownload(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	if in.Data == nil {
		return nil, nil
	}
	for _, l := range in.Mail.Links {
		u, err := url.Parse(l.Href)
		if err != nil {
			continue
		}
		ext := strings.ToLower(strings.TrimPrefix(path.Ext(u.Path), "."))
		_, runnable := in.Data.DangerousExts[ext]
		if ext == "html" || ext == "htm" || ext == "shtml" || ext == "com" {
			runnable = false // web pages, not downloads
		}
		conf := 0.0
		switch {
		case archiveDownload[ext] && reArchivePassword.MatchString(in.Mail.Text()):
			conf = 1
		case archiveDownload[ext]:
			conf = 0.4
		case runnable:
			conf = 0.9
		}
		if conf > 0 {
			return []domain.Signal{signals.New(IDRiskyDownload, domain.CategoryLink, 40, conf, l.Href, in.Lang, l.Domain, ext)}, nil
		}
	}
	return nil, nil
}
