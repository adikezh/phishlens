// Package brands loads data/brands.yaml and detects which brand a message
// belongs to or imitates (ТЗ §4.3): by sender domain, by link domains
// (typosquat / homoglyph / Damerau–Levenshtein ≤ 2) and by keywords.
// Logo pHash matching is supported for decoded inline images; colour matching
// remains an optional future signal.
package brands

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/corona10/goimagehash"
	"gopkg.in/yaml.v3"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/netutil"
	"github.com/phishlens/phishlens/internal/similarity"
	"github.com/phishlens/phishlens/internal/textmatch"
)

// Brand is one entry of brands.yaml (or a custom org brand, F-4.3.4).
type Brand struct {
	Name       string   `yaml:"name" json:"name"`
	Domains    []string `yaml:"domains" json:"domains"`
	ESPDomains []string `yaml:"esp_domains" json:"esp_domains,omitempty"`
	Keywords   []string `yaml:"keywords" json:"keywords,omitempty"`
	Locale     string   `yaml:"locale" json:"locale,omitempty"`
	Colors     []string `yaml:"colors" json:"colors,omitempty"`
	LogoPHash  string   `yaml:"logo_phash" json:"logo_phash,omitempty"`
	OrgID      string   `yaml:"-" json:"org_id,omitempty"` // "" = global

	tokens []string // distinctive labels, computed once when the matcher takes the brand
}

type file struct {
	Brands []Brand `yaml:"brands"`
}

// Load decodes brands.yaml.
func Load(r io.Reader) ([]Brand, error) {
	var f file
	if err := yaml.NewDecoder(r).Decode(&f); err != nil {
		return nil, fmt.Errorf("brands: decode: %w", err)
	}
	for i := range f.Brands {
		f.Brands[i].normalize()
	}
	return f.Brands, nil
}

func (b *Brand) normalize() {
	b.Name = strings.TrimSpace(b.Name)
	lower := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, s := range in {
			if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	b.Domains = lower(b.Domains)
	b.ESPDomains = lower(b.ESPDomains)
	b.Keywords = lower(b.Keywords)
}

// labels are the brand's distinctive tokens: name words ≥ 4 chars and the SLD of each domain.
func (b *Brand) labels() []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.ToLower(s)
		if len([]rune(s)) >= 4 && !seen[s] && !stopLabel[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, w := range strings.Fields(strings.ToLower(b.Name)) {
		add(w)
	}
	for _, d := range b.Domains {
		if ls := netutil.Labels(netutil.RegistrableDomain(d)); len(ls) > 0 {
			add(ls[0])
		}
	}
	return out
}

// stopLabel are brand tokens too generic to indicate imitation on their own.
// They come from names ("First Credit") and from official domains (market.kz,
// office.com): any company may own office-market.kz without imitating anybody.
var stopLabel = map[string]bool{
	"bank": true, "mail": true, "cloud": true, "live": true, "meta": true, "post": true, "pay": true, "group": true,
	"kazakhstan": true, "national": true, "market": true, "office": true, "home": true, "credit": true, "city": true,
	"cargo": true, "exchange": true, "stock": true, "union": true, "western": true, "life": true, "telecom": true,
	"railways": true, "freedom": true, "pizza": true, "astana": true, "russia": true, "russian": true,
	"altyn": true, "alatau": true, "bereke": true, "otbasy": true, "qazaq": true, "temir": true, "zholy": true,
	"america": true, "american": true, "express": true, "standard": true, "wells": true, "online": true,
	"(government": true, "citizens)": true, "казахстан": true, "комитет": true, "правительство": true,
	"государственных": true, "доходов": true, "граждан": true, "госкорпорация": true,
}

// Matcher answers brand questions; safe for concurrent use.
type Matcher struct {
	mu         sync.RWMutex
	brands     []Brand
	homoglyphs map[rune]rune
	freeMail   map[string]struct{}
}

// SetFreeMail tells the matcher which sender domains hand out public mailboxes.
// yandex.kz belongs to Yandex, but a letter from somebody@yandex.kz is not from Yandex.
func (m *Matcher) SetFreeMail(domains map[string]struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.freeMail = domains
}

func (m *Matcher) publicMailbox(host string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.freeMail[strings.ToLower(host)]
	return ok
}

// NewMatcher builds a matcher.
func NewMatcher(list []Brand, homoglyphs map[rune]rune) *Matcher {
	m := &Matcher{homoglyphs: homoglyphs}
	for _, b := range list {
		m.Add(b)
	}
	return m
}

// Add registers a brand (used for custom org brands, F-4.3.4).
func (m *Matcher) Add(b Brand) {
	b.normalize()
	b.tokens = b.labels()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.brands {
		if strings.EqualFold(m.brands[i].Name, b.Name) && m.brands[i].OrgID == b.OrgID {
			m.brands[i] = b
			return
		}
	}
	m.brands = append(m.brands, b)
}

// Brands returns a copy sorted by name.
func (m *Matcher) Brands() []Brand {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := append([]Brand(nil), m.brands...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get returns a brand by name.
func (m *Matcher) Get(name string) (Brand, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, b := range m.brands {
		if strings.EqualFold(b.Name, name) {
			return b, true
		}
	}
	return Brand{}, false
}

// IsOfficial implements signals.BrandLookup.
func (m *Matcher) IsOfficial(brand, host string) bool {
	b, ok := m.Get(brand)
	if !ok {
		return false
	}
	return b.owns(host)
}

func (b *Brand) owns(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	for _, list := range [][]string{b.Domains, b.ESPDomains} {
		for _, d := range list {
			if host == d || strings.HasSuffix(host, "."+d) {
				return true
			}
		}
	}
	return false
}

// MatchDomain implements signals.BrandLookup: official → (name, true, "domain", 1);
// lookalike → (name, false, "typosquat"|"homoglyph"|"domain_similarity", score).
func (m *Matcher) MatchDomain(host string) (string, bool, string, float64) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", false, "", 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := range m.brands {
		if m.brands[i].owns(host) {
			return m.brands[i].Name, true, "domain", 1
		}
	}
	normalized := similarity.NormalizeHomoglyphs(host, m.homoglyphs)
	homoglyphChanged := normalized != host
	labels := netutil.Labels(normalized)
	reg := netutil.RegistrableDomain(normalized)
	sld := ""
	if ls := netutil.Labels(reg); len(ls) > 0 {
		sld = ls[0]
	}
	bestName, bestMethod, bestScore := "", "", 0.0
	for i := range m.brands {
		b := &m.brands[i]
		for _, bl := range b.tokens {
			// exact token inside a foreign domain: kaspi-bank-kz.com, halyk.secure-login.ru
			if similarity.ContainsToken(labels, bl) {
				method, score := "typosquat", 0.95
				if homoglyphChanged {
					method = "homoglyph"
				} else if registered, _, _ := strings.Cut(reg, "."); registered == bl {
					// paypal.co.uk may be the brand's own regional site as well as a fake
					method, score = MethodOtherZone, 0.5
				}
				if score > bestScore {
					bestName, bestMethod, bestScore = b.Name, method, score
				}
				continue
			}
			if len([]rune(sld)) < 5 || len([]rune(bl)) < 5 {
				continue
			}
			// short labels tolerate one edit, long ones two ("bank" vs "eubank" must not match)
			maxDist := 1
			if len([]rune(bl)) >= 8 {
				maxDist = 2
			}
			if gap := utf8.RuneCountInString(sld) - utf8.RuneCountInString(bl); gap > maxDist || gap < -maxDist {
				continue // the distance is at least the difference in length
			}
			if d := similarity.DamerauLevenshtein(sld, bl); d > 0 && d <= maxDist {
				score := 1 - float64(d)/float64(len([]rune(bl)))
				method := MethodSimilarity
				if homoglyphChanged {
					method = "homoglyph"
				}
				if score > bestScore {
					bestName, bestMethod, bestScore = b.Name, method, score
				}
			}
		}
	}
	if bestName == "" {
		return "", false, "", 0
	}
	return bestName, false, bestMethod, bestScore
}

// Mentions reports whether the message names the brand anywhere a reader sees it.
func (m *Matcher) Mentions(brand string, mail *domain.ParsedMail) bool {
	b, ok := m.Get(brand)
	if !ok || mail == nil {
		return false
	}
	return b.namedIn(strings.ToLower(mail.From.Display + "\n" + mail.Subject + "\n" + mail.Text()))
}

func (b *Brand) namedIn(text string) bool {
	if textmatch.HasName(text, strings.ToLower(b.Name)) {
		return true
	}
	for _, kw := range b.Keywords {
		if textmatch.HasName(text, kw) {
			return true
		}
	}
	return false
}

// matchDisplay finds a brand the sender claims to be in the display name. This is
// an identity claim, unlike a mention in the body.
func (m *Matcher) matchDisplay(display string) string {
	display = strings.ToLower(display)
	if strings.TrimSpace(display) == "" {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := range m.brands {
		if m.brands[i].namedIn(display) {
			return m.brands[i].Name
		}
	}
	return ""
}

// MatchText finds the brand most referenced by keywords in subject/body.
func (m *Matcher) MatchText(subject, body string) (string, float64) {
	text := strings.ToLower(subject + "\n" + body)
	if strings.TrimSpace(text) == "" {
		return "", 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	bestName, bestHits := "", 0
	for i := range m.brands {
		hits := 0
		for _, kw := range m.brands[i].Keywords {
			if textmatch.HasName(text, kw) {
				hits++
			}
		}
		if hits > bestHits {
			bestName, bestHits = m.brands[i].Name, hits
		}
	}
	if bestHits == 0 {
		return "", 0
	}
	return bestName, min(1, float64(bestHits)/2)
}

// Methods of domain.BrandMatch that callers distinguish.
const (
	MethodSimilarity = "domain_similarity" // close spelling only; weak unless the brand is also named
	MethodOtherZone  = "other_zone"        // the exact name in a zone we do not know as the brand's
	MethodDisplay    = "display_name"      // the sender calls itself the brand
	MethodKeyword    = "keyword"           // the body merely mentions the brand
)

// Match decides which brand a message belongs to / imitates (F-4.3.2). Order:
// official sender → claims of identity (lookalike sender, display name, lookalike
// link, logo) → a plain mention in the text.
func (m *Matcher) Match(mail *domain.ParsedMail) *domain.BrandMatch {
	if mail == nil {
		return nil
	}
	public := m.publicMailbox(mail.From.Domain)
	found := func(name, method string, score float64) *domain.BrandMatch {
		return &domain.BrandMatch{Name: name, Locale: m.locale(name), Method: method, Score: score, Official: !public && m.IsOfficial(name, mail.From.Domain)}
	}
	if !public {
		if name, _, method, score := m.MatchDomain(mail.From.Domain); name != "" && m.Credible(name, method, mail) {
			return found(name, method, score)
		}
	}
	if name := m.matchDisplay(mail.From.Display); name != "" {
		return found(name, MethodDisplay, 1)
	}
	for _, host := range mail.LinkDomains() {
		if name, official, method, score := m.MatchDomain(host); name != "" && !official && m.Credible(name, method, mail) {
			return found(name, "link_"+method, score)
		}
	}
	if name, score := m.matchLogo(mail.Images); name != "" {
		return found(name, "logo", score)
	}
	// Corporate palettes repeat: half of all logos are some shade of blue. A colour
	// only supports a brand that the message also names.
	if name, score := m.matchColor(mail.Images); name != "" && m.Mentions(name, mail) {
		return found(name, "color", score)
	}
	if name, score := m.MatchText(mail.Subject, mail.Text()); name != "" {
		return found(name, MethodKeyword, score)
	}
	return nil
}

// Credible filters out accidental spelling neighbours ("stream" vs "steam"): edit
// distance alone counts only when the message names the brand.
func (m *Matcher) Credible(name, method string, mail *domain.ParsedMail) bool {
	if method != MethodSimilarity && !commonWordBrand[name] {
		return true
	}
	return m.Mentions(name, mail)
}

// commonWordBrand lists brands whose name is an ordinary word or surname. Such a word
// in somebody's domain (slack.net, zoom-foto.kz) means nothing until the message also
// speaks about the brand.
var commonWordBrand = map[string]bool{
	"Slack": true, "Steam": true, "Apple": true, "Visa": true, "Uber": true, "Bolt": true, "Zoom": true, "Stripe": true,
	"Meta": true, "Magnum": true, "Norton": true, "ForteBank": true, "Booking.com": true, "Chase": true, "Intuit": true,
}

func (m *Matcher) matchColor(images []domain.InlineImage) (string, float64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	bestName, best := "", 0.0
	for _, img := range images {
		for _, observed := range img.Colors {
			or, og, ob, ok := parseHexColor(observed)
			if !ok {
				continue
			}
			for i := range m.brands {
				for _, expected := range m.brands[i].Colors {
					er, eg, eb, ok := parseHexColor(expected)
					if !ok {
						continue
					}
					distance := math.Sqrt(float64((or-er)*(or-er) + (og-eg)*(og-eg) + (ob-eb)*(ob-eb)))
					if distance > 70 {
						continue
					}
					score := 1 - distance/441
					if score > best {
						bestName, best = m.brands[i].Name, score
					}
				}
			}
		}
	}
	return bestName, best
}

func parseHexColor(value string) (int, int, int, bool) {
	value = strings.TrimPrefix(strings.TrimSpace(value), "#")
	if len(value) != 6 {
		return 0, 0, 0, false
	}
	parsed, err := strconv.ParseUint(value, 16, 24)
	if err != nil {
		return 0, 0, 0, false
	}
	return int(parsed >> 16), int((parsed >> 8) & 0xff), int(parsed & 0xff), true
}

func (m *Matcher) matchLogo(images []domain.InlineImage) (string, float64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	bestName, best := "", 0.0
	for _, img := range images {
		if img.PHash == "" {
			continue
		}
		observed, err := goimagehash.ImageHashFromString(img.PHash)
		if err != nil {
			continue
		}
		for i := range m.brands {
			if m.brands[i].LogoPHash == "" {
				continue
			}
			logo, err := goimagehash.ImageHashFromString(m.brands[i].LogoPHash)
			if err != nil {
				continue
			}
			distance, err := observed.Distance(logo)
			if err != nil || distance > 8 {
				continue
			}
			score := 1 - float64(distance)/64
			if score > best {
				bestName, best = m.brands[i].Name, score
			}
		}
	}
	return bestName, best
}

func (m *Matcher) locale(name string) string {
	b, ok := m.Get(name)
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(strings.SplitN(b.Locale, "-", 2)[0]))
}
