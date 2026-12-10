package content

import (
	"context"
	"regexp"
	"strings"

	"github.com/phishlens/phishlens/internal/domain"
	"github.com/phishlens/phishlens/internal/netutil"
	"github.com/phishlens/phishlens/internal/signals"
)

// The patterns below run on normalised text (lower case, ё → е). Their share in real
// phishing and in real ordinary mail is recorded in docs/corpus-provenance.md.
var (
	// "verify your account", "update your billing information", "подтвердите учётную запись"
	reAccountAction = regexp.MustCompile(`(?:^|[^\p{L}])(?:re-?)?(?:verify|validate|update|confirm|upgrade|restore|unlock|reactivate)(?:[^\p{L}][^.!?\n]{0,50})?[^\p{L}]your?[^\p{L}][^.!?\n]{0,40}?(?:account|information|identity|mailbox|e-?mail|profile|password|details|records)|` +
		`(?:подтверди|обнови|верифицир|восстанови|активируй|разблокируй)\p{L}*[^.!?\n]{0,50}?(?:учетн\p{L}+ запис|аккаунт|личн\p{L}+ (?:данн|кабинет)|данны|профил|почт|личность|карт)|` +
		`(?:аккаунт|тіркелгі|деректер|жеке кабинет|картаңыз)\p{L}*[^.!?\n]{0,40}?(?:раста|жаңарт|белсендір|көрсет)`)

	// the state of somebody's mailbox: full, expiring, blocked, messages pending
	reMailboxState = regexp.MustCompile(`(?:mail ?box|web-?(?:e-?)?mail|e-?mail (?:account|storage|quota|version)|mail (?:quota|account|storage)|(?:incoming|pending|undelivered) (?:mail|message|e-?mail)s?)[^.!?\n]{0,80}(?:full|quota|exceed|expir|pending|deactivat|suspend|clos|upgrad|limit|block|delet|terminat|verif|validat|outdated|on hold|discontinu)|` +
		`(?:exceeded|reached|upgrade|verify|validate)[^.!?\n]{0,50}(?:mail ?box|web-?mail|mail quota|e-?mail (?:quota|storage))|` +
		`your[^.!?\n]{0,20}password[^.!?\n]{0,60}expir|password for [\w.+-]+@[\w.-]+[^!?\n]{0,30}expir|\d+ (?:new )?pending (?:mail|message|e-?mail)s?|` +
		`(?:почтов\p{L}+ ящик|ваш\p{L}* почт|входящи\p{L}+ (?:письм|сообщ))[^.!?\n]{0,80}(?:заполн|перепол|превы|истека|отключ|заблокир|удал|приостан|квот|лимит)|` +
		`(?:пошта жәшігі|поштаңыз)\p{L}*[^.!?\n]{0,60}(?:толды|бұғатта|жойыл|мерзімі)`)

	reCallToAction = regexp.MustCompile(`click|kindly|button below|link below|press here|upgrade now|verify now|attached file|follow (?:the|this) link|log ?in|sign in|нажмите|перейдите|пройдите по ссылке|войдите|сілтеме|басыңыз|кіріңіз`)

	// "Dear jose@monkey.org": a sender who knows the address and nothing else
	reAddressGreeting = regexp.MustCompile(`(?:^|\n)[\s>*]*(?:dear|hi|hello|attn:?|уважаем\p{L}+|здравствуйте,?|құрметті)\s+(?:user\s+)?[\w.+-]+@[\w.-]+`)
)

func callsToAction(in *signals.Input, text string) bool {
	return len(in.Mail.Links) > 0 || reCallToAction.MatchString(text)
}

// PressesAccount reports whether the message pushes the reader to do something with an
// account: confirm it, hand over its secrets, or save it from being closed.
func PressesAccount(in *signals.Input) bool {
	text := strings.Join(requestClauses(fullText(in)), "\n")
	if reAccountAction.MatchString(text) {
		return true
	}
	return in.Data != nil && callsToAction(in, text) && reOwnAccount.MatchString(text) &&
		(len(matchAll(text, pickCredential, in.Data.AllKeywords(), 1)) > 0 || len(matchAll(text, pickThreat, in.Data.AllKeywords(), 1)) > 0)
}

// reOwnAccount: the pressure concerns the reader's own account, card or data.
var reOwnAccount = regexp.MustCompile(`your (?:\p{L}+ ){0,2}(?:account|card|information|access|membership|profile|password)|ваш\p{L}* (?:\p{L}+ )?(?:аккаунт|карт|счет|учетн|данн|профил|кабинет|номер)|(?:картаңыз|аккаунтыңыз|шотыңыз|деректеріңіз)`)

// verifiedOfficial is a brand's own message that passed authentication. Without
// authentication an official address proves nothing: it is simply typed into From.
func verifiedOfficial(in *signals.Input) bool {
	return in.Brand != nil && in.Brand.Official && in.Mail.AuthResults.AllPass()
}

// C-02: "verify your account" and its relatives, the core of credential phishing.
func accountAction(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	m := reAccountAction.FindString(strings.Join(requestClauses(fullText(in)), "\n"))
	if m == "" || verifiedOfficial(in) || in.InternalSender() {
		return nil, nil
	}
	m = strings.Join(strings.Fields(m), " ")
	return []domain.Signal{signals.New(IDAccountAction, domain.CategoryContent, 25, 0.9, m, in.Lang, m)}, nil
}

// C-02: somebody outside the organisation reports on the reader's mailbox or work
// account ("ящик переполнен", "web-mail will expire") and asks to act. Only the
// organisation itself or its verified mail provider has a reason to write that.
func mailboxLure(_ context.Context, in *signals.Input) ([]domain.Signal, error) {
	m := in.Mail
	if m.From.Domain == "" || len(m.To) == 0 || verifiedOfficial(in) {
		return nil, nil
	}
	for _, to := range m.To {
		if netutil.SameRegistrable(to.Domain, m.From.Domain) {
			return nil, nil // really from inside
		}
	}
	text := fullText(in)
	if !callsToAction(in, text) {
		return nil, nil
	}
	what := reMailboxState.FindString(text)
	if what == "" && reHelpdeskName.MatchString(norm(m.From.Display)) {
		what = reWorkAccount.FindString(text)
	}
	if what == "" {
		return nil, nil
	}
	return []domain.Signal{signals.New(IDMailboxLure, domain.CategoryContent, 45, 0.9,
		m.From.String()+" | "+strings.Join(strings.Fields(what), " "), in.Lang, m.From.Domain)}, nil
}
