package content

import "regexp"

// Patterns run on normalised text (lower case, ё → е).
var (
	// the sender's display name is an internal department
	reHelpdeskName = regexp.MustCompile(`(?:^|[^\p{L}])(?:it|ит|айти)[- ]?(?:support|desk|help|service|team|отдел|служб|поддержк|департамент)|help ?desk|service desk|mail ?(?:admin|support|service)|webmaster|postmaster|` +
		`system administrator|техподдержк|техническ\p{L}+ поддержк|служба поддержки|системн\p{L}+ администратор|администратор почт|it бөлімі|қолдау қызметі|` +
		`отдел кадров|кадров\p{L}+ служб|(?:^|[^\p{L}])hr(?:[^\p{L}]|$)|human resources|кадр бөлімі|служба безопасности|security team`)
	// and it speaks about the reader's mailbox or work account
	reWorkAccount = regexp.MustCompile(`mailbox|webmail|mail server|your e-?mail account|outlook web|почтов\p{L}+ (?:ящик|сервер|учет|систем)|пошта жәшігі|` +
		`(?:корпоративн|рабоч)\p{L}+ (?:почт|логин|парол|учетн)|(?:work|corporate) (?:e-?mail|account|login|password)`)
)
