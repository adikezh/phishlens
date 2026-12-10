package textmatch

import "testing"

func TestHasStem(t *testing.T) {
	cases := []struct {
		text, term string
		want       bool
	}{
		{"нужно оплатить счет", "оплат", true},
		{"срочно ответьте", "срочно", true},
		{"введите otp", "otp", true},
		{"(cvv) код", "cvv", true},
		{"бессрочно", "срочно", false},
		{"wireless network", "wire", false},
		{"otpravka", "otp", false},
		{"", "otp", false},
		{"текст", "", false},
	}
	for _, c := range cases {
		if got := HasStem(c.text, c.term); got != c.want {
			t.Errorf("HasStem(%q, %q) = %v, want %v", c.text, c.term, got, c.want)
		}
	}
}

func TestHasName(t *testing.T) {
	cases := []struct {
		text, name string
		want       bool
	}{
		{"скиньте на kaspi", "kaspi", true},
		{"оплатите билайном", "билайн", true},
		{"приложение «каспи»", "каспи", true},
		{"сайт kaspi.kz", "kaspi.kz", true},
		{"включите содержимое", "вк", false},
		{"metadata export", "meta", false},
		{"steaming hot", "steam", false},
		{"билайнеры города", "билайн", false},
	}
	for _, c := range cases {
		if got := HasName(c.text, c.name); got != c.want {
			t.Errorf("HasName(%q, %q) = %v, want %v", c.text, c.name, got, c.want)
		}
	}
}
