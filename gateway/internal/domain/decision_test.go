package domain

import "testing"

// Protegge dall'errore più pericoloso: riordinare gli iota e trasformare lo zero value in Allow.
func TestZeroValuesAreSafe(t *testing.T) {
	var d Decision
	var l Label
	if d != Deny || d.Exposable() {
		t.Error("the zero Decision must be Deny and not exposable")
	}
	if l != LabelUnknown {
		t.Error("the zero Label must be LabelUnknown")
	}
	if !Allow.Exposable() || Quarantine.Exposable() || Deny.Exposable() {
		t.Error("only Allow may be exposable")
	}
}

func TestLabelRoundTrip(t *testing.T) {
	for _, l := range []Label{LabelUnknown, LabelBenign, LabelSuspicious, LabelMalicious} {
		got, ok := ParseLabel(l.String())
		if !ok || got != l {
			t.Errorf("ParseLabel(%q) = (%v, %v), want (%v, true)", l.String(), got, ok, l)
		}
	}
}

func TestDecisionRoundTrip(t *testing.T) {
	for _, d := range []Decision{Deny, Quarantine, Allow} {
		got, ok := ParseDecision(d.String())
		if !ok || got != d {
			t.Errorf("ParseDecision(%q) = (%v, %v), want (%v, true)", d.String(), got, ok, d)
		}
	}
}

func TestParseRejectsUnknownStrings(t *testing.T) {
	for _, s := range []string{"", "benign", "Benign", " BENIGN", "BENIGN\n", "MALICIOUS ", "ALLOW"} {
		if l, ok := ParseLabel(s); ok || l != LabelUnknown {
			t.Errorf("ParseLabel(%q) = (%v, %v), want (LabelUnknown, false)", s, l, ok)
		}
	}
	for _, s := range []string{"", "allow", "Allow", "ALLOW ", " DENY", "DENY\n", "PERMIT", "BENIGN"} {
		if d, ok := ParseDecision(s); ok || d != Deny {
			t.Errorf("ParseDecision(%q) = (%v, %v), want (Deny, false)", s, d, ok)
		}
	}
}
