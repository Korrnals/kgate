package policy

// doctrine_test.go — the owner doctrine 26.12 (memory card 9092bdce) as a
// resolution table: explicit > segment > default. The "none" sentinel is an
// unbind act and INHERITS the segment (K7 field act 25.12); only a missing
// segment policy falls to the default table. Regressions here protect every
// consumer surface (daemon exit pre-pass/configgen, deploy, client screens).

import "testing"

func TestResolveDevicePolicy_Table(t *testing.T) {
	const noSeg = "" // segment without a declared policy
	cases := []struct {
		name    string
		dev     string
		seg     string
		wantEff string
		wantLeg PolicySource
	}{
		// explicit legs — senior to any segment policy
		{"explicit VPN beats segment", PolicyVPN, PolicyVPN, PolicyVPN, SourceExplicit},
		{"explicit VPN beats NO-VPN segment", PolicyVPN, PolicyNoVPN, PolicyVPN, SourceExplicit},
		{"explicit NO-VPN beats VPN segment", PolicyNoVPN, PolicyVPN, PolicyNoVPN, SourceExplicit},
		{"explicit NO-VPN beats unbound segment", PolicyNoVPN, noSeg, PolicyNoVPN, SourceExplicit},
		// "none" = unbind = inherit the segment (K7 field act 25.12)
		{"none inherits VPN segment", PolicyNone, PolicyVPN, PolicyVPN, SourceSegment},
		{"none inherits NO-VPN segment", PolicyNone, PolicyNoVPN, PolicyNoVPN, SourceSegment},
		{"none without segment policy falls to default", PolicyNone, noSeg, "", SourceDefault},
		// empty declaration = plain inherit, same chain
		{"empty inherits VPN segment", "", PolicyVPN, PolicyVPN, SourceSegment},
		{"empty without segment policy falls to default", "", noSeg, "", SourceDefault},
		// defensive: padded hand-built tokens still resolve
		{"padded none inherits segment", " none ", PolicyVPN, PolicyVPN, SourceSegment},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eff, leg := ResolveDevicePolicy(tc.dev, tc.seg)
			if eff != tc.wantEff || leg != tc.wantLeg {
				t.Fatalf("ResolveDevicePolicy(%q, %q) = (%q, %s), want (%q, %s)",
					tc.dev, tc.seg, eff, leg, tc.wantEff, tc.wantLeg)
			}
		})
	}
}

// An unknown non-empty declared token stays EXPLICIT (senior) — the doctrine
// keeps the owner's explicit choice authoritative; a token outside the managed
// set is refused loudly by the consuming gates (VPN-compare / ndm validation),
// never silently re-pointed to the segment.
func TestResolveDevicePolicy_UnknownExplicitStaysSenior(t *testing.T) {
	eff, leg := ResolveDevicePolicy("SOME-OBJECT", PolicyVPN)
	if eff != "SOME-OBJECT" || leg != SourceExplicit {
		t.Fatalf("unknown explicit token must stay senior: got (%q, %s)", eff, leg)
	}
}

// Leg vocabulary is stable — the loud status/policy reports print it.
func TestResolveDevicePolicy_SourceStrings(t *testing.T) {
	for leg, want := range map[PolicySource]string{
		SourceExplicit: "explicit",
		SourceSegment:  "segment",
		SourceDefault:  "default",
	} {
		if string(leg) != want {
			t.Fatalf("source string drift: %s != %s", leg, want)
		}
	}
}
