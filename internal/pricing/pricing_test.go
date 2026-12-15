package pricing

import (
	"encoding/json"
	"testing"
)

func ptr(v int64) *int64 { return &v }

// defaults mirrors the dev demo provider "Krakiun Vault".
var defaults = Rates{
	Currency: "EUR", StagingRateCentsPerTBDay: 50, ArchiveRateCentsPerTB: 2500,
	RestoreRatesCentsPerTB: Restore{D7: ptr(1000)}, RestoreDownloadDays: 7,
}

// other is a second provider with different prices.
var other = Rates{
	Currency: "EUR", StagingRateCentsPerTBDay: 40, ArchiveRateCentsPerTB: 3000,
	RestoreRatesCentsPerTB: Restore{H24: ptr(4000), D30: ptr(800)}, RestoreDownloadDays: 14,
}

func TestCeil(t *testing.T) {
	cases := []struct {
		bytes, rate, mult, want int64
	}{
		{0, 5000, 1, 50},                // minimum
		{1, 5000, 1, 50},                // tiny -> minimum
		{BytesPerTB, 5000, 1, 5000},     // exactly 1 TB
		{BytesPerTB + 1, 5000, 1, 5001}, // ceil
		{2 * BytesPerTB, 50, 30, 3000},  // 2 TB * 30 days * 50
		{500 * BytesPerGB, 50, 7, 175},  // 0.5 TB * 7 * 50 = 175
		{250 * BytesPerGB, 50, 7, 88},   // 87.5 -> 88
		{10 * BytesPerGB, 5000, 1, 50},  // 50 exactly
		{9 * BytesPerGB, 5000, 1, 50},   // 45 -> min 50
		{11 * BytesPerGB, 5000, 1, 55},
		{1_000_000 * BytesPerGB, 50, 365, 18_250_000}, // 1 PB/year, no overflow
	}
	for _, c := range cases {
		got, err := Ceil(c.bytes, c.rate, c.mult)
		if err != nil || got != c.want {
			t.Errorf("Ceil(%d,%d,%d)=%d,%v want %d", c.bytes, c.rate, c.mult, got, err, c.want)
		}
	}
	if _, err := Ceil(-1, 1, 1); err == nil {
		t.Error("expected error for negative input")
	}
	if _, err := Ceil(1<<62, 1<<40, 1<<20); err != ErrOverflow {
		t.Errorf("expected overflow, got %v", err)
	}
}

func TestRatesHelpers(t *testing.T) {
	if p, _ := defaults.Staging(1000*BytesPerGB, 30); p != 1500 {
		t.Errorf("staging 1TB 30d = %d", p)
	}
	if p, err := defaults.Vault(1000*BytesPerGB, 30); err != nil || p != (VaultPrice{StagingCents: 1500, ArchiveCents: 2500, TotalCents: 4000}) {
		t.Errorf("vault 1TB 30d = %+v, %v", p, err)
	}
	if p, _ := defaults.Vault(250*BytesPerGB, 7); p != (VaultPrice{StagingCents: 88, ArchiveCents: 625, TotalCents: 713}) {
		t.Errorf("vault 250GB 7d = %+v", p)
	}
	// The minimum applies to the total, not to each component.
	if p, _ := defaults.Vault(1*BytesPerGB, 1); p != (VaultPrice{StagingCents: 1, ArchiveCents: 3, TotalCents: 50}) {
		t.Errorf("vault 1GB 1d = %+v", p)
	}
	if p, _ := defaults.Vault(9*BytesPerGB, 7); p != (VaultPrice{StagingCents: 4, ArchiveCents: 23, TotalCents: 50}) {
		t.Errorf("vault 9GB 7d = %+v", p)
	}
	if p, _ := defaults.Vault(20*BytesPerGB, 7); p.TotalCents != 57 {
		t.Errorf("vault 20GB 7d = %+v", p)
	}
	for speed, want := range map[string]int64{"d7": 1000} {
		if p, _ := defaults.RestorePrice(BytesPerTB, speed); p != want {
			t.Errorf("restore %s = %d want %d", speed, p, want)
		}
	}
	if _, err := defaults.RestorePrice(1, "x"); err == nil {
		t.Error("unknown speed must fail")
	}
	if err := defaults.Validate(); err != nil {
		t.Error(err)
	}
	bad := defaults
	bad.ArchiveRateCentsPerTB = 0
	if bad.Validate() == nil {
		t.Error("zero rate must fail validation")
	}
	if h, ok := RestoreDueHours("d7"); !ok || h != 168 {
		t.Error("d7 due hours")
	}
}

// Each provider prices its own copy; the same vault costs differently at two providers.
func TestPerProviderPricing(t *testing.T) {
	q := 1000 * BytesPerGB
	a, _ := defaults.Vault(q, 30)
	b, _ := other.Vault(q, 30)
	if a != (VaultPrice{StagingCents: 1500, ArchiveCents: 2500, TotalCents: 4000}) ||
		b != (VaultPrice{StagingCents: 1200, ArchiveCents: 3000, TotalCents: 4200}) {
		t.Errorf("per provider: %+v %+v", a, b)
	}
	if _, err := other.RestorePrice(BytesPerTB, "d7"); err != ErrSpeedUnavailable {
		t.Error("d7 is not offered by the other provider")
	}
	if p, _ := other.RestorePrice(BytesPerTB/2, "h24"); p != 2000 {
		t.Errorf("h24 half TB = %d", p)
	}
	if err := other.Validate(); err != nil {
		t.Error(err)
	}
	bad := other
	bad.RestoreDownloadDays = 0
	if bad.Validate() == nil {
		t.Error("restore_download_days 0 must fail")
	}
	bad = other
	bad.Currency = "USD"
	if bad.Validate() == nil {
		t.Error("currency must be EUR")
	}
}

func TestPlatformValidate(t *testing.T) {
	p := Platform{SizeTiersGB: []int64{250, 1000}, PeriodDays: []int{7, 30}, MaxProvidersPerVault: 3}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 4} {
		q := p
		q.MaxProvidersPerVault = n
		if q.Validate() == nil {
			t.Errorf("max providers %d accepted", n)
		}
	}
}

// Bitcoin quotes round the satoshi amount UP.
func TestSatsForCents(t *testing.T) {
	cases := []struct{ cents, rate, want int64 }{
		{9_000_000, 9_000_000, SatsPerBTC}, // 90 000 EUR at 90 000 EUR/BTC = 1 BTC
		{4000, 9_000_000, 44445},           // 40 EUR / 90000 = 44444.44 -> 44445
		{50, 9_000_000, 556},               // 0.50 EUR = 555.55 -> 556
		{4500, 9_000_000, 50000},           // exact
		{1, 6_543_210_987, 1},              // tiny: never 0
	}
	for _, c := range cases[:5] {
		got, err := SatsForCents(c.cents, c.rate)
		if err != nil || got != c.want {
			t.Errorf("SatsForCents(%d,%d) = %d,%v want %d", c.cents, c.rate, got, err, c.want)
		}
		// Never less than the price: sats * rate >= cents * 1e8.
		if got*c.rate < c.cents*SatsPerBTC {
			t.Errorf("rounded down: %d", got)
		}
	}
	if _, err := SatsForCents(1<<40, 1); err != ErrOverflow {
		t.Errorf("more than 21M BTC must overflow: %v", err)
	}
	if _, err := SatsForCents(0, 1); err == nil {
		t.Error("zero amount must fail")
	}
}

func TestRestoreTiers(t *testing.T) {
	// Disabled tiers are rejected and omitted from the JSON.
	for _, sp := range []string{"h24", "d30"} {
		if _, err := defaults.RestorePrice(BytesPerTB, sp); err != ErrSpeedUnavailable {
			t.Errorf("disabled %s: %v", sp, err)
		}
		if !ValidSpeed(sp) {
			t.Errorf("%s is a known speed", sp)
		}
	}
	b, _ := json.Marshal(defaults.RestoreRatesCentsPerTB)
	if string(b) != `{"d7":1000}` {
		t.Errorf("restore json = %s", b)
	}
	var all Restore
	if err := json.Unmarshal([]byte(`{"h24":6000,"d30":1500,"d7":null}`), &all); err != nil {
		t.Fatal(err)
	}
	if got := all.Enabled(); len(got) != 2 || got[0] != "h24" || got[1] != "d30" {
		t.Errorf("enabled = %v", got)
	}
	none := defaults
	none.RestoreRatesCentsPerTB = Restore{}
	if none.Validate() == nil {
		t.Error("no enabled tier must fail validation")
	}
	zero := defaults
	zero.RestoreRatesCentsPerTB = Restore{H24: ptr(0), D7: ptr(1000)}
	if zero.Validate() == nil {
		t.Error("an enabled tier priced 0 must fail validation")
	}
}
