// Package pricing implements the price formulas from docs/ARCHITECTURE.md.
// All money is integer euro cents; all sizes are bytes; 1 TB = 10^12 bytes, 1 GB = 10^9 bytes.
package pricing

import (
	"errors"
	"fmt"
	"math/big"
)

const (
	BytesPerTB     int64 = 1_000_000_000_000
	BytesPerGB     int64 = 1_000_000_000
	MinChargeCents int64 = 50
	maxCents             = int64(1) << 53 // sanity bound, far above any real price
	SatsPerBTC     int64 = 100_000_000
)

// Speeds lists every restore speed tier the system knows, fastest first.
var Speeds = []string{"h24", "d7", "d30"}

// Rates is one storage provider's price list (v2: every provider sets its own prices). A vault
// copy stores a snapshot of the Rates it was sold at.
type Rates struct {
	Currency                 string  `json:"currency"`
	StagingRateCentsPerTBDay int64   `json:"staging_rate_cents_per_tb_day"`
	ArchiveRateCentsPerTB    int64   `json:"archive_rate_cents_per_tb"`
	RestoreRatesCentsPerTB   Restore `json:"restore_rates_cents_per_tb"`
	RestoreDownloadDays      int     `json:"restore_download_days"`
}

// Platform holds the platform-wide limits (GET /platform): UI suggestions and the provider count.
type Platform struct {
	SizeTiersGB          []int64 `json:"size_tiers_gb"`
	PeriodDays           []int   `json:"period_days"`
	MaxProvidersPerVault int     `json:"max_providers_per_vault"`
}

// MaxProvidersLimit is the highest max_providers_per_vault an admin may set.
const MaxProvidersLimit = 3

// Restore holds the per-TB price of each ENABLED restore speed tier. A nil tier is disabled and
// is omitted from the JSON object (so the public shape lists only the tiers a customer can buy).
type Restore struct {
	H24 *int64 `json:"h24,omitempty"`
	D7  *int64 `json:"d7,omitempty"`
	D30 *int64 `json:"d30,omitempty"`
}

func (r *Restore) tier(speed string) **int64 {
	switch speed {
	case "h24":
		return &r.H24
	case "d7":
		return &r.D7
	case "d30":
		return &r.D30
	}
	return nil
}

// Enabled lists the enabled speeds, fastest first.
func (r Restore) Enabled() []string {
	out := []string{}
	for _, sp := range Speeds {
		if *r.tier(sp) != nil {
			out = append(out, sp)
		}
	}
	return out
}

var ErrOverflow = errors.New("price out of range")

// Ceil computes max(MinChargeCents, ceil(bytes * rateCentsPerTB * multiplier / 10^12)).
// multiplier is the number of days for per-day rates (1 otherwise). Uses big integers so
// large vaults cannot overflow.
func Ceil(bytes, rateCentsPerTB, multiplier int64) (int64, error) {
	c, err := ceilRaw(bytes, rateCentsPerTB, multiplier)
	if err != nil {
		return 0, err
	}
	if c < MinChargeCents {
		c = MinChargeCents
	}
	return c, nil
}

// ceilRaw is ceil(bytes * rateCentsPerTB * multiplier / 10^12) without the minimum charge.
func ceilRaw(bytes, rateCentsPerTB, multiplier int64) (int64, error) {
	if bytes < 0 || rateCentsPerTB < 0 || multiplier < 0 {
		return 0, errors.New("negative input")
	}
	n := new(big.Int).Mul(big.NewInt(bytes), big.NewInt(rateCentsPerTB))
	n.Mul(n, big.NewInt(multiplier))
	d := big.NewInt(BytesPerTB)
	q, r := new(big.Int).QuoRem(n, d, new(big.Int))
	if r.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsInt64() || q.Int64() > maxCents {
		return 0, ErrOverflow
	}
	return q.Int64(), nil
}

// VaultPrice is the payment for one vault copy at one provider, made when the vault is created:
// staging rent for the rented size and period plus the archive fee for the rented size (not the
// bytes later uploaded).
type VaultPrice struct {
	StagingCents int64 `json:"staging_cents"` // ceil(quota * staging rate * days / 1e12), no minimum
	ArchiveCents int64 `json:"archive_cents"` // ceil(quota * archive rate / 1e12), no minimum
	TotalCents   int64 `json:"total_cents"`   // max(MinChargeCents, StagingCents + ArchiveCents)
}

// Vault prices one copy of quotaBytes rented for days at these rates.
func (r Rates) Vault(quotaBytes int64, days int) (VaultPrice, error) {
	st, err := ceilRaw(quotaBytes, r.StagingRateCentsPerTBDay, int64(days))
	if err != nil {
		return VaultPrice{}, err
	}
	ar, err := ceilRaw(quotaBytes, r.ArchiveRateCentsPerTB, 1)
	if err != nil {
		return VaultPrice{}, err
	}
	total := st + ar
	if total > maxCents {
		return VaultPrice{}, ErrOverflow
	}
	if total < MinChargeCents {
		total = MinChargeCents
	}
	return VaultPrice{StagingCents: st, ArchiveCents: ar, TotalCents: total}, nil
}

// Staging price for renting quotaBytes for days (used for extensions).
func (r Rates) Staging(quotaBytes int64, days int) (int64, error) {
	return Ceil(quotaBytes, r.StagingRateCentsPerTBDay, int64(days))
}

// ValidSpeed reports whether speed is a known tier ("h24"|"d7"|"d30"), enabled or not.
func ValidSpeed(speed string) bool {
	_, ok := RestoreDueHours(speed)
	return ok
}

// RestoreRate returns the per-TB rate for an enabled speed; ok is false for an unknown or
// disabled tier.
func (r Rates) RestoreRate(speed string) (int64, bool) {
	t := r.RestoreRatesCentsPerTB.tier(speed)
	if t == nil || *t == nil {
		return 0, false
	}
	return **t, true
}

var ErrSpeedUnavailable = errors.New("restore speed not available")

// RestorePrice for archiveBytes at speed (which must be enabled).
func (r Rates) RestorePrice(archiveBytes int64, speed string) (int64, error) {
	rate, ok := r.RestoreRate(speed)
	if !ok {
		return 0, ErrSpeedUnavailable
	}
	return Ceil(archiveBytes, rate, 1)
}

// Validate checks a provider's price list.
func (r Rates) Validate() error {
	if r.Currency != "EUR" {
		return errors.New("currency must be EUR")
	}
	rates := []int64{r.StagingRateCentsPerTBDay, r.ArchiveRateCentsPerTB}
	enabled := r.RestoreRatesCentsPerTB.Enabled()
	if len(enabled) == 0 {
		return errors.New("at least one restore speed (h24, d7, d30) must be enabled")
	}
	for _, sp := range enabled {
		v, _ := r.RestoreRate(sp)
		rates = append(rates, v)
	}
	for _, v := range rates {
		if v <= 0 || v > 10_000_000 {
			return errors.New("rates must be between 1 and 10000000 cents")
		}
	}
	if r.RestoreDownloadDays <= 0 || r.RestoreDownloadDays > 90 {
		return errors.New("restore_download_days must be between 1 and 90")
	}
	return nil
}

// Validate checks the platform limits set by a platform admin.
func (p Platform) Validate() error {
	if p.MaxProvidersPerVault < 1 || p.MaxProvidersPerVault > MaxProvidersLimit {
		return fmt.Errorf("max_providers_per_vault must be between 1 and %d", MaxProvidersLimit)
	}
	if len(p.SizeTiersGB) == 0 || len(p.PeriodDays) == 0 || len(p.SizeTiersGB) > 20 || len(p.PeriodDays) > 20 {
		return errors.New("size_tiers_gb and period_days must have 1-20 entries")
	}
	for _, v := range p.SizeTiersGB {
		if v <= 0 || v > 1_000_000 {
			return errors.New("size tiers must be between 1 and 1000000 GB")
		}
	}
	for _, v := range p.PeriodDays {
		if v <= 0 || v > 365 {
			return errors.New("period days must be between 1 and 365")
		}
	}
	return nil
}

// SatsForCents converts a euro-cent amount to satoshi at rateCentsPerBTC (euro cents per 1 BTC),
// rounding UP so the provider never receives less than the price:
// sats = ceil(cents * 1e8 / rateCentsPerBTC).
func SatsForCents(cents, rateCentsPerBTC int64) (int64, error) {
	if cents <= 0 || rateCentsPerBTC <= 0 {
		return 0, errors.New("amount and rate must be positive")
	}
	n := new(big.Int).Mul(big.NewInt(cents), big.NewInt(SatsPerBTC))
	d := big.NewInt(rateCentsPerBTC)
	q, rem := new(big.Int).QuoRem(n, d, new(big.Int))
	if rem.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsInt64() || q.Int64() > 21_000_000*SatsPerBTC {
		return 0, ErrOverflow
	}
	return q.Int64(), nil
}

// RestoreDuration returns the due interval for a speed.
func RestoreDueHours(speed string) (int, bool) {
	switch speed {
	case "h24":
		return 24, true
	case "d7":
		return 7 * 24, true
	case "d30":
		return 30 * 24, true
	}
	return 0, false
}
