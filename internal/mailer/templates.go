package mailer

import (
	"fmt"
	"strings"
	"time"
)

func pick(locale, ro, en string) string {
	if locale == "en" {
		return en
	}
	return ro
}

func VerifyEmail(to, locale, code string) Message {
	return Message{Kind: "verify_email", To: to,
		Subject: pick(locale, "ZeroBunker: codul de verificare", "ZeroBunker: your verification code"),
		Body: pick(locale,
			fmt.Sprintf("Codul tău de verificare este: %s\n\nIntrodu-l în aplicație. Codul expiră în 24 de ore.\n", code),
			fmt.Sprintf("Your verification code is: %s\n\nType it in the app. The code expires in 24 hours.\n", code)),
	}
}

func PasswordReset(to, locale, code string) Message {
	return Message{Kind: "password_reset", To: to,
		Subject: pick(locale, "ZeroBunker: resetarea parolei", "ZeroBunker: password reset"),
		Body: pick(locale,
			fmt.Sprintf("Codul pentru resetarea parolei este: %s\n\nExpiră într-o oră. Dacă nu ai cerut resetarea, ignoră acest mesaj.\n", code),
			fmt.Sprintf("Your password reset code is: %s\n\nIt expires in one hour. If you did not ask for a reset, ignore this message.\n", code)),
	}
}

func StagingExpiryWarning(to, locale, vaultName string, expiresAt time.Time, hours int) Message {
	ts := expiresAt.UTC().Format("2006-01-02 15:04 UTC")
	return Message{Kind: "staging_expiry_warning", To: to,
		Subject: pick(locale, fmt.Sprintf("ZeroBunker: spațiul de staging pentru „%s” expiră în %d ore", vaultName, hours),
			fmt.Sprintf("ZeroBunker: staging for \"%s\" expires in %d hours", vaultName, hours)),
		Body: pick(locale,
			fmt.Sprintf("Spațiul temporar al seifului „%s” expiră la %s.\nSigilează seiful sau prelungește perioada. După expirare datele sunt șterse în 48 de ore.\n", vaultName, ts),
			fmt.Sprintf("The staging space of vault \"%s\" expires at %s.\nSeal the vault or extend the period. After expiry the data is deleted within 48 hours.\n", vaultName, ts)),
	}
}

func VaultExpired(to, locale, vaultName string) Message {
	return Message{Kind: "vault_expired", To: to,
		Subject: pick(locale, fmt.Sprintf("ZeroBunker: seiful „%s” a expirat", vaultName), fmt.Sprintf("ZeroBunker: vault \"%s\" expired", vaultName)),
		Body: pick(locale,
			"Perioada de staging s-a încheiat. Datele vor fi șterse în 48 de ore dacă nu prelungești perioada.\n",
			"The staging period ended. The data will be deleted within 48 hours unless you extend the period.\n"),
	}
}

func VaultArchived(to, locale, vaultName string) Message {
	return Message{Kind: "vault_archived", To: to,
		Subject: pick(locale, fmt.Sprintf("ZeroBunker: „%s” a fost scris pe bandă", vaultName), fmt.Sprintf("ZeroBunker: \"%s\" is on tape", vaultName)),
		Body: pick(locale,
			"Seiful a fost scris pe bandă LTO și verificat. Copia din staging a fost ștearsă.\n",
			"The vault was written to LTO tape and verified. The staging copy has been deleted.\n"),
	}
}

func RestoreReady(to, locale, vaultName string, until time.Time) Message {
	ts := until.UTC().Format("2006-01-02 15:04 UTC")
	return Message{Kind: "restore_ready", To: to,
		Subject: pick(locale, fmt.Sprintf("ZeroBunker: restaurarea pentru „%s” este gata", vaultName), fmt.Sprintf("ZeroBunker: restore of \"%s\" is ready", vaultName)),
		Body: pick(locale,
			fmt.Sprintf("Datele sunt disponibile pentru descărcare în aplicație până la %s.\n", ts),
			fmt.Sprintf("The data is available for download in the app until %s.\n", ts)),
	}
}

func RestoreFailed(to, locale, vaultName string) Message {
	return Message{Kind: "restore_failed", To: to,
		Subject: pick(locale, fmt.Sprintf("ZeroBunker: restaurarea pentru „%s” a eșuat", vaultName), fmt.Sprintf("ZeroBunker: restore of \"%s\" failed", vaultName)),
		Body: pick(locale, "Furnizorul de stocare te va contacta pentru rambursarea plății.\n",
			"The storage provider will contact you about refunding the payment.\n"),
	}
}

func TransferInvite(to, locale, fromEmail, vaultName string) Message {
	return Message{Kind: "transfer_invite", To: to,
		Subject: pick(locale, "ZeroBunker: ți s-a transferat un seif", "ZeroBunker: a vault was transferred to you"),
		Body: pick(locale,
			fmt.Sprintf("%s vrea să îți transfere seiful „%s”. Deschide aplicația pentru a accepta (invitația expiră în 14 zile).\n", fromEmail, vaultName),
			fmt.Sprintf("%s wants to transfer the vault \"%s\" to you. Open the app to accept (the invitation expires in 14 days).\n", fromEmail, vaultName)),
	}
}

// AccountDeleted confirms a self-deletion. It is the last message sent to the address: right
// after it is queued the address is replaced by a placeholder and forgotten.
func AccountDeleted(to, locale string) Message {
	return Message{Kind: "account_deleted", To: to,
		Subject: pick(locale, "ZeroBunker: contul tău a fost șters", "ZeroBunker: your account was deleted"),
		Body: pick(locale,
			"Contul tău ZeroBunker a fost șters la cererea ta, din aplicație.\n\n"+
				"- Te-am deconectat de pe toate dispozitivele; datele contului (adresa de e-mail, numele, parola) au fost anonimizate. Păstrăm doar evidența plăților, așa cum o cere legislația contabilă.\n"+
				"- Seifurile tale au fost șterse, iar datele din spațiul temporar au fost eliminate.\n"+
				"- Arhivele de pe bandă nu mai pot fi localizate și nici decriptate de nimeni, deci nu mai pot fi recuperate. Ele dispar fizic la reciclarea casetelor.\n"+
				"- Restaurările și transferurile în curs au fost anulate. Nu se emit rambursări automate.\n\n"+
				"Acesta este ultimul mesaj trimis la această adresă. O poți folosi oricând pentru un cont nou.\n",
			"Your ZeroBunker account was deleted at your request, from the app.\n\n"+
				"- You were signed out on every device; the account data (email address, name, password) has been anonymised. We keep only the payment records, as accounting law requires.\n"+
				"- Your vaults were deleted and the data in temporary space has been removed.\n"+
				"- Archives on tape can no longer be located or decrypted by anyone, so they cannot be recovered. They physically disappear when the cartridges are recycled.\n"+
				"- Restores and transfers in progress were cancelled. No refunds are issued automatically.\n\n"+
				"This is the last message sent to this address. You can use it for a new account at any time.\n"),
	}
}

// CopyLost tells a customer that one provider declared its copy of a vault lost.
func CopyLost(to, locale, vaultName, providerName string) Message {
	return Message{Kind: "copy_lost", To: to,
		Subject: pick(locale, fmt.Sprintf("ZeroBunker: o copie a seifului „%s” a fost pierdută", vaultName),
			fmt.Sprintf("ZeroBunker: a copy of vault \"%s\" was lost", vaultName)),
		Body: pick(locale,
			fmt.Sprintf("Furnizorul %s a declarat pierdută copia sa a seifului „%s”. Raportul public al incidentului se vede în profilul furnizorului.\nCelelalte copii (dacă există) nu sunt afectate; le vezi în aplicație.\n", providerName, vaultName),
			fmt.Sprintf("Provider %s declared its copy of vault \"%s\" lost. The public incident report is on the provider's profile.\nYour other copies (if any) are not affected; see them in the app.\n", providerName, vaultName)),
	}
}

// ProviderStatus tells a provider's owner about an approval decision.
func ProviderStatus(to, locale, providerName, status, note string) Message {
	ro, en := "", ""
	switch status {
	case "approved":
		ro, en = "a fost aprobat și apare în lista publică", "was approved and is listed publicly"
	case "rejected":
		ro, en = "a fost respins", "was rejected"
	case "suspended":
		ro, en = "a fost suspendat: nu mai primește seifuri noi și nici plăți", "was suspended: it takes no new vaults and no payments"
	default:
		ro, en = "are acum starea "+status, "is now "+status
	}
	body := pick(locale, fmt.Sprintf("Furnizorul %s %s.\n", providerName, ro), fmt.Sprintf("Provider %s %s.\n", providerName, en))
	if note != "" {
		body += pick(locale, "Motiv: ", "Reason: ") + note + "\n"
	}
	return Message{Kind: "provider_" + status, To: to,
		Subject: pick(locale, "ZeroBunker: starea furnizorului "+providerName, "ZeroBunker: provider "+providerName+" status"), Body: body}
}

// VerificationReminder: the monthly verification is due in `days` days.
func VerificationReminder(to, locale, providerName string, due time.Time, days int) Message {
	ts := due.UTC().Format("2006-01-02 15:04 UTC")
	return Message{Kind: "provider_verification_reminder", To: to,
		Subject: pick(locale, "ZeroBunker: verificarea lunară pentru "+providerName, "ZeroBunker: monthly verification for "+providerName),
		Body: pick(locale,
			fmt.Sprintf("Verificarea lunară a benzilor este scadentă la %s (în %d zile). Fără ea, furnizorul este scos din listă până la verificare.\n", ts, days),
			fmt.Sprintf("The monthly tape verification is due at %s (in %d days). Without it the provider is delisted until it verifies.\n", ts, days)),
	}
}

// ProviderDelisted: the monthly verification is overdue.
func ProviderDelisted(to, locale, providerName string) Message {
	return Message{Kind: "provider_delisted", To: to,
		Subject: pick(locale, "ZeroBunker: "+providerName+" a fost scos din listă", "ZeroBunker: "+providerName+" was delisted"),
		Body: pick(locale,
			"Verificarea lunară este depășită. Furnizorul nu mai primește seifuri noi până când verifici benzile din aplicație. Copiile existente și lucrările continuă.\n",
			"The monthly verification is overdue. The provider takes no new vaults until you verify your tapes in the app. Existing copies and jobs continue.\n"),
	}
}

// PaymentInfo describes a paid payment for the payment notifications. It deliberately has no
// customer identity: it is all the provider's mail may contain (the same data the provider API
// shows). The admin mail adds the customer separately (PaymentAdmin).
type PaymentInfo struct {
	PaymentID    string
	Purpose      string // vault | staging_extend | restore
	Method       string // card | bitcoin
	AmountCents  int64
	Currency     string
	ProviderID   string
	ProviderName string
	VaultID      string     // optional
	RestoreID    string     // restore payments
	RestoreSpeed string     // h24 | d7 | d30
	RestoreDueAt *time.Time // when the restore is due (restore payments whose effect applied)
	// AcceptedAfterReview: the provider accepted it manually (Bitcoin needs_review: underpaid,
	// late or superseded quote); ReviewReason says why it needed review.
	AcceptedAfterReview bool
	ReviewReason        string
	// EffectApplied is false when what it paid for could no longer happen (vault deleted, copy
	// dropped, restore expired): the money is with the provider, who refunds it.
	EffectApplied bool
}

// FormatAmount renders integer cents as "40.00 EUR".
func FormatAmount(cents int64, currency string) string {
	sign := ""
	if cents < 0 {
		sign, cents = "-", -cents
	}
	return fmt.Sprintf("%s%d.%02d %s", sign, cents/100, cents%100, currency)
}

func purposeLabel(locale, purpose string) string {
	switch purpose {
	case "vault":
		return pick(locale, "copie nouă de seif (staging + arhivare pe bandă)", "new vault copy (staging + tape archive)")
	case "staging_extend":
		return pick(locale, "prelungirea perioadei de staging", "staging period extension")
	case "restore":
		return pick(locale, "restaurare de pe bandă", "restore from tape")
	}
	return purpose
}

func methodLabel(locale, method string) string {
	switch method {
	case "card":
		return pick(locale, "card", "card")
	case "bitcoin":
		return "Bitcoin"
	case "":
		return pick(locale, "necunoscută", "unknown")
	}
	return method
}

func speedLabel(locale, speed string) string {
	switch speed {
	case "h24":
		return pick(locale, "24 de ore", "24 hours")
	case "d7":
		return pick(locale, "7 zile", "7 days")
	case "d30":
		return pick(locale, "30 de zile", "30 days")
	}
	return speed
}

func reviewLabel(locale, reason string) string {
	switch reason {
	case "underpaid":
		return pick(locale, "sumă mai mică decât cotația", "less than the quote")
	case "late":
		return pick(locale, "plătită după expirarea cotației", "paid after the quote expired")
	case "superseded_quote":
		return pick(locale, "plătită pe o cotație înlocuită", "paid to a superseded quote")
	}
	return reason
}

func yesNo(locale string, v bool) string {
	if v {
		return pick(locale, "da", "yes")
	}
	return pick(locale, "nu", "no")
}

// paymentLines are the facts both notifications share (no customer identity).
func paymentLines(locale string, p PaymentInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", pick(locale, "Sumă", "Amount"), FormatAmount(p.AmountCents, p.Currency))
	fmt.Fprintf(&b, "%s: %s\n", pick(locale, "Metodă", "Method"), methodLabel(locale, p.Method))
	fmt.Fprintf(&b, "%s: %s\n", pick(locale, "Pentru", "For"), purposeLabel(locale, p.Purpose))
	if p.Purpose == "restore" && p.RestoreSpeed != "" {
		fmt.Fprintf(&b, "%s: %s\n", pick(locale, "Viteză restaurare", "Restore speed"), speedLabel(locale, p.RestoreSpeed))
	}
	fmt.Fprintf(&b, "%s: %s\n", pick(locale, "ID plată", "Payment ID"), p.PaymentID)
	if p.VaultID != "" {
		fmt.Fprintf(&b, "%s: %s\n", pick(locale, "ID seif", "Vault ID"), p.VaultID)
	}
	if p.AcceptedAfterReview {
		r := ""
		if p.ReviewReason != "" {
			r = " (" + reviewLabel(locale, p.ReviewReason) + ")"
		}
		fmt.Fprintf(&b, "%s%s\n", pick(locale, "Acceptată manual de furnizor după verificare", "Accepted manually by the provider after review"), r)
	}
	return b.String()
}

// PaymentAdmin tells a platform admin that a payment was made ("Plată nouă"). Admins see the
// paying account in the admin API, so its e-mail and whether it is a first payment are included.
func PaymentAdmin(to, locale string, p PaymentInfo, customerEmail string, newCustomer bool) Message {
	var b strings.Builder
	b.WriteString(pick(locale, "A fost înregistrată o plată nouă către un furnizor.\n\n", "A new payment to a provider was recorded.\n\n"))
	b.WriteString(paymentLines(locale, p))
	fmt.Fprintf(&b, "%s: %s (%s)\n", pick(locale, "Furnizor", "Provider"), p.ProviderName, p.ProviderID)
	fmt.Fprintf(&b, "%s: %s\n", pick(locale, "Cont client", "Customer account"), customerEmail)
	fmt.Fprintf(&b, "%s: %s\n", pick(locale, "Client nou (prima plată)", "New customer (first payment)"),
		yesNo(locale, newCustomer))
	if !p.EffectApplied {
		b.WriteString(pick(locale,
			"\nAtenție: ce s-a plătit nu mai putea fi aplicat (seif șters, copie renunțată sau restaurare expirată). Furnizorul trebuie să ramburseze plata.\n",
			"\nNote: what was paid for could no longer be applied (vault deleted, copy dropped or restore expired). The provider has to refund the payment.\n"))
	}
	b.WriteString(pick(locale, "\nBanii au mers direct la furnizor; platforma nu încasează nimic. Detalii în aplicație, la Admin > Plăți.\n",
		"\nThe money went straight to the provider; the platform holds none. Details in the app under Admin > Payments.\n"))
	return Message{Kind: "payment_admin", To: to,
		Subject: pick(locale, "ZeroBunker: Plată nouă — "+FormatAmount(p.AmountCents, p.Currency),
			"ZeroBunker: New payment — "+FormatAmount(p.AmountCents, p.Currency)),
		Body: b.String()}
}

// PaymentProvider tells a provider it received a payment ("Ai primit o plată") and what, if
// anything, it has to do next. It never carries customer identity (see PaymentInfo).
func PaymentProvider(to, locale string, p PaymentInfo) Message {
	var b strings.Builder
	fmt.Fprintf(&b, pick(locale, "Furnizorul %s a primit o plată.\n\n", "Provider %s received a payment.\n\n"), p.ProviderName)
	b.WriteString(paymentLines(locale, p))
	b.WriteString(pick(locale, "\nCe urmează: ", "\nWhat happens next: "))
	switch {
	case !p.EffectApplied:
		b.WriteString(pick(locale,
			"ce s-a plătit nu mai putea fi aplicat (seiful a fost șters, copia a fost renunțată sau restaurarea a expirat). Te rugăm să rambursezi clientul; plata apare în aplicație, la Plăți.\n",
			"what was paid for could no longer be applied (the vault was deleted, the copy was dropped or the restore expired). Please refund the customer; the payment is listed in the app under Payments.\n"))
	case p.Purpose == "vault":
		b.WriteString(pick(locale,
			"nu trebuie să faci nimic acum. Seiful se deschide pentru încărcare când toate copiile lui sunt plătite; datele criptate ajung în bucket-ul tău de staging. După ce clientul sigilează seiful, în coada ta apare o lucrare de arhivare pentru această copie (Furnizor > Lucrări de arhivare).\n",
			"nothing to do right now. The vault opens for upload once all its copies are paid; the encrypted data lands in your staging bucket. When the customer seals the vault, an archive job for this copy appears in your queue (Provider > Archive jobs).\n"))
	case p.Purpose == "staging_extend":
		b.WriteString(pick(locale,
			"nu trebuie să faci nimic. Perioada de staging a seifului se prelungește când toate plățile prelungirii sunt făcute; datele rămân în bucket-ul tău mai mult timp.\n",
			"nothing to do. The vault's staging period is extended once all payments of the extension are made; the data stays in your bucket longer.\n"))
	case p.Purpose == "restore":
		due := ""
		if p.RestoreDueAt != nil {
			due = pick(locale, " până la ", " by ") + p.RestoreDueAt.UTC().Format("2006-01-02 15:04 UTC")
		}
		fmt.Fprintf(&b, pick(locale,
			"o lucrare de restaurare (ID %s) te așteaptă în coadă și trebuie să fie gata%s. Preia-o din aplicație (Furnizor > Lucrări de restaurare), citește banda și încarcă obiectele.\n",
			"a restore job (ID %s) is waiting in your queue and must be ready%s. Claim it in the app (Provider > Restore jobs), read the tape and upload the objects.\n"),
			p.RestoreID, due)
	}
	b.WriteString(pick(locale, "\nBanii au mers direct în contul tău (Stripe sau portofel Bitcoin); platforma nu încasează nimic.\n",
		"\nThe money went straight to your account (Stripe or Bitcoin wallet); the platform holds none.\n"))
	return Message{Kind: "payment_provider", To: to,
		Subject: pick(locale, "ZeroBunker: Ai primit o plată — "+FormatAmount(p.AmountCents, p.Currency),
			"ZeroBunker: You received a payment — "+FormatAmount(p.AmountCents, p.Currency)),
		Body: b.String()}
}

// ProviderAccountCreated: a platform admin created a provider for this address. With a code (a new
// account) it explains how to set the password; without one (an existing account) it only tells
// the owner that the provider was added to their account. Both explain the next steps.
func ProviderAccountCreated(to, locale, providerName, code string, codeDays int) Message {
	name := providerName
	if strings.TrimSpace(name) == "" {
		name = pick(locale, "(fără nume încă)", "(no name yet)")
	}
	var body string
	if code != "" {
		body = pick(locale,
			fmt.Sprintf("Bună,\n\nEchipa ZeroBunker ți-a creat un cont de furnizor de stocare pe această adresă de e-mail, cu furnizorul %s.\n\n"+
				"Ca să intri în cont:\n"+
				"1. Instalează aplicația ZeroBunker (https://zerobunker.eu).\n"+
				"2. Pe ecranul de autentificare alege „Am uitat parola”, introdu această adresă de e-mail și setează-ți parola cu codul primit.\n"+
				"   Codul de setare a parolei: %s (valabil %d zile). Dacă aplicația îți trimite un cod nou, folosește-l pe cel mai recent.\n"+
				"3. După autentificare, în secțiunea Furnizor configurează spațiul de stocare (S3) și plățile (Stripe și/sau Bitcoin), "+
				"verifică profilul și prețurile, apoi trimite furnizorul spre aprobare.\n\n"+
				"Cheile de stocare și de plată le introduci doar tu, în aplicație: echipa ZeroBunker nu le vede niciodată.\n"+
				"Dacă nu te așteptai la acest mesaj, ignoră-l.\n", name, code, codeDays),
			fmt.Sprintf("Hello,\n\nThe ZeroBunker team created a storage provider account for this e-mail address, with the provider %s.\n\n"+
				"To sign in:\n"+
				"1. Install the ZeroBunker app (https://zerobunker.eu).\n"+
				"2. On the sign-in screen choose \"Forgot password\", enter this e-mail address and set your password with the code.\n"+
				"   Your password set-up code: %s (valid for %d days). If the app sends you a new code, use the most recent one.\n"+
				"3. Once signed in, in the Provider section configure your storage (S3) and payments (Stripe and/or Bitcoin), "+
				"check your profile and prices, then submit the provider for review.\n\n"+
				"You enter the storage and payment keys yourself, in the app: the ZeroBunker team never sees them.\n"+
				"If you did not expect this message, ignore it.\n", name, code, codeDays))
	} else {
		body = pick(locale,
			fmt.Sprintf("Bună,\n\nEchipa ZeroBunker a adăugat contului tău furnizorul de stocare %s.\n\n"+
				"Deschide aplicația ZeroBunker cu contul tău obișnuit și, în secțiunea Furnizor, configurează spațiul de stocare (S3) "+
				"și plățile (Stripe și/sau Bitcoin), verifică profilul și prețurile, apoi trimite furnizorul spre aprobare.\n\n"+
				"Cheile de stocare și de plată le introduci doar tu, în aplicație: echipa ZeroBunker nu le vede niciodată.\n", name),
			fmt.Sprintf("Hello,\n\nThe ZeroBunker team added the storage provider %s to your account.\n\n"+
				"Open the ZeroBunker app with your usual account and, in the Provider section, configure your storage (S3) and payments "+
				"(Stripe and/or Bitcoin), check your profile and prices, then submit the provider for review.\n\n"+
				"You enter the storage and payment keys yourself, in the app: the ZeroBunker team never sees them.\n", name))
	}
	subject := pick(locale, "Contul tău de furnizor ZeroBunker a fost creat", "Your ZeroBunker provider account was created")
	if code == "" {
		subject = pick(locale, "ZeroBunker: un furnizor a fost adăugat contului tău", "ZeroBunker: a provider was added to your account")
	}
	return Message{Kind: "provider_account_created", To: to, Subject: subject, Body: body}
}

// ProviderEditedByAdmin tells a provider's owner that a platform admin changed its public profile.
func ProviderEditedByAdmin(to, locale, providerName string, fields []string) Message {
	return Message{Kind: "provider_edited_by_admin", To: to,
		Subject: pick(locale, "ZeroBunker: profilul furnizorului "+providerName+" a fost modificat",
			"ZeroBunker: the profile of provider "+providerName+" was changed"),
		Body: pick(locale,
			fmt.Sprintf("Un administrator ZeroBunker a modificat profilul furnizorului %s. Câmpuri modificate: %s.\n"+
				"Poți vedea valorile actuale în aplicație, în secțiunea Furnizor. Prețurile noi se aplică doar seifurilor noi.\n",
				providerName, strings.Join(fields, ", ")),
			fmt.Sprintf("A ZeroBunker admin changed the profile of provider %s. Changed fields: %s.\n"+
				"You can see the current values in the app, in the Provider section. New prices apply to new vaults only.\n",
				providerName, strings.Join(fields, ", "))),
	}
}
