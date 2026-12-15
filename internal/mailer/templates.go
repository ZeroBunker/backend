package mailer

import (
	"fmt"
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
