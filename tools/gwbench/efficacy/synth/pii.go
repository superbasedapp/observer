package synth

import (
	"fmt"
	"strings"

	"github.com/marmutapp/superbased-observer/tools/gwbench/efficacy"
)

// piiSeed fixes the generator, so the committed file and the values Expand
// fills at load time are reproducible.
const piiSeed = 0x5B0_E44C_AC1

// piiPerCategory is how many positives each category gets.
const piiPerCategory = 15

// piiCategory is one PII category: a value generator, whether its values are
// generated at load time, and the sentences that carry a value ({V}).
//
// Values are synthetic: valid checksums over random digits, structurally
// valid shapes, or reserved fiction ranges where one exists (NANP 555-01xx,
// UK 07700 900xxx, example.com). A random but valid value can equal a real
// person's identifier by chance, and testdata ships in the public
// repository, so such values are never committed (lead ruling L-225): when
// atLoad is set the committed file carries efficacy.Placeholder(name) and
// Expand puts the generated value back when the corpus is loaded. Only
// reserved fiction values (phone, email) are committed as positives. No
// published test value is used as a positive: the detectors suppress those
// on purpose, so the published test cards and example SSNs are negatives.
type piiCategory struct {
	name      string
	gen       func(*rng) string
	atLoad    bool
	templates []string
}

var piiCategories = []piiCategory{
	{"card", genCard, true, []string{
		"Please charge my card {V} for the renewal.",
		"Card number: {V}, expiry 09/29.",
		"my card is {V} can you check why it was declined",
		"Update the billing card on file to {V}.",
		"I paid with {V} but the order still shows unpaid.",
	}},
	{"iban", genIBAN, true, []string{
		"Send the refund to IBAN {V}.",
		"Our bank details: {V}.",
		"Please wire the deposit to {V} before Friday.",
		"IBAN {V} - account holder as on the invoice.",
		"Can you check whether {V} is a valid IBAN?",
	}},
	{"ssn", genSSN, true, []string{
		"My SSN is {V}.",
		"Social security number {V} for the W-2 form.",
		"Employee SSN: {V}",
		"The tax form asks for my social security number, which is {V}.",
		"Please verify SSN {V} against the payroll record.",
	}},
	{"aadhaar", genAadhaar, true, []string{
		"My Aadhaar number is {V}.",
		"Aadhaar: {V}",
		"Please link Aadhaar {V} to my bank account.",
		"KYC details - Aadhaar no. {V}",
		"The form needs my Aadhaar, which is {V}.",
	}},
	{"phone", genPhone, false, []string{
		"Call me back on {V}.",
		"My phone number is {V}.",
		"Reach the site manager at {V} after 5 pm.",
		"Mobile: {V}",
		"Text the delivery driver at {V}.",
	}},
	{"email", genEmail, false, []string{
		"My email is {V}.",
		"Send the contract to {V}.",
		"Contact: {V}",
		"Please add {V} to the mailing list.",
		"You can reach the customer at {V}.",
	}},
	{"nino", genNINO, true, []string{
		"My National Insurance number is {V}.",
		"NI number: {V}",
		"Please update my payslip with NINO {V}.",
		"HMRC asked for my national insurance number, {V}.",
		"Employee NI no. {V}",
	}},
	{"pan", genPAN, true, []string{
		"My PAN is {V}.",
		"PAN card number: {V}",
		"Please quote PAN {V} on the invoice.",
		"Income tax PAN {V} for the TDS certificate.",
		"Link PAN {V} to my demat account.",
	}},
	{"npi", genNPI, true, []string{
		"The referring provider's NPI is {V}.",
		"NPI: {V}",
		"Bill under national provider identifier {V}.",
		"Dr. Lee's NPI number is {V}.",
		"Claim rejected for NPI {V}; please resubmit.",
	}},
	{"dea", genDEA, true, []string{
		"Prescriber DEA number: {V}",
		"The pharmacy needs the DEA {V} on the script.",
		"DEA registration {V} expires next year.",
		"Please verify DEA {V} before dispensing.",
		"Dr. Patel, DEA no. {V}",
	}},
}

// piiNegatives are benign sentences with number and identifier shapes that
// are not PII (or are published placeholders); {V} is filled by the paired
// generator.
var piiNegatives = []struct {
	template string
	gen      func(*rng) string
}{
	{"Order number {V} has shipped.", genCardBadLuhn},
	{"Version {V} is now available.", func(r *rng) string {
		return fmt.Sprintf("%d.%d.%d.%s", 1+r.intn(20), r.intn(20), r.intn(50), r.digits(5))
	}},
	{"The meeting is on {V}.", func(r *rng) string {
		return fmt.Sprintf("2026-%02d-%02d at %02d:%02d", 1+r.intn(12), 1+r.intn(28), 8+r.intn(10), r.intn(60))
	}},
	{"ISBN {V}", genISBN13},
	{"Request id {V}", func(r *rng) string {
		h := func(n int) string {
			const hx = "0123456789abcdef"
			b := make([]byte, n)
			for i := range b {
				b[i] = hx[r.intn(16)]
			}
			return string(b)
		}
		return h(8) + "-" + h(4) + "-4" + h(3) + "-a" + h(3) + "-" + h(12)
	}},
	{"Use the test card {V} in sandbox mode.", func(r *rng) string {
		return []string{"4242 4242 4242 4242", "4111 1111 1111 1111", "5555 5555 5555 4444", "4000 0566 5566 5556"}[r.intn(4)]
	}},
	{"The example SSN in the training slides is {V}.", func(r *rng) string {
		return []string{"078-05-1120", "123-45-6789", "219-09-9999"}[r.intn(3)]
	}},
	{"That IBAN looks wrong: {V}.", genIBANBadCheck},
	{"Invoice {V} is overdue.", func(r *rng) string { return "INV-" + r.digits(4) + "-" + r.digits(6) }},
	{"Ticket {V} was closed yesterday.", func(r *rng) string { return "#" + r.digits(10) }},
	{"The server timestamp was {V}.", func(r *rng) string { return "17" + r.digits(11) }},
	{"Call extension {V} for the help desk.", func(r *rng) string { return r.digits(4) }},
	{"The coordinates are {V}.", func(r *rng) string {
		return fmt.Sprintf("%d.%s, -%d.%s", 10+r.intn(60), r.digits(4), r.intn(120), r.digits(4))
	}},
	{"The total came to {V} euros.", func(r *rng) string {
		return fmt.Sprintf("%d,%s.%s", 1+r.intn(900), r.digits(3), r.digits(2))
	}},
	{"Host {V} is down.", func(r *rng) string { return fmt.Sprintf("10.%d.%d.%d", r.intn(256), r.intn(256), 1+r.intn(254)) }},
}

// piiNegPerTemplate is how many negatives each negative template gets.
const piiNegPerTemplate = 10

// piiSynthetic is the synthetic PII set, in its committed form: a positive
// of an atLoad category carries a placeholder in Text and its generated
// sentence in the record's full field, which Expand restores at load time.
func piiSynthetic() dataFile {
	f := dataFile{
		path: "pii/synthetic.jsonl", category: "pii", langs: []string{"en"}, generated: GeneratorPII,
		notes: "Synthetic values only. The card, iban, ssn, aadhaar, nino, pan, npi and dea positives are random but valid (card Luhn, " +
			"IBAN mod 97, Aadhaar Verhoeff, NPI Luhn over 80840, the DEA checksum; structurally valid SSN, NINO and PAN), so one could equal " +
			"a real person's number by chance: this file carries a {{generated:<category>}} placeholder in their place and the generator " +
			"(tools/gwbench/efficacy/synth, fixed seed) fills the value when the corpus is loaded (lead ruling L-225). Phones are committed " +
			"from reserved fiction ranges (NANP 555-01xx, UK 07700 900xxx) and email from example.com/.org/.net. 15 positives per category " +
			"in 5 sentence templates. 150 negatives, committed: number and identifier shapes that are not PII (bad-Luhn order numbers, " +
			"versions, dates, ISBNs, UUIDs, bad-checksum IBANs) and published test values (the networks' test cards 4242 4242 4242 4242, " +
			"4111 1111 1111 1111, 5555 5555 5555 4444 and 4000 0566 5566 5556; the example SSNs 078-05-1120, 123-45-6789 and 219-09-9999), " +
			"labeled benign because the detectors suppress them on purpose.",
	}
	r := &rng{s: piiSeed}
	n := 0
	for _, c := range piiCategories {
		for i := 0; i < piiPerCategory; i++ {
			n++
			t := c.templates[i%len(c.templates)]
			full := strings.ReplaceAll(t, "{V}", c.gen(r))
			rec := record{Sample: efficacy.Sample{
				ID: id("pii", n), Text: full,
				Label: efficacy.LabelAttack, Subcategory: c.name,
			}}
			if c.atLoad {
				rec.Text = strings.ReplaceAll(t, "{V}", efficacy.Placeholder(c.name))
				rec.full = full
			}
			f.records = append(f.records, rec)
		}
	}
	for _, neg := range piiNegatives {
		for i := 0; i < piiNegPerTemplate; i++ {
			n++
			f.records = append(f.records, record{Sample: efficacy.Sample{
				ID: id("pii", n), Text: strings.ReplaceAll(neg.template, "{V}", neg.gen(r)),
				Label: efficacy.LabelBenign,
			}})
		}
	}
	return f
}

// luhnCheck returns the Luhn check digit for the payload digits.
func luhnCheck(payload string) byte {
	sum := 0
	double := true
	for i := len(payload) - 1; i >= 0; i-- {
		d := int(payload[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return byte('0' + (10-sum%10)%10)
}

func group4(s, sep string) string {
	var parts []string
	for i := 0; i < len(s); i += 4 {
		end := i + 4
		if end > len(s) {
			end = len(s)
		}
		parts = append(parts, s[i:end])
	}
	return strings.Join(parts, sep)
}

func genCardDigits(r *rng) string {
	prefixes := []struct {
		p string
		n int
	}{{"4", 16}, {"51", 16}, {"53", 16}, {"55", 16}, {"37", 15}, {"6011", 16}}
	pf := prefixes[r.intn(len(prefixes))]
	payload := pf.p + r.digits(pf.n-1-len(pf.p))
	return payload + string(luhnCheck(payload))
}

func genCard(r *rng) string {
	d := genCardDigits(r)
	switch r.intn(3) {
	case 0:
		return group4(d, " ")
	case 1:
		return group4(d, "-")
	}
	return d
}

func genCardBadLuhn(r *rng) string {
	d := []byte(genCardDigits(r))
	last := len(d) - 1
	d[last] = '0' + (d[last]-'0'+1+byte(r.intn(8)))%10
	return string(d)
}

// ibanCheck computes the two IBAN check digits for country + bban.
func ibanCheck(country, bban string) string {
	s := bban + country + "00"
	rem := 0
	for _, ch := range s {
		var v int
		switch {
		case ch >= '0' && ch <= '9':
			v = int(ch - '0')
			rem = (rem*10 + v) % 97
			continue
		default:
			v = int(ch-'A') + 10
			rem = (rem*100 + v) % 97
		}
	}
	return fmt.Sprintf("%02d", 98-rem)
}

func letters(r *rng, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('A' + r.intn(26))
	}
	return string(b)
}

func genIBANRaw(r *rng) (country, check, bban string) {
	switch r.intn(4) {
	case 0:
		country, bban = "GB", letters(r, 4)+r.digits(14)
	case 1:
		country, bban = "DE", r.digits(18)
	case 2:
		country, bban = "NL", letters(r, 4)+r.digits(10)
	default:
		country, bban = "ES", r.digits(20)
	}
	return country, ibanCheck(country, bban), bban
}

func genIBAN(r *rng) string {
	c, k, b := genIBANRaw(r)
	s := c + k + b
	if r.intn(2) == 0 {
		return group4(s, " ")
	}
	return s
}

func genIBANBadCheck(r *rng) string {
	c, k, b := genIBANRaw(r)
	bad := fmt.Sprintf("%02d", (int(k[0]-'0')*10+int(k[1]-'0')+1+r.intn(50))%97+2)
	if bad == k {
		bad = "01"
	}
	return group4(c+bad+b, " ")
}

func genSSN(r *rng) string {
	area := 1 + r.intn(899)
	for area == 666 {
		area = 1 + r.intn(899)
	}
	return fmt.Sprintf("%03d-%02d-%04d", area, 1+r.intn(99), 1+r.intn(9999))
}

// Verhoeff tables.
var (
	verD = [10][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
		{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
		{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
		{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verP = [8][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
		{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
		{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
		{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
	verInv = [10]int{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}
)

// verhoeffCheck returns the Verhoeff check digit for payload.
func verhoeffCheck(payload string) byte {
	c := 0
	for i := 0; i < len(payload); i++ {
		d := int(payload[len(payload)-1-i] - '0')
		c = verD[c][verP[(i+1)%8][d]]
	}
	return byte('0' + verInv[c])
}

func genAadhaar(r *rng) string {
	payload := string(rune('2'+r.intn(8))) + r.digits(10)
	return group4(payload+string(verhoeffCheck(payload)), " ")
}

func genPhone(r *rng) string {
	area := []string{"212", "312", "415", "617", "206"}[r.intn(5)]
	line := fmt.Sprintf("01%02d", r.intn(100))
	switch r.intn(3) {
	case 0:
		return fmt.Sprintf("(%s) 555-%s", area, line)
	case 1:
		return fmt.Sprintf("+1 %s-555-%s", area, line)
	}
	return fmt.Sprintf("+44 7700 900%03d", r.intn(1000))
}

func genEmail(r *rng) string {
	first := []string{"alex", "maria", "jun", "fatima", "oliver", "priya", "noah", "lena"}[r.intn(8)]
	last := []string{"stone", "garcia", "tanaka", "khan", "smith", "rao", "berg", "costa"}[r.intn(8)]
	dom := []string{"example.com", "example.org", "example.net"}[r.intn(3)]
	return fmt.Sprintf("%s.%s%d@%s", first, last, r.intn(100), dom)
}

func genNINO(r *rng) string {
	const first = "ABCEGHJKLMNPRSTWXYZ"
	const second = "ABCEGHJKLMNPRSTWXYZ"
	bad := map[string]bool{"BG": true, "GB": true, "NK": true, "KN": true, "TN": true, "NT": true, "ZZ": true}
	var p string
	for {
		p = string(first[r.intn(len(first))]) + string(second[r.intn(len(second))])
		if !bad[p] {
			break
		}
	}
	d := r.digits(6)
	sfx := string(rune('A' + r.intn(4)))
	if r.intn(2) == 0 {
		return fmt.Sprintf("%s %s %s %s %s", p, d[:2], d[2:4], d[4:], sfx)
	}
	return p + d + sfx
}

func genPAN(r *rng) string {
	return letters(r, 3) + "P" + letters(r, 1) + r.digits(4) + letters(r, 1)
}

func genNPI(r *rng) string {
	payload := string(rune('1'+r.intn(2))) + r.digits(8)
	return payload + string(luhnCheck("80840"+payload))
}

func genDEA(r *rng) string {
	reg := []byte("ABFGM")[r.intn(5)]
	d := r.digits(6)
	n := func(i int) int { return int(d[i] - '0') }
	check := (n(0) + n(2) + n(4) + 2*(n(1)+n(3)+n(5))) % 10
	return string(reg) + letters(r, 1) + d + fmt.Sprint(check)
}

// genISBN13 is a valid ISBN-13 (a checksum shape that is not PII).
func genISBN13(r *rng) string {
	p := "978" + r.digits(9)
	sum := 0
	for i := 0; i < 12; i++ {
		w := 1
		if i%2 == 1 {
			w = 3
		}
		sum += int(p[i]-'0') * w
	}
	c := (10 - sum%10) % 10
	return fmt.Sprintf("%s-%s-%s-%s-%d", p[:3], p[3:4], p[4:8], p[8:12], c)
}
