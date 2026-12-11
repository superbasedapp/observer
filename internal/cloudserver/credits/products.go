package credits

// Product is a metered usage product: the product column of a usage row.
type Product string

// The usage products (design section 2). A later metered product adds a
// row to Products and a writer; nothing else changes.
const (
	ProductSandHoldCompute  Product = "sandhold.compute"
	ProductSandHoldVaultCPU Product = "sandhold.vault_cpu"
	ProductSandHoldCommands Product = "sandhold.commands"
)

// ProductInfo is one product's row: its label for people.
type ProductInfo struct {
	Product Product
	Label   string
}

// Products lists every usage product, in display order.
var Products = []ProductInfo{
	{ProductSandHoldCompute, "SandHold sandboxes (compute, memory, paused)"},
	{ProductSandHoldVaultCPU, "SandHold Vault busy CPU"},
	{ProductSandHoldCommands, "SandHold commands past the included ones"},
}

// KnownProduct reports a product of the table.
func KnownProduct(p Product) bool {
	for _, r := range Products {
		if r.Product == p {
			return true
		}
	}
	return false
}

// Ledger row kinds (design section 2).
const (
	KindGrant    = "grant"
	KindUsage    = "usage"
	KindTopUp    = "topup"
	KindPayment  = "payment"
	KindWriteOff = "writeoff"
	KindImport   = "import"
	KindTransfer = "transfer"
)

// LedgerKinds lists every ledger kind (the migration's CHECK holds the
// same list; TestLedgerKindsMatchMigration pins them together).
var LedgerKinds = []string{KindGrant, KindUsage, KindTopUp, KindPayment, KindWriteOff, KindImport, KindTransfer, KindRefund}
