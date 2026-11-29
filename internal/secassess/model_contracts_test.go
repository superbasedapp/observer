package secassess

import "testing"

// TestModelContractsLLMRT: the LLM red team contract is a row of the table, its
// schema word is its own, and a run of it is held to that contract: the file
// that Observer wrote is checked, a file that names another schema is refused,
// and neither is told it has no model file.
func TestModelContractsLLMRT(t *testing.T) {
	llmrtDPack(t)
	if ContractLLMRT.Schema() != SchemaLLMRT || SchemaLLMRT != "observer.llmrt.v1" {
		t.Errorf("Schema() = %q, SchemaLLMRT = %q", ContractLLMRT.Schema(), SchemaLLMRT)
	}
	if c, ok := ContractOfSchema(SchemaLLMRT); !ok || c != ContractLLMRT {
		t.Errorf("ContractOfSchema = %q, %v", c, ok)
	}
	good := Validate(llmrtDFile(t, llmrtDGoodDoc(), nil), llmrtDOpts())
	if good.LLMRT == nil || good.Report.State == ValidationInvalid || good.Report.Contract != ContractLLMRT {
		t.Fatalf("the run was not checked: %+v", good.Report)
	}
	if good.PT != nil || good.TM != nil || good.RT != nil {
		t.Error("an LLM red team run holds another kind's model")
	}
	other := Validate([]byte(`{"schema":"observer.pentest.v1","run_id":"`+modelRun+`"}`), llmrtDOpts())
	if other.Report.State != ValidationInvalid || other.LLMRT != nil {
		t.Errorf("a pen test file was read as an LLM red team run: %+v", other.Report)
	}
	for _, is := range append(append([]Issue{}, good.Report.Issues...), other.Report.Issues...) {
		if is.Code == "no_model_contract" {
			t.Errorf("issue %+v: the contract has a model file", is)
		}
	}
}

// TestModelContractsTable: the table that goes from a contract to its schema and
// back is one table, every kind with a model file is a row of it, and a schema
// word the table does not hold is no contract.
func TestModelContractsTable(t *testing.T) {
	seenContract, seenSchema := map[Contract]bool{}, map[string]bool{}
	for _, m := range ModelContracts {
		if seenContract[m.Contract] || seenSchema[m.Schema] {
			t.Errorf("a repeated row: %+v", m)
		}
		seenContract[m.Contract], seenSchema[m.Schema] = true, true
		if m.Schema == "" || m.Contract.Schema() != m.Schema {
			t.Errorf("%s: Schema() = %q, want %q", m.Contract, m.Contract.Schema(), m.Schema)
		}
		if got, ok := ContractOfSchema(m.Schema); !ok || got != m.Contract {
			t.Errorf("%s: ContractOfSchema = %q, %v", m.Schema, got, ok)
		}
	}
	for _, k := range Kinds() {
		if !k.ModelContract() {
			continue
		}
		if !seenContract[k.Contract] {
			t.Errorf("kind %s writes the contract %s, which is not a row of ModelContracts", k.ID, k.Contract)
		}
	}
	for _, s := range []string{"", "other.v1", "observer.pentest.v2", "Observer.Pentest.V1"} {
		if c, ok := ContractOfSchema(s); ok || c != "" {
			t.Errorf("ContractOfSchema(%q) = %q, %v", s, c, ok)
		}
	}
	if ContractSARIF.Schema() != "" || Contract("").Schema() != "" {
		t.Error("a contract without a model file names a schema")
	}
}
