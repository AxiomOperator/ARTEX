package enrich

import (
	"os"
	"testing"

	"github.com/AxiomOperator/ARTEX/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}
