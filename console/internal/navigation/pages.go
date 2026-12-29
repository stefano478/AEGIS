package navigation

type Page int

const (
	Overview Page = iota
	Discovery
	RunTool
	Quarantine
	AuditLog
	Benchmark
	Architecture
)

type PageInfo struct {
	Title string
	Short string
}

// Pages is ordered to match shortcuts 1 through 7.
var Pages = [...]PageInfo{
	{"Panoramica", "Panoramica"},
	{"Discovery", "Discovery"},
	{"Esecuzione tool", "Esec. tool"},
	{"Quarantena", "Quarantena"},
	{"Audit log", "Audit log"},
	{"Benchmark", "Benchmark"},
	{"Architettura", "Archit."},
}

func Shortcut(key rune) (Page, bool) {
	index := int(key - '1')
	return Page(index), index >= 0 && index < len(Pages)
}
