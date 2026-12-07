package domain

// Con questo Fingerprint posso andare a determinare un tool in modo deterministico
type Fingerprint string

// Tool è il descrittore di un tool, con i vari campi che il modello può leggere, post creazione
// non può essere modificato
type Tool struct {
	Backend      string // backend di provenienza
	Name         string
	Title        string
	Description  string
	InputSchema  any //TODO: Questo diventerà un tipo concreto dopo aver capito cosa arriva dall'SDK
	OutputSchema any
}

// Il metodo seguente va a calcolare l'impronta canonica del tool, deve essere DETERMINISTICA
// deve essere sensibile a ogni campo ispezionato
// NOTE: Ricorda che questo tipo di sintassi (t Tool) in questo caso è il receiver, ovvero il tipo su cui può essere richiamato questo metodo
func (t Tool) Fingerprint() Fingerprint {
	//TODO: Serializzazione canonica, da capire quale algoritmo utilizzare
	return ""
}
