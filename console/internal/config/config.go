package config

import (
	"flag"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
)

const (
	DefaultGatewayURL = "http://127.0.0.1:8080"
	GatewayEnv        = "AEGIS_CONSOLE_GATEWAY_URL"
)

type Config struct {
	BenchmarkDir, BenchmarkResults, BenchmarkBaseline       string
	BenchmarkEvidence                                       bool
	GatewayURL                                              url.URL
	AdminProject, AdminSnapshot, AdminActor, ExportSnapshot string
}

func Load(args []string, getenv func(string) string, output io.Writer) (Config, error) {
	defaultURL := getenv(GatewayEnv)
	if defaultURL == "" {
		defaultURL = DefaultGatewayURL
	}

	flags := flag.NewFlagSet("security-console", flag.ContinueOnError)
	// FlagSet prints parsing errors in English. Report them in Italian instead.
	flags.SetOutput(io.Discard)
	gateway := flags.String("gateway", defaultURL, "URL di base del Gateway (HTTP o HTTPS)")
	project := flags.String("admin-project", "", "progetto Docker Compose per le letture amministrative")
	snapshot := flags.String("admin-snapshot", "", "snapshot amministrativo da importare")
	actor := flags.String("admin-actor", "", "identificativo che abilita la modalità amministrativa")
	export := flags.String("export-admin-snapshot", "", "esporta uno snapshot del progetto e termina")
	benchDir := flags.String("benchmark-dir", "../infra/eval/results", "directory con output Harness")
	benchResults := flags.String("benchmark-results", "", "percorso del report da visualizzare")
	benchBaseline := flags.String("benchmark-baseline", "", "percorso del report di baseline")
	benchEvidence := flags.Bool("benchmark-evidence", false, "legge gli artefatti di validazione adiacenti ai report")
	flags.Usage = func() {
		fmt.Fprintln(output, "Uso: security-console [-gateway URL] [-admin-project NOME | -admin-snapshot FILE] [-admin-actor ID] [-export-admin-snapshot FILE]")
		fmt.Fprintf(output, "URL di base del Gateway (HTTP o HTTPS). Predefinito %s; variabile %s.\n",
			DefaultGatewayURL, GatewayEnv)
		fmt.Fprintln(output, "Benchmark: -benchmark-dir DIR -benchmark-results FILE -benchmark-baseline FILE [-benchmark-evidence]")
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return Config{}, err
		}
		return Config{}, fmt.Errorf("opzioni non valide. Usa -help per visualizzare la sintassi")
	}
	if flags.NArg() != 0 {
		return Config{}, fmt.Errorf("argomenti posizionali non supportati. Usa -help per visualizzare la sintassi")
	}

	base, err := url.Parse(*gateway)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" ||
		base.User != nil || base.ForceQuery || base.RawQuery != "" || strings.Contains(*gateway, "#") ||
		(base.EscapedPath() != "" && base.EscapedPath() != "/") {
		return Config{}, fmt.Errorf("l'indirizzo del Gateway deve essere un URL di base come %s", DefaultGatewayURL)
	}
	if port := base.Port(); port != "" || strings.HasSuffix(base.Host, ":") {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return Config{}, fmt.Errorf("la porta del Gateway deve essere compresa tra 1 e 65535")
		}
	}
	base.Path = ""
	return Config{BenchmarkDir: *benchDir, BenchmarkResults: *benchResults, BenchmarkBaseline: *benchBaseline, BenchmarkEvidence: *benchEvidence, GatewayURL: *base, AdminProject: *project, AdminSnapshot: *snapshot, AdminActor: *actor, ExportSnapshot: *export}, nil
}
