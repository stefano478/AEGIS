package admin

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const maxLog = 32 << 20

//go:embed helper.py
var helper string

var (
	projectName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
	identifier  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}$`)
)

type Adapter struct {
	project, path, actor string
	run                  runner
}

type runner func(context.Context, []byte, string, ...string) ([]byte, error)

func New(project, path, actor string) (*Adapter, error) {
	if project != "" && (!projectName.MatchString(project) || path != "") {
		return nil, errors.New("specificare un solo progetto Docker valido oppure uno snapshot")
	}
	if actor != "" && (project == "" || strings.TrimSpace(actor) == "" || Text(actor) != actor || strings.ContainsRune(actor, '\n')) {
		return nil, errors.New("la modalità amministrativa richiede un progetto e un identificativo amministratore valido")
	}
	return &Adapter{project: project, path: path, actor: actor, run: runCommand}, nil
}

func (a *Adapter) Enabled() bool { return a != nil && (a.project != "" || a.path != "") }
func (a *Adapter) Actor() string {
	if a == nil {
		return ""
	}
	return a.actor
}

type Archive struct {
	Data  []byte `json:"data"`
	Error string `json:"error,omitempty"`
}

type Snapshot struct {
	Origin     string    `json:"origin"`
	Captured   time.Time `json:"captured_at"`
	Gateway    Archive   `json:"gateway"`
	Evaluator  Archive   `json:"evaluator"`
	Quarantine Archive   `json:"quarantine"`
}

func (a *Adapter) Load(ctx context.Context) (Snapshot, error) {
	if !a.Enabled() {
		return Snapshot{}, errors.New("selezionare un progetto o uno snapshot")
	}
	if a.path != "" {
		f, err := os.Open(a.path)
		if err != nil {
			return Snapshot{}, err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 5*maxLog+1))
		if err != nil {
			return Snapshot{}, err
		}
		if len(data) > 5*maxLog {
			return Snapshot{}, errors.New("snapshot troppo grande")
		}
		var s Snapshot
		if err := json.Unmarshal(data, &s); err != nil {
			return Snapshot{}, err
		}
		if s.Origin == "" || s.Captured.IsZero() {
			return Snapshot{}, errors.New("snapshot senza provenienza o timestamp")
		}
		s.Origin = "Snapshot importato " + filepath.Base(a.path) + " · " + s.Origin
		return s, nil
	}

	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	s := Snapshot{Origin: "Docker · " + a.project}
	gateway, gwErr := a.container(ctx, "gateway")
	evaluator, evErr := a.container(ctx, "evaluator")
	load := func(id string, err error, args ...string) Archive {
		if err != nil {
			return Archive{Error: err.Error()}
		}
		data, err := a.run(ctx, nil, "docker", append([]string{"exec", id}, args...)...)
		if err != nil {
			return Archive{Error: err.Error()}
		}
		return Archive{Data: data}
	}
	s.Gateway = load(gateway, gwErr, "head", "-c", fmt.Sprint(maxLog+1), "/data/gateway-audit.jsonl")
	s.Evaluator = load(evaluator, evErr, "head", "-c", fmt.Sprint(maxLog+1), "/data/audit.jsonl")
	s.Quarantine = load(evaluator, evErr, "python", "-c", helper, "quarantine")
	s.Captured = time.Now()
	return s, nil
}

func (a *Adapter) container(ctx context.Context, service string) (string, error) {
	out, err := a.run(ctx, nil, "docker", "ps", "--no-trunc", "--filter",
		"label=com.docker.compose.project="+a.project, "--filter", "label=com.docker.compose.service="+service,
		"--format", "{{.ID}}")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(out))
	if !containerID.MatchString(id) {
		return "", fmt.Errorf("atteso un solo container attivo per %s/%s", a.project, service)
	}
	return id, nil
}

// Verify passes the same bytes presented by the Audit page to the original verifier.
func (a *Adapter) Verify(ctx context.Context, archive Archive) (string, error) {
	if archive.Error != "" || archive.Data == nil || len(archive.Data) > maxLog {
		return "", errors.New("archivio Evaluator indisponibile o oltre il limite")
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if a.project != "" {
		id, err := a.container(ctx, "evaluator")
		if err != nil {
			return "", err
		}
		out, err := a.run(ctx, archive.Data, "docker", "exec", "-i", id, "python", "-c", helper, "verify")
		return strings.TrimSpace(string(out)), err
	}
	dir, err := os.MkdirTemp("", "aegis-audit-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, archive.Data, 0600); err != nil {
		return "", err
	}
	out, err := a.run(ctx, nil, "quarantine-admin", "--audit-log", path, "verify-audit")
	return strings.TrimSpace(string(out)), err
}

// Approve delegates to the original CLI against the selected live project.
func (a *Adapter) Approve(ctx context.Context, approval string, confirmed bool) (string, error) {
	if a.Actor() == "" || !confirmed || !identifier.MatchString(approval) {
		return "", errors.New("approvazione amministrativa non autorizzata")
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	id, err := a.container(ctx, "evaluator")
	if err != nil {
		return "", err
	}
	out, err := a.run(ctx, nil, "docker", "exec", id, "quarantine-admin",
		"--database", "/data/quarantine.db", "--audit-log", "/data/audit.jsonl",
		"approve", approval, "--actor="+a.actor)
	return strings.TrimSpace(string(out)), err
}

type limitedBuffer struct {
	bytes.Buffer
	remaining int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.remaining {
		return 0, errors.New("output oltre il limite")
	}
	b.remaining -= len(p)
	return b.Buffer.Write(p)
}

func runCommand(ctx context.Context, input []byte, program string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(input)
	out, stderr := &limitedBuffer{remaining: maxLog + 1}, &limitedBuffer{remaining: 8192}
	cmd.Stdout, cmd.Stderr = out, stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w %s", program, err, Text(strings.TrimSpace(stderr.String())))
	}
	data := out.Bytes()
	if len(data) == 0 {
		data = []byte{}
	}
	return data, nil
}
