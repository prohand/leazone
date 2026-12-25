// Command leazone is a lightweight DNS + DHCP server with high availability.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/prohand/leazone/internal/app"
	"github.com/prohand/leazone/internal/caps"
	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/control"
	"github.com/prohand/leazone/internal/logging"
	"github.com/prohand/leazone/internal/store"
	"github.com/prohand/leazone/internal/version"
	"github.com/prohand/leazone/internal/witness"

	_ "time/tzdata" // the scratch image has no zoneinfo
)

const usage = `Leazone - serveur DNS + DHCP léger avec haute disponibilité

Usage : leazone <commande> [options]

Commandes :
  serve                         Lance le nœud (commande par défaut)
  witness                       Lance le témoin de cluster (3e hôte)
  cluster gen-key               Affiche une nouvelle clé de cluster aléatoire (32 octets)
  cluster witness-key           Affiche la clé du témoin, dérivée de la clé de cluster
                                (celle du nœud lancé, ou LEAZONE_CLUSTER_KEY_FILE) : c'est
                                le seul secret du témoin
  healthcheck                   Vérifie que le nœud répond (HEALTHCHECK Docker)
  admin reset-mfa <user>        Supprime le MFA d'un compte (secours)
  admin reset-password <user>   Donne un nouveau mot de passe à un compte (secours)
  admin reset-ui-allowlist      Vide la liste d'IP autorisées pour l'interface
  admin setup-code              Affiche le code du premier démarrage (création du compte admin)
  backup [-o fichier] [--password-file f]
                                Sauvegarde toute la config en YAML (sortie standard par défaut).
                                Mot de passe : --password-file ou LEAZONE_BACKUP_PASSWORD_FILE
  restore <fichier|-> [--dry-run] [--password-file f] [--keep-tokens] [--accept-old-format]
                                Remplace la config par une sauvegarde (- = entrée standard).
                                --keep-tokens : laisse actifs les jetons d'API d'une autre installation.
                                --accept-old-format : accepte un fichier de Leazone 1.7.1 ou avant
  migrate status                Affiche la version du schéma de la base
  migrate down --to N           Revient au schéma N (nœud arrêté)
  caps                          Affiche les capabilities Linux effectives
  version                       Affiche la version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "serve":
		return serve()
	case "healthcheck":
		return healthcheck(stderr)
	case "admin":
		return admin(args, stdout, stderr)
	case "migrate":
		return migrate(args, stdout, stderr)
	case "caps":
		return showCaps(stdout)
	case "backup":
		return backupCmd(args, stdout, stderr)
	case "restore":
		return restoreCmd(args, os.Stdin, stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "leazone %s (commit %s, built %s, schema %d, cluster protocol %s)\n",
			version.Version, version.Commit, version.BuildDate, store.LatestSchema(), version.ClusterProtocol)
		return 0
	case "internal":
		return internal(args, stderr)
	case "witness":
		return runWitness()
	case "cluster":
		return clusterCmd(args, stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "commande inconnue : %s\n\n%s", cmd, usage)
	return 2
}

func loadConfig(stderr io.Writer) (*config.Config, bool) {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, "configuration :", err)
		return nil, false
	}
	return cfg, true
}

// privateFiles makes every file the long-running process creates private
// (database, WAL, backups, keys, logs): nothing it writes is meant for
// other local users.
func privateFiles() { syscall.Umask(0o077) }

func serve() int {
	privateFiles()
	cfg, ok := loadConfig(os.Stderr)
	if !ok {
		return 1
	}
	log, closer := logging.Setup(cfg.LogLevel, cfg.LogFormat, cfg.LogDir)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := app.Run(ctx, cfg, log)
	stop()
	if errors.Is(err, app.ErrRestart) {
		// New settings saved from the web interface: start again in a fresh
		// process (every socket of this one is closed on exec).
		closer.Close()
		exe, xerr := os.Executable()
		if xerr == nil {
			xerr = syscall.Exec(exe, os.Args, os.Environ())
		}
		// Exec failed: exit, Docker (restart: unless-stopped) starts the
		// container again.
		fmt.Fprintln(os.Stderr, "restart:", xerr)
		return 3
	}
	defer closer.Close()
	if err != nil {
		log.Error("fatal", "err", err)
		return 1
	}
	return 0
}

// runWitness runs the tie-breaker of a two-node cluster (third host).
func runWitness() int {
	privateFiles()
	cfg, ok := loadConfig(os.Stderr)
	if !ok {
		return 1
	}
	log, closer := logging.Setup(cfg.LogLevel, cfg.LogFormat, cfg.LogDir)
	defer closer.Close()
	key, legacy, err := witness.ResolveKey(cfg.WitnessKey, cfg.ClusterKey)
	if err != nil {
		log.Error("fatal", "err", err)
		return 1
	}
	if legacy {
		log.Warn("SÉCURITÉ : le témoin a reçu la clé de cluster (LEAZONE_CLUSTER_KEY_FILE). Elle permet de se faire passer " +
			"pour un nœud. Remplacez-la par la clé témoin : sur un nœud, « leazone cluster witness-key », copiez la clé " +
			"dans un fichier sur le témoin, utilisez LEAZONE_WITNESS_KEY_FILE et supprimez la clé de cluster de cet hôte (voir le README).")
	}
	if err := app.CheckWritable(cfg.DataDir); err != nil {
		log.Error("fatal", "err", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := app.ServeControl(ctx, cfg.ControlSocket, func(context.Context, control.Request) control.Response {
		return control.Response{OK: true, Message: "ok"}
	}, log); err != nil {
		log.Warn("control socket", "err", err)
	}
	if err := witness.Run(ctx, cfg.ClusterListen, cfg.DataDir, key, log); err != nil {
		log.Error("fatal", "err", err)
		return 1
	}
	return 0
}

const witnessKeyNote = "clé pour un témoin et des nœuds plus récents que la 1.8.0 : un témoin plus ancien la refuse, et un témoin qui l'a refuse un nœud plus ancien"

// clusterCmd holds the cluster key helpers.
func clusterCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage : leazone cluster gen-key | witness-key")
		return 2
	}
	switch args[0] {
	case "gen-key":
		fmt.Fprintln(stdout, pki.GenerateClusterKey())
		return 0
	case "witness-key":
		cfg, ok := loadConfig(stderr)
		if !ok {
			return 1
		}
		if cfg.ClusterKey == "" {
			// A cluster created in the interface: its key is in the database
			// of the node, encrypted with the master key it holds.
			resp, err := control.Call(cfg.ControlSocket, control.Request{Cmd: "witness-key"}, 30*time.Second)
			if err != nil {
				fmt.Fprintln(stderr, "la clé d'un cluster créé dans l'interface est donnée par le nœud, qui doit tourner "+
					"(sinon, indiquez LEAZONE_CLUSTER_KEY_FILE) :", err)
				return 1
			}
			if !resp.OK {
				fmt.Fprintln(stderr, resp.Message)
				return 1
			}
			fmt.Fprintln(stderr, witnessKeyNote)
			fmt.Fprintln(stdout, resp.Message)
			return 0
		}
		keys, err := pki.DeriveKeys(cfg.ClusterKey)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if pki.WeakKey(cfg.ClusterKey) {
			fmt.Fprintln(stderr, "attention : la clé de cluster semble faible (utilisez leazone cluster gen-key)")
		}
		wk, err := keys.WitnessInstallKey()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stderr, witnessKeyNote)
		fmt.Fprintln(stdout, wk)
		return 0
	}
	fmt.Fprintf(stderr, "sous-commande inconnue : %s\n", args[0])
	return 2
}

func healthcheck(stderr io.Writer) int {
	cfg, ok := loadConfig(stderr)
	if !ok {
		return 1
	}
	resp, err := control.Call(cfg.ControlSocket, control.Request{Cmd: "health"}, 5*time.Second)
	if err != nil || !resp.OK {
		fmt.Fprintln(stderr, "unhealthy:", err, resp.Message)
		return 1
	}
	return 0
}

func admin(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cfg, ok := loadConfig(stderr)
	if !ok {
		return 1
	}
	req := control.Request{Cmd: args[0], Args: map[string]string{}}
	switch args[0] {
	case "reset-mfa", "reset-password":
		if len(args) != 2 {
			fmt.Fprintf(stderr, "usage : leazone admin %s <utilisateur>\n", args[0])
			return 2
		}
		req.Args["user"] = args[1]
	case "reset-ui-allowlist", "setup-code":
	default:
		fmt.Fprintf(stderr, "commande admin inconnue : %s\n", args[0])
		return 2
	}
	resp, err := control.Call(cfg.ControlSocket, req, 30*time.Second)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !resp.OK {
		fmt.Fprintln(stderr, resp.Message)
		return 1
	}
	fmt.Fprintln(stdout, resp.Message)
	return 0
}

func migrate(args []string, stdout, stderr io.Writer) int {
	cfg, ok := loadConfig(stderr)
	if !ok {
		return 1
	}
	if len(args) == 0 {
		args = []string{"status"}
	}
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	to := fs.Int("to", -1, "target schema version")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	// Refuse to touch the database while a node is running.
	if _, err := control.Call(cfg.ControlSocket, control.Request{Cmd: "health"}, time.Second); err == nil && args[0] != "status" {
		fmt.Fprintln(stderr, "Leazone tourne encore : arrêtez le nœud avant une migration manuelle")
		return 1
	}
	log, closer := logging.Setup("info", "text", "")
	defer closer.Close()
	db, err := store.Open(filepath.Join(cfg.DataDir, "leazone.db"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer db.Close()
	ctx := context.Background()
	switch args[0] {
	case "status":
		v, err := db.SchemaVersion(ctx)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "schéma de la base : %d, attendu par cette version : %d\n", v, store.LatestSchema())
		return 0
	case "down":
		if *to < 0 {
			fmt.Fprintln(stderr, "usage : leazone migrate down --to N")
			return 2
		}
		if err := db.MigrateDown(ctx, *to, filepath.Join(cfg.DataDir, "backups"), log); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "schéma ramené à la version %s\n", strconv.Itoa(*to))
		return 0
	}
	fmt.Fprintf(stderr, "sous-commande inconnue : %s\n", args[0])
	return 2
}

// showCaps prints the capabilities of the running node (through the control
// socket) or, when no node runs, what this process can raise.
func showCaps(stdout io.Writer) int {
	if cfg, err := config.Load(os.Getenv); err == nil {
		if resp, err := control.Call(cfg.ControlSocket, control.Request{Cmd: "caps"}, 2*time.Second); err == nil && resp.OK {
			fmt.Fprintln(stdout, resp.Message)
			return 0
		}
	}
	st, err := caps.Raise()
	if err != nil {
		fmt.Fprintln(stdout, caps.Current().String())
		return 0
	}
	fmt.Fprintln(stdout, st.String())
	return 0
}

// internal holds commands used while building the image.
func internal(args []string, stderr io.Writer) int {
	if len(args) == 3 && args[0] == "install" {
		// Copy the binary and set its file capabilities in a single image layer.
		if err := install(args[1], args[2]); err != nil {
			fmt.Fprintln(stderr, "install:", err)
			return 1
		}
		return 0
	}
	if len(args) >= 1 && args[0] == "setcap" {
		path := "/leazone"
		if len(args) == 2 {
			path = args[1]
		}
		// Reserved to the image build. On a host, every user who can run the
		// binary would get these network capabilities with a configuration
		// of their own (LEAZONE_VIP...): others lose the right to run it.
		if err := restrictExec(path); err != nil {
			fmt.Fprintln(stderr, "setcap:", err)
			return 1
		}
		if err := caps.SetFile(path); err != nil {
			fmt.Fprintln(stderr, "setcap:", err)
			return 1
		}
		fmt.Fprintf(stderr, "attention : %s a maintenant les capabilities NET_BIND_SERVICE, NET_RAW et NET_ADMIN pour quiconque "+
			"peut l'exécuter. Commande réservée à l'image Docker ; hors image, seuls le propriétaire et le groupe du fichier "+
			"peuvent l'exécuter (droits ramenés à 0750 au plus).\n", path)
		return 0
	}
	fmt.Fprintln(stderr, "usage : leazone internal setcap [path] | install <src> <dst>  (construction de l'image Docker seulement)")
	return 2
}

// restrictExec removes every right of "others" on path (setcap outside
// the image).
func restrictExec(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	return os.Chmod(path, fi.Mode().Perm()&0o750)
}

func install(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return caps.SetFile(dst)
}

func readPasswordFile(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func backupCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("o", "", "fichier de sortie (défaut : sortie standard)")
	pwFile := fs.String("password-file", "", "fichier contenant le mot de passe")
	flags, pos := splitFlags(fs, args)
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	if pos = append(pos, fs.Args()...); len(pos) > 0 {
		fmt.Fprintln(stderr, "argument inattendu : "+strings.Join(pos, " ")+" (fichier de sortie : -o fichier)")
		return 2
	}
	cfg, ok := loadConfig(stderr)
	if !ok {
		return 1
	}
	pw, err := readPasswordFile(*pwFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	resp, err := control.Call(cfg.ControlSocket, control.Request{Cmd: "backup", Args: map[string]string{"password": pw}}, 2*time.Minute)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !resp.OK {
		fmt.Fprintln(stderr, resp.Message)
		return 1
	}
	content, _ := resp.Data["content"].(string)
	if *out == "" {
		fmt.Fprint(stdout, content)
		return 0
	}
	if err := os.WriteFile(*out, []byte(content), 0o600); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stderr, "Sauvegarde écrite dans %s (%d octets).\n", *out, len(content))
	return 0
}

// splitFlags separates the flags of fs (with their values, "--flag value"
// included) from the positional arguments, wherever they are on the command
// line. After "--" everything is positional.
func splitFlags(fs *flag.FlagSet, args []string) (flags, pos []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return flags, append(pos, args[i+1:]...)
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			continue // fs.Parse reports it
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return flags, pos
}

func restoreCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dry := fs.Bool("dry-run", false, "vérifie le fichier et le mot de passe sans rien écrire")
	pwFile := fs.String("password-file", "", "fichier contenant le mot de passe")
	keepTokens := fs.Bool("keep-tokens", false, "laisse actifs les jetons d'API d'une sauvegarde d'une autre installation")
	oldFormat := fs.Bool("accept-old-format", false, "accepte un fichier de Leazone 1.7.1 ou avant, dont vous êtes sûr de la provenance")
	// Accept flags before or after the file name.
	flags, pos := splitFlags(fs, args)
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	pos = append(pos, fs.Args()...)
	if len(pos) > 1 {
		fmt.Fprintln(stderr, "un seul fichier à restaurer : "+strings.Join(pos, " "))
		return 2
	}
	var file string
	if len(pos) == 1 {
		file = pos[0]
	}
	if file == "" {
		fmt.Fprintln(stderr, "usage : leazone restore <fichier|-> [--dry-run] [--password-file f] [--keep-tokens] [--accept-old-format]")
		return 2
	}
	cfg, ok := loadConfig(stderr)
	if !ok {
		return 1
	}
	var data []byte
	var err error
	if file == "-" {
		data, err = io.ReadAll(io.LimitReader(stdin, 64<<20))
	} else {
		data, err = os.ReadFile(file)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	pw, err := readPasswordFile(*pwFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	req := control.Request{Cmd: "restore", Args: map[string]string{"content": string(data), "password": pw,
		"dryRun": fmt.Sprint(*dry), "keepTokens": fmt.Sprint(*keepTokens), "acceptOldFormat": fmt.Sprint(*oldFormat)}}
	resp, err := control.Call(cfg.ControlSocket, req, 5*time.Minute)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !resp.OK {
		fmt.Fprintln(stderr, resp.Message)
		return 1
	}
	fmt.Fprintln(stdout, resp.Message)
	return 0
}
