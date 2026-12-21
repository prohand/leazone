package offsite

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const tmpfsMagic = 0x01021994

// inMemory reports whether dir is lost at the next restart (tmpfs).
var inMemory = func(dir string) bool {
	var st syscall.Statfs_t
	return syscall.Statfs(dir, &st) == nil && int64(st.Type) == tmpfsMagic
}

// folder is a network share mounted in the container.
type folder struct{ dir string }

func inside(dir, parent string) bool {
	rel, err := filepath.Rel(parent, dir)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

// checkPath checks the text of a folder path.
func (s *Service) checkPath(dir string) error {
	switch {
	case dir == "":
		return errors.New("dossier obligatoire")
	case !filepath.IsAbs(dir) || len(dir) > 1000 || strings.ContainsRune(dir, 0) || dir == "/":
		return errors.New("chemin complet attendu (ex. : /backup)")
	case inside(dir, s.DataDir):
		return errors.New("ce dossier est dans les données de Leazone : choisissez un partage réseau monté ailleurs")
	}
	return nil
}

// openFolder checks the folder again each time, links followed: the share
// may have been unmounted since.
func (s *Service) openFolder(f Fields) (target, error) {
	dir, err := filepath.EvalSymlinks(f.Path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errors.New("ce dossier n'existe pas dans le conteneur : montez-le dans le fichier compose")
		}
		return nil, folderErr(err)
	}
	data, err := filepath.EvalSymlinks(s.DataDir)
	if err != nil {
		return nil, err
	}
	if err := s.checkPath(dir); err != nil {
		return nil, err
	}
	fi, err := os.Stat(dir)
	switch {
	case err != nil:
		return nil, folderErr(err)
	case !fi.IsDir():
		return nil, errors.New("ce n'est pas un dossier")
	case inside(dir, data):
		return nil, errors.New("ce dossier est dans les données de Leazone")
	case inMemory(dir):
		return nil, errors.New("ce dossier est en mémoire, effacé au redémarrage : montez un partage réseau")
	}
	return folder{dir}, nil
}

func (t folder) close() {}

func (t folder) put(_ context.Context, name string, data []byte) error {
	tmp := filepath.Join(t.dir, name+partSuffix)
	// Another machine may write there too: never follow a link.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return folderErr(err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(t.dir, name))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return folderErr(err)
}

func (t folder) list(context.Context) ([]entry, error) {
	files, err := os.ReadDir(t.dir)
	if err != nil {
		return nil, folderErr(err)
	}
	out := []entry{}
	for _, f := range files {
		if !strings.HasPrefix(f.Name(), "leazone-") || !f.Type().IsRegular() || len(out) >= maxEntries {
			continue
		}
		if fi, err := f.Info(); err == nil {
			out = append(out, entry{f.Name(), fi.Size()})
		}
	}
	return out, nil
}

func (t folder) get(_ context.Context, name string) ([]byte, error) {
	f, err := os.OpenFile(filepath.Join(t.dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrMissing
	}
	if err != nil {
		return nil, folderErr(err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, ErrMissing
	}
	return readAll(f)
}

func (t folder) del(_ context.Context, name string) error {
	return folderErr(os.Remove(filepath.Join(t.dir, name)))
}

func folderErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrPermission):
		return errors.New("Leazone n'a pas le droit d'écrire ou de lire dans ce dossier : vérifiez son propriétaire (UID du conteneur)")
	case errors.Is(err, syscall.EROFS):
		return errors.New("ce dossier est en lecture seule")
	case errors.Is(err, syscall.ENOSPC):
		return errors.New("plus de place dans ce dossier")
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return err
}
