package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"
)

// Format identifies the files written: a short YAML header, then the tables
// and the data key, compressed and encrypted with a random key of the file.
// That key is encrypted with the password key. The header is authenticated
// with the data, and nothing else is read before the data is.
const Format = "leazone-backup/2"

// formatV1 is the format of Leazone 1.7.1 and before, restored only when the
// administrator accepts it (ErrOldFormat). Its tables are in clear, only their
// HMAC (keyed by the data key, which never changes) protects them; the date,
// node and version of the header are not authenticated.
const formatV1 = "leazone-backup/1"

// KDF parameters (stored in the file so they can evolve).
type KDF struct {
	Name      string `yaml:"name" json:"name"`
	Time      uint32 `yaml:"time" json:"time"`
	MemoryKiB uint32 `yaml:"memoryKiB" json:"memoryKiB"`
	Threads   uint8  `yaml:"threads" json:"threads"`
	Salt      string `yaml:"salt" json:"salt"`
}

// header is the readable part of a file.
type header struct {
	Format    string    `yaml:"format" json:"format"`
	Version   string    `yaml:"version" json:"version"`
	Schema    int       `yaml:"schema" json:"schema"`
	CreatedAt time.Time `yaml:"createdAt" json:"createdAt"`
	Node      string    `yaml:"node" json:"node"`
	KDF       KDF       `yaml:"kdf" json:"kdf"`
	// Key is the key of the file (v1: the data key), encrypted with the
	// password key.
	Key string `yaml:"key" json:"-"`
	// MAC (v1 only) is the HMAC-SHA256 of the tables.
	MAC string `yaml:"mac,omitempty" json:"-"`
}

// aad binds the header to the encrypted data.
func (h header) aad() ([]byte, error) {
	h.CreatedAt = h.CreatedAt.UTC()
	return json.Marshal(h)
}

// payload is the encrypted part of a file.
type payload struct {
	DataKey []byte                      `json:"dataKey"`
	Tables  map[string][]map[string]any `json:"tables"`
}

// File is the content of a backup.
type File struct {
	header
	Tables map[string][]map[string]any
}

// Purposes of the encrypted keys (additional data). They differ, so that the
// data key of an old file cannot pass for the key of a new one.
const (
	purposeV1 = "leazone-backup-dek"
	purposeV2 = "leazone-backup-file-key"
)

const (
	maxHeader   = 8 << 10
	maxHeaderV1 = 64 << 10
	maxPayload  = 512 << 20 // once decompressed
	// maxNodesV1 bounds the size in memory of an old file (about 300 bytes a
	// node), which is parsed before it is authenticated. A real file of
	// 32 MiB, the most a restore takes, has about 2 million.
	maxNodesV1 = 3_000_000
)

// Bounds of the KDF parameters read from a file: a crafted file must not
// make the server spend gigabytes or minutes (even for a dry run).
const (
	maxKDFTime      = 10
	maxKDFMemoryKiB = 256 << 10 // 256 MiB
	maxKDFThreads   = 16
)

func deriveKey(password string, k KDF) ([]byte, error) {
	salt, err := base64.StdEncoding.DecodeString(k.Salt)
	if err != nil || k.Name != "argon2id" || k.Time == 0 || k.MemoryKiB < 8 || k.Threads == 0 ||
		k.MemoryKiB > maxKDFMemoryKiB || k.Time > maxKDFTime || k.Threads > maxKDFThreads {
		return nil, ErrFormat
	}
	return argon2.IDKey([]byte(password), salt, k.Time, k.MemoryKiB, k.Threads, 32), nil
}

// encode writes a file. h.KDF.Salt and h.Key are filled in.
func encode(h header, password string, dek []byte, tables map[string][]map[string]any) ([]byte, error) {
	salt, fileKey := make([]byte, 16), make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(fileKey); err != nil {
		return nil, err
	}
	h.KDF.Salt = base64.StdEncoding.EncodeToString(salt)
	key, err := deriveKey(password, h.KDF)
	if err != nil {
		return nil, err
	}
	if h.Key, err = seal(key, fileKey, []byte(purposeV2)); err != nil {
		return nil, err
	}
	aad, err := h.aad()
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(payload{DataKey: dek, Tables: tables})
	if err != nil {
		return nil, err
	}
	if len(plain) > maxPayload {
		return nil, errors.New("configuration trop grosse pour une sauvegarde")
	}
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	if _, err := zw.Write(plain); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	data, err := seal(fileKey, zipped.Bytes(), aad)
	if err != nil {
		return nil, err
	}
	head, err := yaml.Marshal(h)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "# Sauvegarde Leazone du %s (nœud %s).\n# Restauration : Paramètres > Sauvegarde, ou « leazone restore <fichier> ».\n"+
		"# Le contenu est chiffré ; sans le mot de passe ce fichier ne peut pas être restauré.\n",
		h.CreatedAt.Format("2006-01-02 15:04 UTC"), printable(h.Node))
	out.Write(head)
	out.WriteString("data: |\n")
	for len(data) > 0 {
		n := min(100, len(data))
		out.WriteString("  " + data[:n] + "\n")
		data = data[n:]
	}
	// The file must read back to the same content: a backup that cannot be
	// restored must fail now, not on the day it is needed.
	back, gotDEK, err := decode(out.Bytes(), password)
	if err != nil {
		return nil, fmt.Errorf("sauvegarde illisible après écriture (%v) : signalez ce problème", err)
	}
	again, err := json.Marshal(payload{DataKey: gotDEK, Tables: back.Tables})
	if err != nil {
		return nil, err
	}
	want, err := json.Marshal(payload{DataKey: dek, Tables: normalizeTables(tables)})
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(again, want) {
		return nil, errors.New("la sauvegarde relue ne correspond pas aux données : signalez ce problème")
	}
	return out.Bytes(), nil
}

// split separates the header of a file, at most limit bytes, from what
// follows the line of its last member (name).
func split(data []byte, name string, limit int) (head, body []byte, ok bool) {
	i := bytes.Index(data[:min(len(data), limit)], []byte("\n"+name+":"))
	if i < 0 {
		return nil, nil, false
	}
	return data[:i+1], data[i+1:], true
}

// decode reads a file of any known format, with its data key.
func decode(data []byte, password string) (*File, []byte, error) {
	head, body, ok := split(data, "data", maxHeader)
	if !ok {
		return decodeV1(data, password)
	}
	var h header
	if err := yaml.Unmarshal(head, &h); err != nil || h.Format != Format {
		if strings.HasPrefix(h.Format, "leazone-backup/") && h.Format != formatV1 {
			return nil, nil, ErrNewerSchema
		}
		return nil, nil, ErrFormat
	}
	key, err := deriveKey(password, h.KDF)
	if err != nil {
		return nil, nil, err
	}
	fileKey, err := open(key, h.Key, []byte(purposeV2))
	if err != nil {
		return nil, nil, err
	}
	if len(fileKey) != 32 {
		return nil, nil, ErrFormat
	}
	aad, err := h.aad()
	if err != nil {
		return nil, nil, err
	}
	// The first line is "data: |"; line breaks and spaces do not matter.
	_, body, _ = bytes.Cut(body, []byte("\n"))
	zipped, err := open(fileKey, string(bytes.Join(bytes.Fields(body), nil)), aad)
	if err != nil {
		return nil, nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(zipped))
	if err != nil {
		return nil, nil, ErrFormat
	}
	plain, err := io.ReadAll(io.LimitReader(zr, maxPayload+1))
	if err != nil || len(plain) > maxPayload {
		return nil, nil, ErrFormat
	}
	var p payload
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.UseNumber()
	if err := dec.Decode(&p); err != nil || len(p.DataKey) != 32 {
		return nil, nil, ErrFormat
	}
	return &File{header: h, Tables: normalizeTables(p.Tables)}, p.DataKey, nil
}

// isV1 reports whether decode would read data as a file of the first format.
func isV1(data []byte) bool {
	if _, _, ok := split(data, "data", maxHeader); ok {
		return false
	}
	head, _, ok := split(data, "tables", maxHeaderV1)
	var h header
	return ok && yaml.Unmarshal(head, &h) == nil && h.Format == formatV1
}

// decodeV1 reads a file of the first format (tables in clear).
func decodeV1(data []byte, password string) (*File, []byte, error) {
	head, body, ok := split(data, "tables", maxHeaderV1)
	if !ok {
		return nil, nil, ErrFormat
	}
	var h header
	if err := yaml.Unmarshal(head, &h); err != nil || h.Format != formatV1 {
		return nil, nil, ErrFormat
	}
	key, err := deriveKey(password, h.KDF)
	if err != nil {
		return nil, nil, err
	}
	dek, err := open(key, h.Key, []byte(purposeV1))
	if err != nil {
		return nil, nil, err
	}
	if len(dek) != 32 {
		return nil, nil, ErrFormat
	}
	// The tables are not authenticated yet: bound what they may build.
	if yamlNodes(body) > maxNodesV1 {
		return nil, nil, ErrFormat
	}
	var t struct {
		Tables map[string][]map[string]any `yaml:"tables"`
	}
	if err := yaml.Unmarshal(body, &t); err != nil {
		return nil, nil, ErrFormat
	}
	f := &File{header: h, Tables: normalizeTables(t.Tables)}
	mac, err := tablesMAC(dek, f.Tables)
	if err != nil {
		return nil, nil, err
	}
	if !hmac.Equal([]byte(mac), []byte(h.MAC)) {
		return nil, nil, ErrPassword
	}
	return f, dek, nil
}

// yamlNodes is an upper bound of the number of nodes of a YAML text: two a
// line (key and value), one more for each nested list, two for each separator
// of an inline list or map.
func yamlNodes(b []byte) int {
	n := 0
	for sep, nodes := range map[string]int{"\n": 2, "\r": 2, "\u0085": 2, "\u2028": 2, "\u2029": 2, "- ": 1, "-\t": 1, ",": 2, "[": 2, "{": 2} {
		n += nodes * bytes.Count(b, []byte(sep))
	}
	return n
}

// tablesMAC authenticates the tables of a v1 file with a key derived from
// the data key.
func tablesMAC(dek []byte, tables map[string][]map[string]any) (string, error) {
	names := make([]string, 0, len(tables))
	for n := range tables {
		names = append(names, n)
	}
	sort.Strings(names)
	mk := hmac.New(sha256.New, dek)
	mk.Write([]byte("leazone-backup-mac"))
	m := hmac.New(sha256.New, mk.Sum(nil))
	for _, n := range names {
		b, err := json.Marshal(normalizeRows(tables[n]))
		if err != nil {
			return "", err
		}
		fmt.Fprintf(m, "%s\n%s\n", n, b)
	}
	return base64.StdEncoding.EncodeToString(m.Sum(nil)), nil
}

func normalizeTables(tables map[string][]map[string]any) map[string][]map[string]any {
	out := make(map[string][]map[string]any, len(tables))
	for n, rows := range tables {
		out[n] = normalizeRows(rows)
	}
	return out
}

// normalizeRows makes values stable across JSON and YAML (numbers as
// int64 or float64, the rest as is).
func normalizeRows(rows []map[string]any) []map[string]any {
	out := make([]map[string]any, len(rows))
	for i, r := range rows {
		m := make(map[string]any, len(r))
		for k, v := range r {
			switch x := v.(type) {
			case json.Number:
				if n, err := x.Int64(); err == nil {
					v = n
				} else {
					f, _ := x.Float64()
					v = f
				}
			case int:
				v = int64(x)
			case uint64:
				v = int64(x)
			}
			m[k] = v
		}
		out[i] = m
	}
	return out
}

func seal(key, plain, aad []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, plain, aad)), nil
}

func open(key []byte, sealed string, aad []byte) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return nil, ErrFormat
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < g.NonceSize() {
		return nil, ErrFormat
	}
	pt, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], aad)
	if err != nil {
		return nil, ErrPassword
	}
	return pt, nil
}

// printable drops the control characters of a text of the header: it is
// shown on a terminal, and in an old file anybody may have written it.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// Open checks a backup file with its password and returns its content and
// data key.
func (s *Service) Open(ctx context.Context, data []byte, password string) (*File, []byte, error) {
	schema, err := s.DB.SchemaVersion(ctx)
	if err != nil {
		return nil, nil, err
	}
	f, dek, err := decode(data, password)
	if err != nil {
		return nil, nil, err
	}
	if f.Schema > schema {
		return nil, nil, ErrNewerSchema
	}
	f.Version, f.Node = printable(f.Version), printable(f.Node)
	return f, dek, nil
}
