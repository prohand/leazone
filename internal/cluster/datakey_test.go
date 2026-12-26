package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prohand/leazone/internal/cluster/pki"
	"github.com/prohand/leazone/internal/cluster/proto"
	"github.com/prohand/leazone/internal/secrets"
)

// A backup restored while a follower waits for changes: the rows come with the
// fingerprint of the key they are encrypted with.
func TestChangesNameTheKeyOfTheirRows(t *testing.T) {
	n := idleNode(t, nil)
	ctx := context.Background()
	if err := n.becomePrimary(ctx, 1, "test"); err != nil {
		t.Fatal(err)
	}
	epoch, seq := n.position(ctx)
	opener := n.d.Repl.EpochNode(ctx, epoch)
	key := secrets.NewDEK()
	fail := make(chan error, 1)
	go func() {
		time.Sleep(200 * time.Millisecond) // during the wait of hChanges
		swap := n.d.Box.BeginReplace()
		_, err := n.d.DB.Exec(`INSERT INTO vlans(id, vlan_id, name, created_at, updated_at) VALUES ('v', 7, 'v', 1, 1)`)
		fail <- errors.Join(err, swap(key))
	}()
	r := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/?after=%d&epoch=%d&node=id-a&opener=%s", seq, epoch, opener), nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: pki.NodePrefix + "id-a"}}}}
	v, code := n.hChanges(r)
	if err := <-fail; err != nil {
		t.Fatal(err)
	}
	resp, ok := v.(proto.ChangesResponse)
	if !ok || code != http.StatusOK || len(resp.Changes) == 0 {
		t.Fatalf("%d %+v", code, v)
	}
	if resp.DEK != dekFingerprint(key) {
		t.Fatal("rows of the new key sent with the fingerprint of the old one")
	}
}

// The key sent with a snapshot is the one of its rows.
func TestSnapshotKeyOfItsRows(t *testing.T) {
	n := idleNode(t, nil)
	key, reads := secrets.NewDEK(), 0
	got, err := n.withKey(func() error {
		if reads++; reads == 1 {
			return n.d.Box.Replace(key) // restored after these rows were read
		}
		return nil
	})
	if err != nil || reads != 2 || !bytes.Equal(got, key) {
		t.Fatalf("%v, %d reads, new key %v", err, reads, bytes.Equal(got, key))
	}
	if _, err := n.withKey(func() error { return n.d.Box.Replace(secrets.NewDEK()) }); !errors.Is(err, errKeyChanging) {
		t.Fatalf("key that always changes: %v", err)
	}
}
