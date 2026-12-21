package offsite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// The examples of the AWS documentation ("Authenticating Requests: Using the
// Authorization Header").
func TestSignature(t *testing.T) {
	const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	now := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		method, url, sum string
		header           map[string]string
		want             string
	}{
		{"GET", "https://examplebucket.s3.amazonaws.com/test.txt", empty, map[string]string{"Range": "bytes=0-9"},
			"f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"},
		{"PUT", "https://examplebucket.s3.amazonaws.com/test%24file.text", "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
			map[string]string{"Date": "Fri, 24 May 2013 00:00:00 GMT", "X-Amz-Storage-Class": "REDUCED_REDUNDANCY"},
			"98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"},
		{"GET", "https://examplebucket.s3.amazonaws.com/?" + canonicalQuery(map[string]string{"prefix": "J", "max-keys": "2"}), empty, nil,
			"34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"},
	} {
		req, err := http.NewRequest(c.method, c.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range c.header {
			req.Header.Set(k, v)
		}
		req.Header.Set("X-Amz-Content-Sha256", c.sum)
		sign(req, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", now)
		if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, "Signature="+c.want) {
			t.Errorf("%s %s: %s", c.method, c.url, got)
		}
	}
}

// fakeS3 is a path-style server that checks the signatures.
type fakeS3 struct {
	*httptest.Server
	mu      sync.Mutex
	objects map[string][]byte
	page    int // keys by page
	fail    int // status to answer, 0 = work
	puts    int
}

const (
	testAccess = "leazone"
	testSecret = "s3cr3t/+key"
)

func newFakeS3(t *testing.T) *fakeS3 {
	f := &fakeS3{objects: map[string][]byte{}, page: 1000}
	f.Server = httptest.NewTLSServer(f)
	t.Cleanup(f.Close)
	return f
}

func (f *fakeS3) fields() Fields {
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw})
	return Fields{Type: TypeS3, Name: "Minio", Enabled: true, Keep: 3, Endpoint: f.URL, Region: "us-east-1", Bucket: "sauve", Prefix: "maison/dns",
		AccessKey: testAccess, PathStyle: true, CA: string(ca)}
}

func (f *fakeS3) set(name string, data string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[name] = []byte(data)
}

func (f *fakeS3) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []string{}
	for k := range f.objects {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	xmlErr := func(status int, code string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `<?xml version="1.0"?><Error><Code>%s</Code><Message>no</Message></Error>`, code)
	}
	if f.fail != 0 {
		xmlErr(f.fail, "InternalError")
		return
	}
	body, _ := io.ReadAll(r.Body)
	sum := sha256.Sum256(body)
	// Signs the same request again with only the signed headers.
	auth := r.Header.Get("Authorization")
	at, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	again := r.Clone(context.Background())
	again.URL.Host, again.Header = r.Host, http.Header{}
	_, list, _ := strings.Cut(auth, "SignedHeaders=")
	list, _, _ = strings.Cut(list, ",")
	for _, h := range strings.Split(list, ";") {
		if h != "host" && h != "x-amz-date" {
			again.Header.Set(h, r.Header.Get(h))
		}
	}
	sign(again, testAccess, testSecret, "us-east-1", at)
	switch {
	case hex.EncodeToString(sum[:]) != r.Header.Get("X-Amz-Content-Sha256"):
		xmlErr(400, "XAmzContentSHA256Mismatch")
		return
	case again.Header.Get("Authorization") != auth:
		xmlErr(403, "SignatureDoesNotMatch")
		return
	}
	key, ok := strings.CutPrefix(r.URL.Path, "/sauve/")
	if !ok {
		xmlErr(404, "NoSuchBucket")
		return
	}
	switch {
	case r.Method == "PUT":
		f.objects[key] = body
		f.puts++
	case r.Method == "DELETE":
		delete(f.objects, key)
		w.WriteHeader(204)
	case key != "":
		data, ok := f.objects[key]
		if !ok {
			xmlErr(404, "NoSuchKey")
			return
		}
		_, _ = w.Write(data)
	default:
		q := r.URL.Query()
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, q.Get("prefix")) && k > q.Get("continuation-token") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		more := len(keys) > f.page
		if more {
			keys = keys[:f.page]
		}
		fmt.Fprintf(w, `<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>%v</IsTruncated>`, more)
		for _, k := range keys {
			fmt.Fprintf(w, "<Contents><Key>%s</Key><Size>%d</Size></Contents>", k, len(f.objects[k]))
		}
		if more {
			fmt.Fprintf(w, "<NextContinuationToken>%s</NextContinuationToken>", keys[len(keys)-1])
		}
		fmt.Fprint(w, "</ListBucketResult>")
	}
}

func TestS3Client(t *testing.T) {
	srv := newFakeS3(t)
	srv.page = 2
	c, err := newS3(srv.fields(), testSecret)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for i := range 5 {
		if err := c.put(ctx, fmt.Sprintf("leazone-%d", i), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	srv.set("maison/dns/leazone-/other", "x") // a sub-folder
	srv.set("maison/dns/photo.jpg", "x")
	list, err := c.list(ctx)
	if err != nil || len(list) != 5 {
		t.Fatalf("list over 3 pages: %v %v", list, err)
	}
	if err := tryOut(ctx, c); err != nil {
		t.Errorf("test: %v", err)
	}
	if _, err := c.get(ctx, "leazone-none"); err != ErrMissing {
		t.Errorf("missing file: %v", err)
	}

	bad, _ := newS3(srv.fields(), "other")
	if err := bad.put(ctx, "leazone-x", nil); err == nil || !strings.Contains(err.Error(), "clé secrète refusée") {
		t.Errorf("wrong secret: %v", err)
	}
	// Without its authority, the server is not trusted.
	f := srv.fields()
	f.CA = ""
	c, _ = newS3(f, testSecret)
	if err := c.put(ctx, "leazone-x", nil); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("unknown authority: %v", err)
	}
}

func TestS3Redirect(t *testing.T) {
	hit := false
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewTLSServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	f := (&fakeS3{Server: srv}).fields()
	c, err := newS3(f, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.put(t.Context(), "leazone-x", []byte("data")); err == nil || hit {
		t.Errorf("redirect followed: %v %v", err, hit)
	}
}

func (f *fakeS3) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.puts
}
