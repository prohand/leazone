package offsite

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

/*
 * Small S3 client: PUT, GET, DELETE and ListObjectsV2, signed with AWS
 * Signature Version 4. The secret key never leaves the server, only
 * signatures do. https only, certificate always checked, no redirect.
 */

// maxAnswer bounds an answer other than a backup.
const maxAnswer = 8 << 20

type s3 struct {
	f      Fields
	secret string
	base   *url.URL // https://host, with the bucket in the name or in the path
	http   *http.Client
	now    func() time.Time
}

func newS3(f Fields, secret string) (*s3, error) {
	endpoint := f.Endpoint
	if endpoint == "" {
		endpoint = "https://s3." + f.Region + ".amazonaws.com"
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	if f.PathStyle {
		u.Path = "/" + f.Bucket
	} else {
		u.Host = f.Bucket + "." + u.Host
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if f.CA != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(f.CA)) {
			return nil, errors.New("certificat de l'autorité illisible")
		}
		conf.RootCAs = pool
	}
	return &s3{f: f, secret: secret, base: u, now: time.Now, http: &http.Client{
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  2 * time.Minute,
			MaxResponseHeaderBytes: 64 << 10,
			TLSClientConfig:        conf,
			ForceAttemptHTTP2:      true,
		},
		// A redirect would need another signature: reported instead.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *s3) close() { c.http.CloseIdleConnections() }

// key is the object name of a file.
func (c *s3) key(name string) string {
	if c.f.Prefix == "" {
		return name
	}
	return c.f.Prefix + "/" + name
}

func (c *s3) put(ctx context.Context, name string, data []byte) error {
	_, err := c.do(ctx, http.MethodPut, c.key(name), nil, data, maxAnswer)
	return err
}

func (c *s3) get(ctx context.Context, name string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, c.key(name), nil, nil, MaxFile)
}

func (c *s3) del(ctx context.Context, name string) error {
	_, err := c.do(ctx, http.MethodDelete, c.key(name), nil, nil, maxAnswer)
	return err
}

func (c *s3) list(ctx context.Context) ([]entry, error) {
	prefix := c.key("leazone-")
	out := []entry{}
	token := ""
	for {
		q := map[string]string{"list-type": "2", "prefix": prefix}
		if token != "" {
			q["continuation-token"] = token
		}
		raw, err := c.do(ctx, http.MethodGet, "", q, nil, maxAnswer)
		if err != nil {
			return nil, err
		}
		var page struct {
			Contents []struct {
				Key  string
				Size int64
			}
			IsTruncated           bool
			NextContinuationToken string
		}
		if err := xml.Unmarshal(raw, &page); err != nil {
			return nil, errors.New("réponse S3 illisible")
		}
		for _, o := range page.Contents {
			if name, ok := strings.CutPrefix(o.Key, strings.TrimSuffix(prefix, "leazone-")); ok && !strings.Contains(name, "/") {
				out = append(out, entry{name, o.Size})
			}
		}
		if !page.IsTruncated {
			return out, nil
		}
		if page.NextContinuationToken == "" || page.NextContinuationToken == token || len(out) > maxEntries || len(page.Contents) == 0 {
			return nil, errors.New("trop de fichiers à cet emplacement : utilisez un préfixe réservé à Leazone")
		}
		token = page.NextContinuationToken
	}
}

// do sends a signed request and returns the body of a 2xx answer.
func (c *s3) do(ctx context.Context, method, key string, query map[string]string, body []byte, limit int64) ([]byte, error) {
	u := *c.base
	if key != "" {
		u.Path += "/" + key
	} else {
		u.Path += "/"
	}
	u.RawPath = uriEncode(u.Path, false)
	u.RawQuery = canonicalQuery(query)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	if method == http.MethodPut {
		// Asked by buckets with object lock, checked by all.
		md := md5.Sum(body)
		req.Header.Set("Content-Md5", base64.StdEncoding.EncodeToString(md[:]))
		req.Header.Set("Content-Type", "application/yaml")
	} else {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	sign(req, c.f.AccessKey, c.secret, c.f.Region, c.now())
	req.Header.Set("User-Agent", "Leazone")
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address
		}
		return nil, fmt.Errorf("connexion impossible : %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, s3Error(resp, method)
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("lecture de la réponse : %w", err)
	}
	if int64(len(out)) > limit {
		return nil, errors.New("fichier ou réponse trop gros")
	}
	return out, nil
}

// s3Error turns an error answer into a short text.
func s3Error(resp *http.Response, method string) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var e struct {
		XMLName xml.Name `xml:"Error"`
		Code    string
		Message string
		Region  string
	}
	_ = xml.Unmarshal(raw, &e)
	switch {
	case resp.StatusCode == http.StatusNotFound && method == http.MethodGet && (e.Code == "NoSuchKey" || e.Code == ""):
		return ErrMissing
	case e.Code == "NoSuchBucket":
		return errors.New("ce bucket n'existe pas")
	case e.Code == "SignatureDoesNotMatch":
		return errors.New("clé secrète refusée (SignatureDoesNotMatch)")
	case e.Code == "InvalidAccessKeyId":
		return errors.New("clé d'accès inconnue (InvalidAccessKeyId)")
	case e.Code == "AccessDenied":
		return errors.New("accès refusé : la clé doit pouvoir lister, lire, écrire et supprimer dans ce bucket (AccessDenied)")
	case e.Code == "RequestTimeTooSkewed":
		return errors.New("l'heure du serveur Leazone est fausse (RequestTimeTooSkewed)")
	case resp.StatusCode/100 == 3 || e.Code == "AuthorizationHeaderMalformed":
		if e.Region != "" {
			return errors.New("mauvaise région : ce bucket est dans " + clip(e.Region))
		}
		return fmt.Errorf("mauvaise région ou adresse (réponse %d)", resp.StatusCode)
	}
	if t := clip(strings.TrimSpace(e.Code + " " + e.Message)); t != "" {
		return fmt.Errorf("le serveur a répondu %d (%s)", resp.StatusCode, t)
	}
	return fmt.Errorf("le serveur a répondu %d", resp.StatusCode)
}

// ---- AWS Signature Version 4 ----

// sign adds the date and the Authorization header. Every header already set
// is signed, plus the host. X-Amz-Content-Sha256 must be set.
func sign(req *http.Request, access, secret, region string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	req.Header.Set("X-Amz-Date", stamp)

	h := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		h[strings.ToLower(k)] = strings.TrimSpace(strings.Join(v, ","))
	}
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	var headers strings.Builder
	for _, k := range names {
		headers.WriteString(k + ":" + h[k] + "\n")
	}
	signed := strings.Join(names, ";")

	canonical := strings.Join([]string{req.Method, uriEncode(req.URL.Path, false), req.URL.RawQuery, headers.String(), signed,
		h["x-amz-content-sha256"]}, "\n")
	scope := day + "/" + region + "/s3/aws4_request"
	hash := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(hash[:])

	k := mac([]byte("AWS4"+secret), day)
	for _, part := range []string{region, "s3", "aws4_request", toSign} {
		k = mac(k, part)
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+access+"/"+scope+",SignedHeaders="+signed+",Signature="+hex.EncodeToString(k))
}

func mac(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// canonicalQuery encodes and sorts the parameters as the signature wants.
func canonicalQuery(q map[string]string) string {
	out := make([]string, 0, len(q))
	for k, v := range q {
		out = append(out, uriEncode(k, true)+"="+uriEncode(v, true))
	}
	sort.Strings(out)
	return strings.Join(out, "&")
}

// uriEncode is the encoding of the signature: everything but letters,
// digits, - . _ ~ (and "/" in a path).
func uriEncode(s string, slash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 || (c == '/' && !slash) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
