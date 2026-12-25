package api

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/audit"
	"github.com/prohand/leazone/internal/auth"
	"github.com/prohand/leazone/internal/config"
	"github.com/prohand/leazone/internal/sysconf"
)

// Settings that used to be environment variables: general settings (shared
// by the nodes), settings of this node (web interface address) and the
// high availability setup of this node.

func (s *Server) registerSystemRoutes() {
	adm := auth.PermAdmin
	s.handle("GET /settings/general", need(adm), s.getGeneral)
	s.handle("PUT /settings/general", needStepUp(adm), s.putGeneral)
	s.handle("PUT /settings/node", needStepUp(adm), s.putNode)
	s.handle("GET /cluster/setup", need(adm), s.getClusterSetup)
	s.handle("POST /cluster/setup", needStepUp(adm), s.createCluster)
	s.handle("PUT /cluster/setup", needStepUp(adm), s.updateCluster)
	s.handle("DELETE /cluster/setup", needStepUp(adm), s.leaveCluster)
	s.handle("GET /cluster/credentials", needStepUp(adm), s.clusterCredentials)
	s.handle("POST /system/restart", needStepUp(adm), s.restartNode)
	s.registerUpdateRoutes()
}

// restartSoon restarts the node once the response is sent.
func (s *Server) restartSoon() {
	if s.restart == nil {
		return
	}
	go func() {
		time.Sleep(time.Second)
		s.restart()
	}()
}

// sysFail maps the errors of sysconf.
func (s *Server) sysFail(w http.ResponseWriter, r *http.Request, err error) {
	var ve sysconf.ValidationError
	if errors.As(err, &ve) {
		s.fail(w, r, auth.ErrValidation(ve))
		return
	}
	s.fail(w, r, err)
}

type generalView struct {
	PublicURL         string   `json:"publicUrl"`
	TrustedProxies    []string `json:"trustedProxies"`
	LogLevel          string   `json:"logLevel"`
	AutoBackup        bool     `json:"autoBackup"`
	BackupPasswordSet bool     `json:"backupPasswordSet"`
	UpdateCheck       bool     `json:"updateCheck"`
	// HTTPListen is the address of the web interface of this node.
	HTTPListen string `json:"httpListen"`
	NodeName   string `json:"nodeName"`
	// Fixed: settings set by an environment variable or leazone.yaml
	// (read-only here), with their source.
	Fixed map[string]string `json:"fixed"`
}

func (s *Server) generalView(r *http.Request) (generalView, error) {
	g, err := s.sys.General(r.Context())
	if err != nil {
		return generalView{}, err
	}
	v := generalView{PublicURL: s.cfg.Public(), TrustedProxies: g.TrustedProxies, LogLevel: g.LogLevel,
		AutoBackup: g.AutoBackup || s.cfg.BackupPass != "", BackupPasswordSet: g.BackupPassword != "" || s.cfg.BackupPass != "", UpdateCheck: !g.NoUpdateCheck,
		HTTPListen: s.cfg.HTTPListen, NodeName: s.cfg.NodeName, Fixed: s.cfg.Fixed}
	if _, ok := s.cfg.Fixed[config.FixedTrustedProxies]; ok {
		v.TrustedProxies = s.cfg.TrustedProxies
	}
	if _, ok := s.cfg.Fixed[config.FixedLogLevel]; ok {
		v.LogLevel = s.cfg.LogLevel
	}
	if v.Fixed == nil {
		v.Fixed = map[string]string{}
	}
	if v.TrustedProxies == nil {
		v.TrustedProxies = []string{}
	}
	return v, nil
}

func (s *Server) getGeneral(w http.ResponseWriter, r *http.Request) {
	v, err := s.generalView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) putGeneral(w http.ResponseWriter, r *http.Request) {
	var in sysconf.GeneralUpdate
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if _, fixed := s.cfg.Fixed[config.FixedTrustedProxies]; in.TrustedProxies != nil && !fixed {
		if msg := s.proxiesLockOut(r, *in.TrustedProxies); msg != "" {
			s.fail(w, r, auth.ErrValidation{"trustedProxies": msg})
			return
		}
	}
	if _, err := s.sys.SetGeneral(r.Context(), in); err != nil {
		s.sysFail(w, r, err)
		return
	}
	details := map[string]any{}
	if in.PublicURL != nil {
		details["publicUrl"] = *in.PublicURL
	}
	if in.TrustedProxies != nil {
		details["trustedProxies"] = *in.TrustedProxies
	}
	if in.LogLevel != nil {
		details["logLevel"] = *in.LogLevel
	}
	if in.AutoBackup != nil {
		details["autoBackup"] = *in.AutoBackup
	}
	if in.UpdateCheck != nil {
		details["updateCheck"] = *in.UpdateCheck
	}
	if in.BackupPassword != "" {
		details["backupPassword"] = "changed"
	}
	s.record(r, "settings.update", "general", audit.Success, details)
	s.getGeneral(w, r)
}

// proxiesLockOut tells why these trusted proxies would close the interface to
// the admin who sends them ("" when they do not): without its proxy, a client is
// seen with the address of the proxy, which the allow-list may not have.
func (s *Server) proxiesLockOut(r *http.Request, list []string) string {
	nets := s.auth.Security().AllowedNetworks()
	if len(nets) == 0 {
		return ""
	}
	var proxies []netip.Prefix
	for _, v := range list {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		p, err := config.ParsePrefixOrAddr(v)
		if err != nil {
			return "" // refused with its own message
		}
		proxies = append(proxies, p)
	}
	ip, _ := clientAddr(r, proxies)
	if inPrefixes(ip, nets) {
		return ""
	}
	return "avec cette liste, vous seriez vu avec l'adresse " + ip.String() +
		", qui n'est pas dans les réseaux autorisés pour l'interface : ajoutez-la d'abord dans Paramètres > Sécurité"
}

func (s *Server) putNode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		HTTPListen string `json:"httpListen"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.sys.SetHTTPListen(r.Context(), in.HTTPListen); err != nil {
		s.sysFail(w, r, err)
		return
	}
	s.record(r, "settings.update", "node:"+s.cfg.NodeName, audit.Success, map[string]any{"httpListen": in.HTTPListen})
	writeJSON(w, http.StatusOK, map[string]any{"restarting": true})
	s.restartSoon()
}

func (s *Server) getClusterSetup(w http.ResponseWriter, r *http.Request) {
	info, err := s.sys.ClusterInfo(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) createCluster(w http.ResponseWriter, r *http.Request) {
	var in sysconf.ClusterRequest
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	cred, err := s.sys.CreateCluster(r.Context(), in)
	if err != nil {
		s.sysFail(w, r, err)
		return
	}
	s.record(r, "cluster.create", "cluster", audit.Success, map[string]any{"address": in.Address, "peer": in.Peer,
		"witness": in.Witness, "vip": in.VIP})
	// No restart yet: the witness should run first (POST /system/restart).
	writeJSON(w, http.StatusOK, cred)
}

func (s *Server) updateCluster(w http.ResponseWriter, r *http.Request) {
	var in sysconf.ClusterRequest
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.sys.UpdateCluster(r.Context(), in); err != nil {
		s.sysFail(w, r, err)
		return
	}
	s.record(r, "cluster.setup.update", "cluster", audit.Success, map[string]any{"address": in.Address, "peer": in.Peer,
		"witness": in.Witness, "vip": in.VIP, "nodeName": in.NodeName, "preferredRole": in.PreferredRole})
	writeJSON(w, http.StatusOK, map[string]any{"restarting": true})
	s.restartSoon()
}

func (s *Server) leaveCluster(w http.ResponseWriter, r *http.Request) {
	if err := s.sys.LeaveCluster(r.Context()); err != nil {
		s.sysFail(w, r, err)
		return
	}
	s.record(r, "cluster.leave", "cluster", audit.Success, nil)
	writeJSON(w, http.StatusOK, map[string]any{"restarting": true})
	s.restartSoon()
}

func (s *Server) clusterCredentials(w http.ResponseWriter, r *http.Request) {
	cred, err := s.sys.Credentials(r.Context())
	if err != nil {
		s.sysFail(w, r, err)
		return
	}
	s.record(r, "cluster.credentials.show", "cluster", audit.Success, nil)
	writeJSON(w, http.StatusOK, cred)
}

func (s *Server) restartNode(w http.ResponseWriter, r *http.Request) {
	s.record(r, "system.restart", "node:"+s.cfg.NodeName, audit.Success, nil)
	writeJSON(w, http.StatusOK, map[string]any{"restarting": true})
	s.restartSoon()
}
