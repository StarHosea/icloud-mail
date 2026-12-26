package httpserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"icloud-api/internal/applefamily"
	"icloud-api/internal/domain"
	"icloud-api/internal/netproxy"
	"icloud-api/internal/store"
)

func writePoolConflict(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, store.ErrProxyPoolEmpty):
		writeAdminAPIError(c, http.StatusConflict, "PROXY_POOL_EMPTY", "代理池没有可用的空闲代理，请先导入或检查代理。")
	case errors.Is(err, store.ErrProxyInUse):
		writeAdminAPIError(c, http.StatusConflict, "PROXY_IN_USE", "代理已分配或已移除，请刷新后重试。")
	default:
		return false
	}
	return true
}

func (s *Server) adminProxyPool(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if !s.adminAPIRequireAccountPermission(c, 0, adminPermissionManageAccount) {
		return
	}
	ctx := c.Request.Context()
	switch c.Request.Method {
	case http.MethodGet:
		check := s.proxyPoolChecks.snapshot()
		items, err := s.store.ListProxyPool(ctx)
		if err != nil {
			s.writeAdminAPIInternalError(c, err)
			return
		}
		writeAdminAPIData(c, 200, gin.H{"items": items, "check": check})
	case http.MethodPost:
		var input struct {
			Protocol string `json:"protocol"`
			Entries  string `json:"entries"`
		}
		if !decodeAdminAPIJSON(c, &input) {
			return
		}
		if input.Protocol == "" {
			input.Protocol = "socks5"
		}
		items := []store.ProxyPoolInput{}
		invalid := []int{}
		for i, line := range strings.Split(input.Entries, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			e, err := netproxy.ParsePoolEndpoint(line, input.Protocol)
			if err != nil {
				invalid = append(invalid, i+1)
				continue
			}
			fp := applefamily.EgressIdentity{Endpoint: e.RouteIdentity()}.Fingerprint()
			items = append(items, store.ProxyPoolInput{Endpoint: e, Fingerprint: fp})
		}
		if len(items)+len(invalid) > 500 || len(items)+len(invalid) == 0 {
			writeAdminAPIError(c, 400, "VALIDATION_FAILED", "每次请导入 1 至 500 条代理。")
			return
		}
		count := 0
		if len(items) > 0 {
			var err error
			count, err = s.store.ImportProxyPool(ctx, items)
			if err != nil {
				s.writeAdminAPIInternalError(c, err)
				return
			}
		}
		session := mustSession(c)
		s.audit(c, &session.AdminID, session.Username, "proxy_pool_import", "system", "proxy_pool", "success", fmt.Sprintf("imported=%d invalid=%d", count, len(invalid)))
		writeAdminAPIData(c, 200, gin.H{"imported": count, "duplicates": len(items) - count, "invalid_lines": invalid})
	case http.MethodDelete:
		id, ok := adminAPIParseID(c)
		if !ok {
			return
		}
		if err := s.store.DeleteFreeProxy(ctx, id); err != nil {
			if !writePoolConflict(c, err) {
				s.writeAdminAPIInternalError(c, err)
			}
			return
		}
		session := mustSession(c)
		s.audit(c, &session.AdminID, session.Username, "proxy_pool_delete", "proxy_pool", strconv.FormatInt(id, 10), "success", "")
		writeAdminAPIData(c, 200, gin.H{"deleted": true})
	}
}

// No Apple authentication or mail data is sent by the connectivity check.
func (s *Server) checkPoolProxy(ctx context.Context, id int64, manual bool) (int, bool, error) {
	raw, err := s.store.PoolProbeEndpoint(ctx, id)
	if err != nil {
		return 0, false, err
	}
	proxy := netproxy.Config{Endpoint: raw}
	ok := poolTLSReachable(ctx, proxy)
	if ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	if manual {
		var ip, country string
		if ok && !s.familyService.IsPanicStopActive(ctx) {
			// Look up the exit without modifying any account's risk profile.
			profile, err := s.familyService.ProbeProxyEgressProfile(ctx, domain.Account{}, proxy)
			if err == nil {
				ip, country = profile.ExitIP, profile.CountryCode
			}
		}
		failures, err := s.store.RecordManualPoolProbe(ctx, id, ok, ip, country)
		return failures, ip != "", err
	}
	failures, err := s.store.RecordPoolProbe(ctx, id, ok)
	return failures, false, err
}

func poolTLSReachable(ctx context.Context, proxy netproxy.Config) bool {
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := proxy.DialContext(probe, "tcp", "www.icloud.com:443")
	if err != nil {
		return false
	}
	defer conn.Close()
	return tls.Client(conn, &tls.Config{ServerName: "www.icloud.com", MinVersion: tls.VersionTLS12}).HandshakeContext(probe) == nil
}

// A failed proxy stays assigned until a healthy spare can take over. Never
// turn a risk event or an Apple authentication error into a proxy change.
func (s *Server) RunProxyPool(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	wake := s.proxyPoolChecks.trigger()
	for {
		manual := false
		select {
		case <-ctx.Done():
			return
		case <-wake:
			manual = true
		case <-ticker.C:
			if s.proxyPoolChecks.snapshot().Running {
				continue
			}
		}
		if s.familyService.IsPanicStopActive(ctx) {
			if manual {
				s.proxyPoolChecks.finish(true)
			}
			continue
		}
		items, err := s.store.ListProxyPool(ctx)
		if err != nil {
			s.logger.Warn("代理池状态读取失败")
			if manual {
				s.proxyPoolChecks.finish(true)
			}
			continue
		}
		if manual {
			s.proxyPoolChecks.begin(len(items))
		}
		s.checkProxyPool(ctx, items, manual)
		if manual {
			s.proxyPoolChecks.finish(ctx.Err() != nil)
		}
	}
}

func shouldProbePoolItem(p store.ProxyPoolItem, manual bool) bool {
	return manual || p.AccountID != 0 || p.Failures != 0 || p.CheckedAt == nil || time.Since(*p.CheckedAt) >= 15*time.Minute
}

func (s *Server) checkProxyPool(ctx context.Context, items []store.ProxyPoolItem, manual bool) {
	// Keep a slow or dead gateway from serially blocking other accounts.
	var spares, failed []store.ProxyPoolItem
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	results := make([]int, len(items))
	for i, p := range items {
		results[i] = -1
		if !p.Enabled || p.Risk != "" && p.Risk != "network" {
			if manual {
				s.proxyPoolChecks.record(-1, false)
			}
			continue
		}
		if !shouldProbePoolItem(p, manual) {
			results[i] = 0
			continue
		}
		slots <- struct{}{}
		wg.Go(func() {
			hasIP := false
			defer func() {
				if manual {
					s.proxyPoolChecks.record(results[i], hasIP)
				}
				<-slots
			}()
			if ctx.Err() != nil || s.familyService.IsPanicStopActive(ctx) {
				return
			}
			n, foundIP, err := s.checkPoolProxy(ctx, p.ID, manual)
			if err == nil {
				results[i] = n
				hasIP = foundIP
			}
		})
	}
	wg.Wait()
	// A manual check only measures. Scheduled checks own account changes.
	if manual {
		return
	}
	for i, p := range items {
		if p.AccountID == 0 && p.Risk == "" && results[i] == 0 {
			spares = append(spares, p)
		}
		if p.AccountID > 0 && results[i] >= 2 {
			failed = append(failed, p)
		}
	}
	for _, p := range failed {
		for len(spares) > 0 {
			if ctx.Err() != nil || s.familyService.IsPanicStopActive(ctx) {
				return
			}
			candidate := spares[0]
			spares = spares[1:]
			n, _, err := s.checkPoolProxy(ctx, candidate.ID, false)
			if err != nil || n != 0 {
				continue
			}
			err = s.withAccountLock(ctx, p.AccountID, func() error {
				return s.store.ReplaceFailedProxy(ctx, p, candidate.ID)
			})
			if err != nil {
				if errors.Is(err, store.ErrProxyPoolEmpty) {
					continue
				}
				s.logger.Warn("代理切换未完成，保留当前配置", "account_id", p.AccountID)
				break
			}
			if evictor, ok := s.hmeSyncSnapshot().(interface{ EvictAccountTransport(int64) }); ok {
				evictor.EvictAccountTransport(p.AccountID)
			}
			s.familyService.EvictAccountTransport(p.AccountID)
			if err = s.evictAccountRuntime(ctx, p.AccountID); err != nil {
				s.logger.Warn("代理切换后设备连接交接未完成", "account_id", p.AccountID)
			}
			s.familyService.ProbeAccountProxyEgressAsync(p.AccountID)
			s.logger.Info("代理连续不可用，已切换至空闲代理", "account_id", p.AccountID, "from_proxy_id", p.ID, "proxy_id", candidate.ID)
			break
		}
	}
}
