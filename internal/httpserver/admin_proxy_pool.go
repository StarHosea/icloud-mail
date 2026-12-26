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
		var accountID int64
		if value, exists := c.GetQuery("account_id"); exists {
			var err error
			accountID, err = strconv.ParseInt(value, 10, 64)
			if err != nil || accountID < 0 {
				writeAdminAPIError(c, 400, "VALIDATION_FAILED", "账号 ID 无效。")
				return
			}
		}
		var err error
		if accountID == 0 {
			err = s.store.DeleteFreeProxy(ctx, id)
		} else {
			err = s.switchPoolProxy(ctx, id, accountID, 0, true)
		}
		if errors.Is(err, store.ErrInvalidAccountProxy) {
			writeAdminAPIError(c, 409, "PROXY_SWITCH_BLOCKED", "账号配置已变化、已停用或受保护，未移除代理。")
			return
		}
		if err != nil {
			if !writePoolConflict(c, err) {
				s.writeAdminAPIInternalError(c, err)
			}
			return
		}
		session := mustSession(c)
		s.audit(c, &session.AdminID, session.Username, "proxy_pool_delete", "proxy_pool", strconv.FormatInt(id, 10), "success", fmt.Sprintf("account_id=%d", accountID))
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

// RunProxyPool waits for explicit administrator checks only.
func (s *Server) RunProxyPool(ctx context.Context) {
	wake := s.proxyPoolChecks.trigger()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
		}
		if s.familyService.IsPanicStopActive(ctx) {
			s.proxyPoolChecks.finish(true)
			continue
		}
		items, err := s.store.ListProxyPool(ctx)
		if err != nil {
			s.logger.Warn("代理池状态读取失败")
			s.proxyPoolChecks.finish(true)
			continue
		}
		s.proxyPoolChecks.begin(len(items))
		s.checkProxyPool(ctx, items)
		s.proxyPoolChecks.finish(ctx.Err() != nil)
	}
}

func (s *Server) checkProxyPool(ctx context.Context, items []store.ProxyPoolItem) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, p := range items {
		if !p.Enabled || p.Risk != "" && p.Risk != "network" {
			s.proxyPoolChecks.record(-1, false)
			continue
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if ctx.Err() != nil || s.familyService.IsPanicStopActive(ctx) {
				s.proxyPoolChecks.record(-1, false)
				return
			}
			n, ip, err := s.checkPoolProxy(ctx, p.ID, true)
			if err != nil {
				n = -1
			}
			s.proxyPoolChecks.record(n, ip)
		})
	}
	wg.Wait()
}

// A caller may hold the account lock while dialing. Hand off the failure
// before taking that lock and coalesce concurrent errors for the same route.
func (s *Server) ProxyFailureHandler(parent context.Context) netproxy.AccountDialFailure {
	return func(accountID, revision int64, key string) {
		if parent.Err() != nil {
			return
		}
		route := [2]int64{accountID, revision}
		if _, loaded := s.proxySwitches.LoadOrStore(route, struct{}{}); loaded {
			return
		}
		go func() {
			defer s.proxySwitches.Delete(route)
			ctx, cancel := context.WithTimeout(parent, time.Minute)
			defer cancel()
			id, err := s.store.RecordAccountDialFailure(ctx, accountID, revision, key)
			if err == nil && id != 0 {
				err = s.switchPoolProxy(ctx, id, accountID, revision, false)
			}
			if err != nil {
				s.logger.Warn("代理切换未完成，保留当前配置", "account_id", accountID, "proxy_id", id)
			}
		}()
	}
}

func (s *Server) switchPoolProxy(ctx context.Context, id, accountID, revision int64, remove bool) error {
	items, err := s.store.ListProxyPool(ctx)
	if err != nil {
		return err
	}
	var p store.ProxyPoolItem
	var spares, retry []int64
	for _, item := range items {
		if item.ID == id {
			p = item
		} else if item.AccountID == 0 && item.Risk == "" {
			if item.Failures == 0 {
				spares = append(spares, item.ID)
			} else {
				retry = append(retry, item.ID)
			}
		}
	}
	if p.AccountID != accountID || !p.Enabled || (p.Risk != "" && p.Risk != "network") ||
		(!remove && (p.Revision != revision || p.Failures == 0)) {
		return store.ErrInvalidAccountProxy
	}
	for _, candidate := range append(spares, retry...) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if s.familyService.IsPanicStopActive(ctx) {
			return store.ErrInvalidAccountProxy
		}
		n, _, err := s.checkPoolProxy(ctx, candidate, false)
		if err != nil || n != 0 {
			continue
		}
		err = s.withAccountLock(ctx, accountID, func() error {
			if s.familyService.IsPanicStopActive(ctx) {
				return store.ErrInvalidAccountProxy
			}
			if remove {
				return s.store.ReplaceAndDeleteProxy(ctx, p, candidate)
			}
			return s.store.ReplaceFailedProxy(ctx, p, candidate)
		})
		if errors.Is(err, store.ErrProxyPoolEmpty) {
			continue
		}
		if err != nil {
			return err
		}
		if evictor, ok := s.hmeSyncSnapshot().(interface{ EvictAccountTransport(int64) }); ok {
			evictor.EvictAccountTransport(p.AccountID)
		}
		s.familyService.EvictAccountTransport(p.AccountID)
		if err := s.evictAccountRuntime(ctx, p.AccountID); err != nil {
			s.logger.Warn("代理切换后设备连接交接未完成", "account_id", p.AccountID)
		}
		s.familyService.ProbeAccountProxyEgressAsync(p.AccountID)
		s.logger.Info("已切换至空闲代理", "account_id", accountID, "from_proxy_id", id, "proxy_id", candidate, "removed", remove)
		return nil
	}
	return store.ErrProxyPoolEmpty
}
