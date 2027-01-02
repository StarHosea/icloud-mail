package httpserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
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

func poolConflict(err error) (string, string) {
	switch {
	case errors.Is(err, store.ErrProxyPoolEmpty):
		return "PROXY_POOL_EMPTY", "没有可分配的独立代理，请导入或检测代理，或在账号设置中选择不使用代理。"
	case errors.Is(err, store.ErrProxyInUse):
		return "PROXY_IN_USE", "代理或出口 IP 已被占用，或代理已移除，请刷新后重试。"
	}
	return "", ""
}

func writePoolConflict(c *gin.Context, err error) bool {
	code, message := poolConflict(err)
	if code == "" {
		return false
	}
	writeAdminAPIError(c, http.StatusConflict, code, message)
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
		others, err := s.store.ListNonPoolAccounts(ctx)
		if err != nil {
			s.writeAdminAPIInternalError(c, err)
			return
		}
		writeAdminAPIData(c, 200, gin.H{"items": items, "check": check, "non_pool_accounts": others})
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
		if count > 0 {
			s.proxyPoolChecks.enqueue(true)
		}
		session := mustSession(c)
		s.audit(c, &session.AdminID, session.Username, "proxy_pool_import", "system", "proxy_pool", "success", fmt.Sprintf("imported=%d invalid=%d", count, len(invalid)))
		writeAdminAPIData(c, 200, gin.H{"check": s.proxyPoolChecks.snapshot(), "imported": count, "duplicates": len(items) - count, "invalid_lines": invalid})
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
func (s *Server) verifyPoolSpare(ctx context.Context, id int64) bool {
	_, ok := s.verifyPoolSpareForTarget(ctx, id, "")
	return ok
}

func (s *Server) verifyPoolSpareForTarget(ctx context.Context, id int64, targetAddress string) (string, bool) {
	raw, err := s.store.PoolProbeEndpoint(ctx, id)
	if err != nil {
		return "", false
	}
	proxy := netproxy.Config{Endpoint: raw}
	baseOK := poolTLSReachable(ctx, proxy)
	if ctx.Err() != nil {
		return "", false
	}
	failures, err := s.store.RecordPoolProbe(ctx, id, baseOK)
	if err != nil || failures != 0 || !baseOK {
		return "", false
	}
	if strings.TrimSpace(targetAddress) != "" && !poolTargetReachable(ctx, proxy, targetAddress) {
		return "", false
	}
	return raw, true
}

type appleHTTPProbeSpec struct {
	method  string
	url     string
	headers map[string]string
	body    string
}

func poolAppleHTTPSReachable(ctx context.Context, proxy netproxy.Config, specs ...appleHTTPProbeSpec) bool {
	rt, err := proxy.ForProbe().AppleHTTPTransport()
	if err != nil {
		return false
	}
	defer func() {
		if closer, ok := rt.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}()
	client := &http.Client{
		Transport: rt,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for _, spec := range specs {
		var body io.Reader
		if spec.body != "" {
			body = strings.NewReader(spec.body)
		}
		req, reqErr := http.NewRequestWithContext(ctx, spec.method, spec.url, body)
		if reqErr != nil {
			return false
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15")
		for k, v := range spec.headers {
			req.Header.Set(k, v)
		}
		resp, doErr := client.Do(req)
		if doErr != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode <= 0 || resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return false
		}
	}
	return true
}

func poolTargetReachable(ctx context.Context, proxy netproxy.Config, targetAddress string) bool {
	host, port, err := net.SplitHostPort(strings.TrimSpace(targetAddress))
	if err != nil || host == "" || strings.EqualFold(host, "www.icloud.com") {
		return true
	}
	if port == "443" {
		portalProbe := appleHTTPProbeSpec{
			method: http.MethodGet,
			url:    "https://account.apple.com/account/manage/section/privacy",
			headers: map[string]string{
				"Accept": "text/html,application/xhtml+xml",
			},
		}
		idmsaPostProbe := appleHTTPProbeSpec{
			method: http.MethodPost,
			url:    "https://idmsa.apple.com/appleauth/auth/verify/device/key/challenge",
			body:   `{"passkeyAutofill":false}`,
			headers: map[string]string{
				"Accept":             "application/json, text/javascript, */*; q=0.01",
				"Content-Type":       "application/json",
				"Origin":             "https://idmsa.apple.com",
				"Referer":            "https://idmsa.apple.com/",
				"X-Apple-Widget-Key": "af1139274f266b22b68c2a3e7ad932cb3c0bbe854e13a79af78dcc73136882c3",
			},
		}
		switch {
		case strings.EqualFold(host, "account.apple.com") || strings.EqualFold(host, "appleid.apple.com"):
			return poolAppleHTTPSReachable(ctx, proxy, portalProbe, idmsaPostProbe)
		case strings.EqualFold(host, "idmsa.apple.com"):
			return poolAppleHTTPSReachable(ctx, proxy, idmsaPostProbe)
		}
	}
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := proxy.DialContext(probe, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false
	}
	defer conn.Close()
	if port == "443" {
		return tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}).HandshakeContext(probe) == nil
	}
	return true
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

// Network probes happen outside the allocation transaction. Pending imports
// are recovered after restart or when an external-request pause is lifted.
func (s *Server) RunProxyPool(ctx context.Context) {
	wake := s.proxyPoolChecks.trigger()
	retry := time.NewTicker(time.Minute)
	defer retry.Stop()
	assign := func() {
		if err := s.store.AssignMissingProxies(ctx); err != nil && ctx.Err() == nil {
			s.logger.Warn("待分配账号代理补分配失败")
		}
	}
	queuePending := func() {
		if s.familyService == nil || s.familyService.IsPanicStopActive(ctx) {
			return
		}
		if pending, err := s.store.HasPendingProxyChecks(ctx); err != nil {
			s.logger.Warn("待检测代理读取失败")
		} else if pending {
			s.proxyPoolChecks.enqueue(true)
		}
	}
	queueCountryRetries := func() {
		if s.familyService == nil || s.familyService.IsPanicStopActive(ctx) {
			return
		}
		if pending, err := s.store.HasDueProxyCountryRetries(ctx); err != nil {
			s.logger.Warn("待重试代理地区读取失败")
		} else if pending {
			s.proxyPoolChecks.enqueueCountryRetry()
		}
	}
	queuePending()
	queueCountryRetries()
	for {
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
			queuePending()
			queueCountryRetries()
			assign()
			continue
		case <-wake:
		}
		if s.familyService == nil || s.familyService.IsPanicStopActive(ctx) {
			s.proxyPoolChecks.finish(true)
			continue
		}
		items, err := s.store.ListProxyPool(ctx)
		if err != nil {
			s.logger.Warn("代理池状态读取失败")
			s.proxyPoolChecks.finish(true)
			continue
		}
		if s.proxyPoolChecks.snapshot().ImportOnly {
			items = slices.DeleteFunc(items, func(p store.ProxyPoolItem) bool { return !p.PendingCheck })
		} else if s.proxyPoolChecks.snapshot().CountryRetry {
			items = slices.DeleteFunc(items, func(p store.ProxyPoolItem) bool { return !p.CountryRetryDue })
		}
		s.proxyPoolChecks.begin(len(items))
		err = s.checkProxyPool(ctx, items)
		if err != nil && ctx.Err() == nil {
			s.logger.Warn("代理检测未完成")
		}
		s.proxyPoolChecks.finish(err != nil)
	}
}

func (s *Server) checkProxyPool(ctx context.Context, items []store.ProxyPoolItem) error {
	results := make([]store.ProxyImportProbe, len(items))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for i, p := range items {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if ctx.Err() != nil || !p.Enabled || p.Risk != "" && p.Risk != "network" || s.familyService.IsPanicStopActive(ctx) {
				s.proxyPoolChecks.record(-1, false, false)
				return
			}
			raw, err := s.store.PoolProbeEndpoint(ctx, p.ID)
			if err != nil {
				s.proxyPoolChecks.record(-1, false, false)
				return
			}
			proxy := netproxy.Config{Endpoint: raw}
			r := store.ProxyImportProbe{ID: p.ID, Online: poolTLSReachable(ctx, proxy)}
			if ctx.Err() != nil || s.familyService.IsPanicStopActive(ctx) {
				s.proxyPoolChecks.record(-1, false, false)
				return
			}
			// Failure of the location service alone does not make a proxy offline.
			if r.Online || p.PendingCheck {
				if profile, err := s.familyService.ProbeProxyEgressProfile(ctx, domain.Account{}, proxy); err == nil {
					r.IP, r.Country = profile.ExitIP, profile.CountryCode
				}
			}
			failures := 0
			if p.PendingCheck {
				results[i] = r
				if !r.Online {
					failures = 1
				}
			} else {
				failures, err = s.store.RecordManualPoolProbe(ctx, r.ID, r.Online, r.IP, r.Country)
				if err != nil {
					failures = -1
				}
			}
			s.proxyPoolChecks.record(failures, r.IP != "", r.Country != "")
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if s.familyService == nil || s.familyService.IsPanicStopActive(ctx) {
		return applefamily.ErrAntiBanPanicStop
	}
	return s.store.CompleteProxyImport(ctx, slices.DeleteFunc(results, func(r store.ProxyImportProbe) bool { return r.ID == 0 }))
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

type proxySwitchFlight struct {
	done chan struct{}
	cfg  netproxy.Config
	ok   bool
}

// ProxyFailoverHandler synchronously switches a failing account proxy to the
// next verified spare that can reach targetAddress (without acquiring the
// in-memory account lock, relying on Postgres FOR UPDATE so callers holding
// the account lock never deadlock).
func (s *Server) ProxyFailoverHandler(parent context.Context) netproxy.AccountDialFailover {
	return func(ctx context.Context, accountID, revision int64, key, targetAddress string) (netproxy.Config, bool) {
		if parent.Err() != nil || ctx.Err() != nil {
			return netproxy.Config{}, false
		}
		route := [2]int64{accountID, revision}
		flight := &proxySwitchFlight{done: make(chan struct{})}
		if existing, loaded := s.proxySwitchFlights.LoadOrStore(route, flight); loaded {
			shared := existing.(*proxySwitchFlight)
			select {
			case <-shared.done:
				return shared.cfg, shared.ok
			case <-ctx.Done():
				return netproxy.Config{}, false
			}
		}
		defer func() {
			close(flight.done)
			s.proxySwitchFlights.Delete(route)
		}()
		switchCtx, cancel := context.WithTimeout(parent, 75*time.Second)
		defer cancel()
		id, err := s.store.RecordAccountDialFailure(switchCtx, accountID, revision, key)
		if err == nil && id == 0 {
			if ep, curRev, ok, curErr := s.store.CurrentAccountProxyEndpoint(switchCtx, accountID); curErr == nil && ok && curRev > revision {
				flight.cfg = netproxy.AccountConfig(ep, "", accountID, curRev)
				flight.ok = true
				return flight.cfg, true
			}
		}
		if err == nil && id != 0 {
			nextCfg, switchErr := s.switchPoolProxyWithTarget(switchCtx, id, accountID, revision, false, targetAddress, false)
			if switchErr == nil && strings.TrimSpace(nextCfg.Endpoint) != "" {
				flight.cfg = nextCfg
				flight.ok = true
				return nextCfg, true
			}
			err = switchErr
		}
		if err != nil && s.logger != nil {
			s.logger.Warn("代理切换未完成，保留当前配置", "account_id", accountID, "proxy_id", id, "target", targetAddress)
		}
		return netproxy.Config{}, false
	}
}

func (s *Server) switchPoolProxy(ctx context.Context, id, accountID, revision int64, remove bool) error {
	_, err := s.switchPoolProxyWithTarget(ctx, id, accountID, revision, remove, "", true)
	return err
}

func (s *Server) switchPoolProxyWithTarget(ctx context.Context, id, accountID, revision int64, remove bool, targetAddress string, takeAccountLock bool) (netproxy.Config, error) {
	items, err := s.store.ListProxyPool(ctx)
	if err != nil {
		return netproxy.Config{}, err
	}
	var p store.ProxyPoolItem
	var spares, retry []store.ProxyPoolItem
	for _, item := range items {
		if item.ID == id {
			p = item
		} else if item.AccountID == 0 && !item.PendingCheck && item.Risk == "" {
			if item.Failures == 0 {
				spares = append(spares, item)
			} else {
				retry = append(retry, item)
			}
		}
	}
	if p.AccountID != accountID || !p.Enabled || (p.Risk != "" && p.Risk != "network") ||
		(!remove && (p.Revision != revision || p.Failures == 0)) {
		return netproxy.Config{}, store.ErrInvalidAccountProxy
	}
	loc, err := s.store.AccountProxyLocation(ctx, accountID)
	if err != nil {
		return netproxy.Config{}, err
	}
	effectiveTarget := strings.TrimSpace(targetAddress)
	if effectiveTarget == "" && strings.EqualFold(loc.Country, "CN") {
		effectiveTarget = "setup.icloud.com.cn:443"
	}
	candidates := append(spares, retry...)
	slices.SortStableFunc(candidates, func(a, b store.ProxyPoolItem) int { return loc.Rank(a.Country) - loc.Rank(b.Country) })
	const maxAutoFailoverProbeCandidates = 12
	probed := 0
	for _, spare := range candidates {
		if !takeAccountLock && probed >= maxAutoFailoverProbeCandidates {
			break
		}
		probed++
		candidate := spare.ID
		if ctx.Err() != nil {
			return netproxy.Config{}, ctx.Err()
		}
		if s.familyService.IsPanicStopActive(ctx) {
			return netproxy.Config{}, store.ErrInvalidAccountProxy
		}
		rawEndpoint, ok := s.verifyPoolSpareForTarget(ctx, candidate, effectiveTarget)
		if !ok {
			continue
		}
		swap := func() error {
			if s.familyService.IsPanicStopActive(ctx) {
				return store.ErrInvalidAccountProxy
			}
			if remove {
				return s.store.ReplaceAndDeleteProxy(ctx, p, candidate)
			}
			return s.store.ReplaceFailedProxy(ctx, p, candidate)
		}
		if takeAccountLock {
			err = s.withAccountLock(ctx, accountID, swap)
		} else {
			err = swap()
		}
		if errors.Is(err, store.ErrProxyPoolEmpty) {
			continue
		}
		if err != nil {
			return netproxy.Config{}, err
		}
		newRev := p.Revision + 1
		if _, curRev, okRev, curErr := s.store.CurrentAccountProxyEndpoint(ctx, accountID); curErr == nil && okRev && curRev > p.Revision {
			newRev = curRev
		}
		if !remove {
			if advErr := s.store.AdvancePendingAuthChallengeProxyRevision(ctx, accountID, p.Revision, newRev); advErr != nil && s.logger != nil {
				s.logger.Warn("代理切换后更新待验证会话代理版本失败", "account_id", accountID, "from_rev", p.Revision, "to_rev", newRev, "error", advErr.Error())
			}
			if s.familyService != nil {
				s.familyService.RecordAutomaticProxyFailover(accountID, p.Revision, newRev)
			}
		}
		nextCfg := netproxy.AccountConfig(rawEndpoint, "", accountID, newRev)
		postSwitch := func() {
			if evictor, ok := s.hmeSyncSnapshot().(interface{ EvictAccountTransport(int64) }); ok {
				evictor.EvictAccountTransport(p.AccountID)
			}
			if remove {
				netproxy.ClearAccountRouteOverride(p.AccountID)
				if s.familyService != nil {
					s.familyService.EvictAccountTransport(p.AccountID)
				}
				evictCtx, evictCancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer evictCancel()
				if err := s.evictAccountRuntime(evictCtx, p.AccountID); err != nil {
					s.logger.Warn("代理切换后设备连接交接未完成", "account_id", p.AccountID)
				}
			} else {
				if s.mailSyncObserver != nil {
					s.mailSyncObserver.EvictAccountConnection(p.AccountID)
				}
				if s.familyService != nil {
					s.familyService.EvictAccountTransportForFailover(p.AccountID)
				}
			}
			if s.familyService != nil {
				s.familyService.ProbeAccountProxyEgressAsync(p.AccountID)
			}
		}
		if takeAccountLock {
			postSwitch()
		} else {
			go postSwitch()
		}
		s.logger.Info("已切换至空闲代理", "account_id", accountID, "from_proxy_id", id, "proxy_id", candidate, "removed", remove, "target", effectiveTarget)
		return nextCfg, nil
	}
	return netproxy.Config{}, store.ErrProxyPoolEmpty
}
