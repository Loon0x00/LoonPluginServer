package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	adminSessionCookie = "loon_plugin_admin"
	adminFormCookie    = "loon_plugin_admin_form"
	adminSessionTTL    = 8 * time.Hour
	adminSessionIdle   = 30 * time.Minute
)

type adminSession struct {
	expiresAt time.Time
	idleUntil time.Time
}

type localWebAdmin struct {
	local    bool
	checking chan struct{}
	mu       sync.Mutex
	sessions map[string]adminSession
	logins   adminLoginLimiter
}

type adminAuthPage struct {
	Origin      string
	Version     string
	Username    string
	CSRF        string
	Error       string
	MinPassword int
}

// newWebAdmin 初始化网页版后台；local 表示仅在回环地址上提供 HTTP 测试服务。
func newWebAdmin(server *pluginServer, local bool) *adminPanel {
	web := &localWebAdmin{local: local, checking: make(chan struct{}, 1), sessions: make(map[string]adminSession)}
	return &adminPanel{server: server, web: web, publishing: make(chan struct{}, 1)}
}

// allowLocalAdmin 限定测试后台使用精确回环地址，并拒绝代理转发与 DNS 重绑定。
func (a *adminPanel) allowLocalAdmin(r *http.Request) bool {
	if !a.web.local {
		return true
	}
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	return err == nil && net.ParseIP(remote).IsLoopback() && r.Host == strings.TrimPrefix(a.server.origin, "http://") &&
		!forwardedAdminRequest(r)
}

// forwardedAdminRequest 检查浏览器与后台之间是否有代理转发请求。
func forwardedAdminRequest(r *http.Request) bool {
	return r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" ||
		r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("X-Forwarded-Proto") != "" ||
		r.Header.Get("X-Real-IP") != ""
}

// serveWebAdmin 处理后台登录、退出和会话校验。
func (a *adminPanel) serveWebAdmin(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/admin/style.css":
		if adminMethod(w, r, http.MethodGet) {
			serveAdminAsset(w, "admin/style.css", "text/css; charset=utf-8")
		}
	case "/admin/login":
		a.enterAdmin(w, r)
	case "/admin/", "/admin/stats", "/admin/app.js", "/admin/logout", "/admin/publish":
		token := cookieValue(r, adminSessionCookie)
		if a.web.sessionValid(token, time.Now()) {
			csrf := sessionCSRF(token)
			if r.URL.Path == "/admin/logout" {
				a.logout(w, r, token, csrf)
			} else {
				a.serveAdminContent(w, r, csrf)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "请先登录后台", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
	default:
		http.NotFound(w, r)
	}
}

// enterAdmin 校验登录表单，在密码计算前限制失败请求。
func (a *adminPanel) enterAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "请求方法不受支持", http.StatusMethodNotAllowed)
		return
	}
	if a.web.sessionValid(cookieValue(r, adminSessionCookie), time.Now()) {
		http.Redirect(w, r, "/admin/", http.StatusSeeOther)
		return
	}
	page := adminAuthPage{Origin: a.server.origin}
	if r.Method != http.MethodPost {
		a.showAuthForm(w, r, http.StatusOK, page)
		return
	}
	if !a.readAdminForm(w, r, cookieValue(r, adminFormCookie)) {
		return
	}
	select {
	case a.web.checking <- struct{}{}:
		defer func() { <-a.web.checking }()
	default:
		w.Header().Set("Retry-After", "1")
		page.Error = "正在验证另一个请求，请稍后重试。"
		a.showAuthForm(w, r, http.StatusServiceUnavailable, page)
		return
	}
	username := strings.TrimSpace(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")
	page.Username = username
	account, err := a.server.store.readAdmin(r.Context())
	if err != nil {
		adminUnavailable(w, err)
		return
	}
	// 只使用实际连接来源。代理部署在入口处按可信客户端 IP 限速。
	remote, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(remote).String()
	now := time.Now()
	knownAccount := username == account.username
	if wait := a.web.logins.retryAfter(ip, knownAccount, now); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		page.Error = "登录失败次数过多，请稍后重试。"
		a.showAuthForm(w, r, http.StatusTooManyRequests, page)
		return
	}
	matched := false
	if adminUsernamePattern.MatchString(username) && validAdminPassword(password) {
		matched, err = account.matches(username, password)
		if err != nil {
			adminUnavailable(w, err)
			return
		}
	}
	if !matched {
		a.web.logins.recordFailure(ip, knownAccount, now)
		page.Error = "账号或密码有误。"
		a.showAuthForm(w, r, http.StatusUnauthorized, page)
		return
	}
	a.web.logins.clearFailures(ip)
	a.startAdminSession(w, r)
}

// showAuthForm 使用当前浏览器独立的防伪 Cookie 生成登录页面。
func (a *adminPanel) showAuthForm(w http.ResponseWriter, r *http.Request, status int, page adminAuthPage) {
	page.Version = buildVersion
	page.MinPassword = minAdminPasswordChars
	page.CSRF = cookieValue(r, adminFormCookie)
	if _, err := decodeFixed(wireEncoding, page.CSRF, 32); err != nil {
		value, err := randomBytes(32)
		if err != nil {
			adminUnavailable(w, err)
			return
		}
		page.CSRF = wireEncoding.EncodeToString(value)
		a.setAdminCookie(w, adminFormCookie, page.CSRF, 1800)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := adminTemplate.ExecuteTemplate(w, "auth.html", page); err != nil {
		slog.Error("render admin authentication", "error", err)
	}
}

// readAdminForm 限制表单大小并核对来源和该浏览器的防伪令牌。
func (a *adminPanel) readAdminForm(w http.ResponseWriter, r *http.Request, csrf string) bool {
	if !a.checkOrigin(w, r) {
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "无法读取提交内容", http.StatusBadRequest)
		return false
	}
	if csrf == "" || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(csrf)) != 1 {
		http.Error(w, "表单校验失败，请刷新管理页面", http.StatusForbidden)
		return false
	}
	return true
}

// startAdminSession 登录成功后发放新会话，限制其有效期和同时保留的数量。
func (a *adminPanel) startAdminSession(w http.ResponseWriter, r *http.Request) {
	raw, err := randomBytes(32)
	if err != nil {
		adminUnavailable(w, err)
		return
	}
	token := wireEncoding.EncodeToString(raw)
	now := time.Now()
	a.web.mu.Lock()
	for key, session := range a.web.sessions {
		if !session.activeAt(now) {
			delete(a.web.sessions, key)
		}
	}
	if len(a.web.sessions) >= 32 {
		var oldest string
		oldestTime := now.Add(adminSessionTTL)
		for key, session := range a.web.sessions {
			if !session.expiresAt.After(oldestTime) {
				oldest, oldestTime = key, session.expiresAt
			}
		}
		delete(a.web.sessions, oldest)
	}
	a.web.sessions[token] = adminSession{expiresAt: now.Add(adminSessionTTL), idleUntil: now.Add(adminSessionIdle)}
	a.web.mu.Unlock()
	a.setAdminCookie(w, adminFormCookie, "", -1)
	a.setAdminCookie(w, adminSessionCookie, token, int(adminSessionTTL.Seconds()))
	http.Redirect(w, r, "/admin/", http.StatusSeeOther)
}

// sessionValid 校验并延长空闲期限，同时保留登录时确定的绝对期限。
func (a *localWebAdmin) sessionValid(token string, now time.Time) bool {
	if token == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	session := a.sessions[token]
	if !session.activeAt(now) {
		delete(a.sessions, token)
		return false
	}
	session.idleUntil = now.Add(adminSessionIdle)
	a.sessions[token] = session
	return true
}

// activeAt 判断后台会话在指定时间是否同时符合绝对期限和空闲期限。
func (session adminSession) activeAt(now time.Time) bool {
	return session.expiresAt.After(now) && session.idleUntil.After(now)
}

// logout 删除服务端会话及对应 Cookie，旧 Cookie 无法再次访问后台。
func (a *adminPanel) logout(w http.ResponseWriter, r *http.Request, token, csrf string) {
	if !adminMethod(w, r, http.MethodPost) || !a.readAdminForm(w, r, csrf) {
		return
	}
	a.web.mu.Lock()
	delete(a.web.sessions, token)
	a.web.mu.Unlock()
	a.setAdminCookie(w, adminSessionCookie, "", -1)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}

// setAdminCookie 将后台 Cookie 限定在管理路径，公开部署要求 HTTPS。
func (a *adminPanel) setAdminCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/admin/", MaxAge: maxAge,
		HttpOnly: true, Secure: !a.web.local, SameSite: http.SameSiteStrictMode})
}

// cookieValue 在 Cookie 缺失或不可解析时返回空字符串。
func cookieValue(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// sessionCSRF 让发布及退出表单的防伪令牌绑定当前会话且不暴露会话值。
func sessionCSRF(token string) string {
	digest := sha256.Sum256([]byte("loon-plugin-admin/csrf\x00" + token))
	return wireEncoding.EncodeToString(digest[:])
}

// adminUnavailable 将后台内部错误写入部署日志，页面只显示通用提示。
func adminUnavailable(w http.ResponseWriter, err error) {
	slog.Error("admin", "error", err)
	http.Error(w, "后台暂不可用", http.StatusServiceUnavailable)
}
