package main

import (
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

//go:embed admin/index.html admin/auth.html admin/style.css admin/app.js
var adminAssets embed.FS

var adminTemplate = template.Must(template.ParseFS(adminAssets, "admin/index.html", "admin/auth.html"))

type adminPanel struct {
	server     *pluginServer
	publishing chan struct{}
	web        *localWebAdmin
}

type adminPlugin struct {
	Name      string
	URL       string
	Modified  string
	Timestamp string
}

type adminPage struct {
	CSRF      string
	Origin    string
	Published string
	Error     string
	Mode      string
	Name      string
	Text      string
	Replace   bool
	Plugins   []adminPlugin
}

// ServeHTTP 为后台应用安全响应头，并交给统一的网页登录和会话校验。
func (a *adminPanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	// 同源表单提交需要保留 Origin，跨源请求仍不携带页面地址。
	w.Header().Set("Referrer-Policy", "same-origin")
	if !a.allowLocalAdmin(r) {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/admin" {
		if adminMethod(w, r, http.MethodGet) {
			http.Redirect(w, r, "/admin/", http.StatusSeeOther)
		}
		return
	}
	a.serveWebAdmin(w, r)
}

// serveAdminContent 在完成管理员身份校验后分发后台页面和发布请求。
func (a *adminPanel) serveAdminContent(w http.ResponseWriter, r *http.Request, csrf string) {
	switch r.URL.Path {
	case "/admin/":
		if adminMethod(w, r, http.MethodGet) {
			a.render(w, http.StatusOK, adminPage{CSRF: csrf, Published: r.URL.Query().Get("published")})
		}
	case "/admin/style.css":
		if adminMethod(w, r, http.MethodGet) {
			serveAdminAsset(w, "admin/style.css", "text/css; charset=utf-8")
		}
	case "/admin/app.js":
		if adminMethod(w, r, http.MethodGet) {
			serveAdminAsset(w, "admin/app.js", "text/javascript; charset=utf-8")
		}
	case "/admin/publish":
		if adminMethod(w, r, http.MethodPost) {
			a.publish(w, r, csrf)
		}
	default:
		http.NotFound(w, r)
	}
}

// checkOrigin 拒绝跨源后台提交，兼容当前协议的默认端口。
func (a *adminPanel) checkOrigin(w http.ResponseWriter, r *http.Request) bool {
	defaultPort := ":443"
	if strings.HasPrefix(a.server.origin, "http://") {
		defaultPort = ":80"
	}
	if supplied := r.Header.Get("Origin"); supplied != "" && strings.TrimSuffix(supplied, defaultPort) != strings.TrimSuffix(a.server.origin, defaultPort) {
		http.Error(w, "请求来源校验失败", http.StatusForbidden)
		return false
	}
	return true
}

// publish 校验表单和请求来源，打包内容后将结果发布到受保护的插件目录。
func (a *adminPanel) publish(w http.ResponseWriter, r *http.Request, csrf string) {
	if !a.checkOrigin(w, r) {
		return
	}
	page := adminPage{CSRF: csrf}
	select {
	case a.publishing <- struct{}{}:
		defer func() { <-a.publishing }()
	default:
		w.Header().Set("Retry-After", "1")
		page.Error = "正在发布另一个插件，请稍后重试。"
		a.render(w, http.StatusServiceUnavailable, page)
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(2 * time.Minute))
	_ = controller.SetWriteDeadline(time.Now().Add(3 * time.Minute))
	r.Body = http.MaxBytesReader(w, r.Body, maxPluginBytes+(1<<20))
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		status, message := http.StatusBadRequest, "无法读取上传内容。"
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status, message = http.StatusRequestEntityTooLarge, "提交内容过大。"
		}
		page.Error = message
		a.render(w, status, page)
		return
	}
	defer r.MultipartForm.RemoveAll()
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(csrf)) != 1 {
		http.Error(w, "表单校验失败，请刷新管理页面", http.StatusForbidden)
		return
	}
	page.Mode, page.Name = r.PostForm.Get("mode"), strings.TrimSpace(r.PostForm.Get("name"))
	page.Text, page.Replace = r.PostForm.Get("text"), r.PostForm.Get("replace") == "yes"
	if len(page.Text) > maxPluginTextBytes {
		page.Text = ""
		page.Error = "插件文本最多 1 MiB。"
		a.render(w, http.StatusRequestEntityTooLarge, page)
		return
	}
	name := page.Name
	if !strings.HasSuffix(name, ".lpx") {
		name += ".lpx"
	}
	if !pluginPathPattern.MatchString("/" + name) {
		page.Error = "文件名应以字母或数字开头，可使用字母、数字、点、下划线和连字符。"
		a.render(w, http.StatusBadRequest, page)
		return
	}
	files := r.MultipartForm.File["files"]
	entries, err := packageEntries(page.Mode, page.Text, files)
	if err == nil {
		err = publishPackage(a.server.pluginDir, name, page.Mode, entries, page.Replace)
	}
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, errPublishConflict):
			page.Error, status = "同名插件已存在。勾选替换后可继续使用原下载链接。", http.StatusConflict
		case errors.Is(err, errPackageSize):
			page.Error, status = "文件夹内容和打包结果均不得超过 32 MiB。", http.StatusRequestEntityTooLarge
		default:
			var invalid invalidPackage
			if errors.As(err, &invalid) {
				page.Error, status = string(invalid), http.StatusBadRequest
			} else {
				log.Printf("publish plugin: %v", err)
				page.Error = "发布失败，请稍后重试。"
			}
		}
		a.render(w, status, page)
		return
	}
	http.Redirect(w, r, "/admin/?published="+url.QueryEscape(name), http.StatusSeeOther)
}

// render 展示与实际下载路由一致的已发布文件及本次表单的处理状态。
func (a *adminPanel) render(w http.ResponseWriter, status int, page adminPage) {
	entries, err := os.ReadDir(a.server.pluginDir)
	if err != nil {
		log.Printf("list plugins: %v", err)
		page.Error, status = "无法读取已发布插件。", http.StatusInternalServerError
	}
	page.Origin = a.server.origin
	if page.Mode != "folder" {
		page.Mode = "text"
	}
	published := page.Published
	page.Published = ""
	for _, entry := range entries {
		name := entry.Name()
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || !pluginPathPattern.MatchString("/"+name) ||
			info.Size() == 0 || info.Size() > maxPluginBytes {
			continue
		}
		modified := info.ModTime().UTC()
		page.Plugins = append(page.Plugins, adminPlugin{Name: name, URL: page.Origin + "/" + name,
			Modified: modified.Format("2006-01-02 15:04 UTC"), Timestamp: modified.Format(time.RFC3339)})
		if published == name {
			page.Published = name
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := adminTemplate.ExecuteTemplate(w, "index.html", page); err != nil {
		log.Printf("render admin: %v", err)
	}
}

// adminMethod 确保后台页面、资源和写接口仅接受各自的请求方法。
func adminMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method || (method == http.MethodGet && r.Method == http.MethodHead) {
		return true
	}
	w.Header().Set("Allow", method)
	http.Error(w, "请求方法不受支持", http.StatusMethodNotAllowed)
	return false
}

// serveAdminAsset 从程序内置资源读取固定的样式或脚本。
func serveAdminAsset(w http.ResponseWriter, name, contentType string) {
	data, err := adminAssets.ReadFile(name)
	if err != nil {
		http.Error(w, "资源不存在", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(data)
}
