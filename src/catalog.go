package main

import (
	"archive/zip"
	"bufio"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const pluginCatalogPath = "/v1/plugins"

// publishedPlugin 保存后台和公开列表共用的已发布文件信息。
type publishedPlugin struct {
	filename    string
	downloadURL string
	modified    time.Time
}

// catalogPlugin 是公开接口中供第三方前端展示和导入的插件数据。
type catalogPlugin struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Author      string    `json:"author"`
	UpdatedAt   time.Time `json:"updatedAt"`
	DownloadURL string    `json:"downloadUrl"`
	ImportURL   string    `json:"importUrl"`
}

// pluginMetadata 只保留允许对外显示的插件入口字段。
type pluginMetadata struct {
	name        string
	description string
	author      string
}

// listPublishedPlugins 按文件名列出符合下载路径、类型和大小约束的插件。
func (s *pluginServer) listPublishedPlugins() ([]publishedPlugin, error) {
	entries, err := os.ReadDir(s.pluginDir)
	plugins := make([]publishedPlugin, 0, len(entries))
	for _, entry := range entries {
		filename := entry.Name()
		if !pluginPathPattern.MatchString("/" + filename) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxPluginBytes {
			continue
		}
		plugins = append(plugins, publishedPlugin{
			filename: filename, downloadURL: s.origin + "/" + filename, modified: info.ModTime().UTC(),
		})
	}
	return plugins, err
}

// servePluginCatalog 处理公开列表请求。w 写出 JSON，r 用来区分查询和跨域预检。
func (s *pluginServer) servePluginCatalog(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("Allow", "GET, HEAD, OPTIONS")
		w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodGet, http.MethodHead:
	default:
		w.Header().Set("Allow", "GET, HEAD, OPTIONS")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	published, err := s.listPublishedPlugins()
	if err != nil {
		internalError(w, err)
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		return
	}

	plugins := make([]catalogPlugin, 0, len(published))
	for _, entry := range published {
		plugin, ok := s.readCatalogPlugin(entry)
		if ok {
			plugins = append(plugins, plugin)
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Plugins []catalogPlugin `json:"plugins"`
	}{Plugins: plugins})
}

// readCatalogPlugin 从同一份文件快照取得展示字段和更新时间。entry 提供发布文件名及地址。
func (s *pluginServer) readCatalogPlugin(entry publishedPlugin) (catalogPlugin, bool) {
	file, err := s.openPlugin("/" + entry.filename)
	if err != nil {
		return catalogPlugin{}, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return catalogPlugin{}, false
	}
	metadata := readPluginMetadata(file, info.Size())
	if metadata.name == "" {
		metadata.name = entry.filename
	}
	return catalogPlugin{
		ID: entry.filename, Name: metadata.name, Description: metadata.description, Author: metadata.author,
		UpdatedAt: info.ModTime().UTC(), DownloadURL: entry.downloadURL,
		ImportURL: "loon://import?plugin=" + url.QueryEscape(entry.downloadURL),
	}, true
}

// readPluginMetadata 从单文件或 ZIP 根目录的 plugin.lpx 读取展示字段。size 是已打开文件的长度。
func readPluginMetadata(file *os.File, size int64) pluginMetadata {
	var signature [4]byte
	n, _ := file.ReadAt(signature[:], 0)
	if n != len(signature) || string(signature[:]) != "PK\x03\x04" {
		return parsePluginMetadata(file)
	}
	archive, err := zip.NewReader(file, size)
	if err != nil {
		return pluginMetadata{}
	}
	entry, err := archive.Open(packageMain)
	if err != nil {
		return pluginMetadata{}
	}
	defer entry.Close()
	return parsePluginMetadata(entry)
}

// parsePluginMetadata 从 input 的插件文本中读取名称、简介和作者，读取上限沿用入口文本大小限制。
func parsePluginMetadata(input io.Reader) pluginMetadata {
	var metadata pluginMetadata
	scanner := bufio.NewScanner(io.LimitReader(input, maxPluginTextBytes))
	scanner.Buffer(make([]byte, 4096), maxPluginTextBytes+1)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if !strings.HasPrefix(line, "#!") {
			continue
		}
		key, rawValue, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value := strings.TrimSpace(rawValue)
		switch strings.TrimSpace(key) {
		case "#!name":
			metadata.name = value
		case "#!desc":
			metadata.description = value
		case "#!author":
			metadata.author = value
		}
	}
	return metadata
}
