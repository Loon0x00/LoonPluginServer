package main

import (
	"archive/zip"
	"errors"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	packageMain        = "plugin.lpx"
	maxPluginTextBytes = 1 << 20
	maxPackageFiles    = 256
)

var (
	errPackageSize     = errors.New("plugin package size limit exceeded")
	errPublishConflict = errors.New("plugin already exists")
)

type invalidPackage string

// Error 返回可直接显示在后台表单中的内容校验提示。
func (e invalidPackage) Error() string { return string(e) }

type packageEntry struct {
	name string
	size int64
	open func() (io.ReadCloser, error)
}

// packageEntries 校验插件文本或文件夹，并返回发布时将读取的文件列表。
func packageEntries(mode, text string, files []*multipart.FileHeader) ([]packageEntry, error) {
	switch mode {
	case "text":
		if len(files) != 0 || !validPluginText(text) {
			return nil, invalidPackage("请输入非空的 UTF-8 插件文本，大小最多 1 MiB。")
		}
		return []packageEntry{{name: packageMain, size: int64(len(text)), open: func() (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(text)), nil
		}}}, nil
	case "folder":
		if text != "" || len(files) == 0 || len(files) > maxPackageFiles {
			return nil, invalidPackage("请选择一个文件夹，最多包含 256 个文件。")
		}
		return folderEntries(files)
	default:
		return nil, invalidPackage("请选择插件文本或文件夹。")
	}
}

// folderEntries 去掉上传文件夹的外层名称，保留资源路径，并将根目录入口统一为 plugin.lpx。
func folderEntries(files []*multipart.FileHeader) ([]packageEntry, error) {
	entries := make([]packageEntry, 0, len(files))
	var root string
	var total int64
	for _, file := range files {
		_, parameters, err := mime.ParseMediaType(file.Header.Get("Content-Disposition"))
		name := parameters["filename"]
		dir, relative, ok := strings.Cut(name, "/")
		if err != nil || !ok || !safePackagePath(name) || (root != "" && root != dir) {
			return nil, invalidPackage("上传内容必须来自同一个文件夹，且文件路径必须有效。")
		}
		root = dir
		if file.Size < 0 || file.Size > maxPluginBytes-total {
			return nil, errPackageSize
		}
		total += file.Size
		entries = append(entries, packageEntry{name: relative, size: file.Size, open: func() (io.ReadCloser, error) {
			return file.Open()
		}})
	}
	main, err := folderMain(entries)
	if err != nil {
		return nil, err
	}
	entries[main].name = packageMain
	if err := validatePackagePaths(entries); err != nil {
		return nil, err
	}
	if err := checkMainText(entries[main]); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	return entries, nil
}

// safePackagePath 拒绝绝对路径、上级路径、反斜杠、驱动器分隔符及控制字符。
func safePackagePath(name string) bool {
	return len(name) <= 1024 && name != "." && fs.ValidPath(name) &&
		!strings.ContainsAny(name, "\\:") && strings.IndexFunc(name, unicode.IsControl) < 0
}

// folderMain 优先使用根目录的 plugin.lpx，否则要求只有一个 .lpx 或 .plugin 入口。
func folderMain(entries []packageEntry) (int, error) {
	main, candidates := -1, 0
	for index, entry := range entries {
		if entry.name == packageMain {
			return index, nil
		}
		if strings.Contains(entry.name, "/") {
			continue
		}
		switch strings.ToLower(path.Ext(entry.name)) {
		case ".lpx", ".plugin":
			main = index
			candidates++
		}
	}
	if candidates != 1 {
		return -1, invalidPackage("请在文件夹根目录放置 plugin.lpx，或仅保留一个 .lpx 或 .plugin 入口文件。")
	}
	return main, nil
}

// validatePackagePaths 避免大小写冲突、重复条目以及文件和目录占用同一路径。
func validatePackagePaths(entries []packageEntry) error {
	files := make(map[string]bool, len(entries))
	for _, entry := range entries {
		key := strings.ToLower(entry.name)
		if files[key] {
			return invalidPackage("文件夹包含重复的文件路径或仅大小写不同的文件名。")
		}
		files[key] = true
	}
	for key := range files {
		for parent := path.Dir(key); parent != "."; parent = path.Dir(parent) {
			if files[parent] {
				return invalidPackage("文件与目录占用了同一路径。")
			}
		}
	}
	return nil
}

// checkMainText 校验文件夹中的插件入口，资源文件仍按原字节打包。
func checkMainText(entry packageEntry) error {
	if entry.size <= 0 || entry.size > maxPluginTextBytes {
		return invalidPackage("插件入口必须是非空的 UTF-8 文本，大小最多 1 MiB。")
	}
	file, err := entry.open()
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxPluginTextBytes+1))
	if err != nil {
		return err
	}
	if !validPluginText(string(data)) {
		return invalidPackage("插件入口必须是非空的 UTF-8 文本，大小最多 1 MiB。")
	}
	return nil
}

// validPluginText 拒绝空白、非法 UTF-8 和含有 NUL 的二进制入口。
func validPluginText(value string) bool {
	return len(value) <= maxPluginTextBytes && utf8.ValidString(value) &&
		strings.TrimSpace(value) != "" && !strings.ContainsRune(value, 0)
}

// publishPackage 先写完整临时包，再原子发布到固定 URL 对应的文件名。
func publishPackage(directory, name, mode string, entries []packageEntry, replace bool) error {
	file, err := os.CreateTemp(directory, ".publishing-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if mode == "text" {
		err = writeEntry(file, entries[0])
	} else {
		err = writePackage(file, entries)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	destination := filepath.Join(directory, name)
	if replace {
		return os.Rename(file.Name(), destination)
	}
	// Link 以独占方式发布文件，使未勾选替换的请求无法覆盖同名插件。
	err = os.Link(file.Name(), destination)
	if errors.Is(err, os.ErrExist) {
		return errPublishConflict
	}
	return err
}

type packageLimitWriter struct {
	file      io.Writer
	remaining int
}

// Write 限制完整 ZIP 文件大小，使发布出的包可以通过现有下载入口发放。
func (w *packageLimitWriter) Write(data []byte) (int, error) {
	if len(data) > w.remaining {
		return 0, errPackageSize
	}
	n, err := w.file.Write(data)
	w.remaining -= n
	return n, err
}

// writePackage 按相对路径写入文本和资源，并在返回前完成 ZIP 目录。
func writePackage(file io.Writer, entries []packageEntry) error {
	archive := zip.NewWriter(&packageLimitWriter{file: file, remaining: maxPluginBytes})
	for _, entry := range entries {
		if err := writePackageEntry(archive, entry); err != nil {
			_ = archive.Close()
			return err
		}
	}
	return archive.Close()
}

// writePackageEntry 校验单个条目的实际长度，避免把截断的数据发布成插件。
func writePackageEntry(archive *zip.Writer, entry packageEntry) error {
	output, err := archive.Create(entry.name)
	if err != nil {
		return err
	}
	return writeEntry(output, entry)
}

// writeEntry 复制插件原文或一个资源，并核对上传时记录的大小。
func writeEntry(output io.Writer, entry packageEntry) error {
	input, err := entry.open()
	if err != nil {
		return err
	}
	defer input.Close()
	n, err := io.Copy(output, io.LimitReader(input, entry.size+1))
	if err == nil && n != entry.size {
		return errors.New("uploaded entry size changed")
	}
	return err
}
