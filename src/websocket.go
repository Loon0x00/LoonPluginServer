package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/gorilla/websocket"
)

const (
	pluginSocketReadLimit = 96 << 10
	pluginSocketIdle      = 3 * time.Minute
	pluginSocketWrite     = 2 * time.Minute
)

type pluginSocketRequest struct {
	Path string          `json:"path"`
	Body json.RawMessage `json:"body"`
}

type pluginSocketStatus struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// pluginSocketReply 接收原有处理器的 JSON 状态。加密文件直接写入二进制消息。
type pluginSocketReply struct {
	bytes.Buffer
	header http.Header
	status int
}

func (r *pluginSocketReply) Header() http.Header { return r.header }

func (r *pluginSocketReply) WriteHeader(status int) { r.status = status }

// downloadWebSocket 在一条连接上依次处理注册、挑战和加密下载。
// w 和 r 是首次 WebSocket 握手的响应和请求。
func (s *pluginServer) downloadWebSocket(w http.ResponseWriter, r *http.Request) {
	upgrader := websocket.Upgrader{HandshakeTimeout: 10 * time.Second}
	conn, err := upgrader.Upgrade(w, r, w.Header())
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(pluginSocketReadLimit)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(pluginSocketIdle)); err != nil {
			return
		}
		kind, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if err := conn.SetWriteDeadline(time.Now().Add(pluginSocketWrite)); err != nil {
			return
		}
		if err := s.handleSocketMessage(conn, r, kind, data); err != nil {
			return
		}
	}
}

// handleSocketMessage 将一个消息交给原有授权处理器，并发送 JSON 状态或加密文件。
// conn 是当前连接，upgrade 提供请求上下文，kind 和 data 是接收到的消息。
func (s *pluginServer) handleSocketMessage(conn *websocket.Conn, upgrade *http.Request, kind int, data []byte) error {
	reply := &pluginSocketReply{header: make(http.Header)}
	var message pluginSocketRequest
	if kind != websocket.TextMessage || json.Unmarshal(data, &message) != nil || len(message.Body) == 0 {
		writeError(reply, http.StatusBadRequest, "invalid_websocket_message")
	} else {
		request := (&http.Request{
			Method: http.MethodPost,
			URL:    &url.URL{Path: message.Path},
			Header: http.Header{"Content-Type": {"application/json"}},
			Body:   io.NopCloser(bytes.NewReader(message.Body)),
		}).WithContext(upgrade.Context())
		switch message.Path {
		case registrationChallengePath:
			s.issueChallenge(reply, request, registerAction, registerTTL)
		case registrationPath:
			s.register(reply, request)
		case downloadChallengePath:
			s.issueChallenge(reply, request, downloadAction, downloadTTL)
		default:
			if pluginPathPattern.MatchString(message.Path) {
				err := s.sendDownload(reply, request, func(prefix, ciphertext []byte) error {
					return writeSocketFile(conn, prefix, ciphertext)
				})
				// 文件发送完成时不会产生 JSON 状态。
				if err != nil || reply.status == 0 {
					return err
				}
			} else {
				writeError(reply, http.StatusNotFound, "plugin_not_found")
			}
		}
	}
	return conn.WriteJSON(pluginSocketStatus{Status: reply.status, Body: reply.Bytes()})
}

// writeSocketFile 将加密头和文件密文写入同一个二进制消息，避免复制整个文件。
// conn 是当前连接，prefix 包含头部长度和 JSON，ciphertext 包含密文和 GCM 标签。
func writeSocketFile(conn *websocket.Conn, prefix, ciphertext []byte) error {
	writer, err := conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return err
	}
	if _, err = writer.Write(prefix); err == nil {
		_, err = writer.Write(ciphertext)
	}
	closeErr := writer.Close()
	if err != nil {
		return err
	}
	return closeErr
}
