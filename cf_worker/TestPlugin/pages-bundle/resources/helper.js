// 用包内脚本直接生成响应，便于确认 Loon 已加载这个相对路径资源。
$done({
  response: {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
    body: "Loon Pages bundle OK",
  },
});
