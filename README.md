# domainry-code-relay

Domainry 编码环境的独立数据面 Relay。Control 只签发短期 HMAC 路由票据；Node 主动建立出站 WebSocket 隧道，Client 或业务 SDK 在 Runtime 直连失败时通过 Relay 转发同一套 Domainry HTTP API 与 SSE 响应流。

Relay 不持有 Runtime 长期密钥，也不解密用户请求。Client 与 Node 使用 Control 返回的 Runtime 短期访问票据派生 AES-256-GCM 会话密钥；HTTP 方法、路径、请求正文、响应元数据与 SSE/普通响应块都在端到端密文里。每个响应块带严格递增序号并作为认证附加数据，阻止 Relay 重放或跨方向搬运密文。ACP 只存在于 Runtime 内部 Goose 委派外部 Coding Agent Provider 的边界，不经过 Relay。

Node 隧道和 Client/SDK HTTP 请求都通过 `Authorization: Bearer <relay-ticket>` 提交短期 Relay Ticket，禁止把 Ticket 放入 URL query，避免其进入反向代理访问日志、浏览器历史或 URL 错误追踪。

```bash
export DOMAINRY_RELAY_SHARED_SECRET='replace-with-at-least-32-random-bytes'
domainry-code-relay --listen 0.0.0.0:31910
```

同一个共享密钥只部署给 Control 和 Relay，不能下发给 Node 或 Client。Node 使用 Control 签发的 Node 票据接入；Client 使用限定 `node_id/runtime_id/workspace_id` 的短期票据接入。
