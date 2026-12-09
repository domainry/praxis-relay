# praxis-relay

Praxis 编码环境的独立低信任数据面 Relay。Node 主动建立出站 WebSocket 隧道，Client 或业务 SDK 在 Runtime 直连失败时通过 Relay 转发同一套 Praxis HTTP API 与 SSE 响应流。

Relay 不持有 Runtime 长期密钥，也不解密用户请求。Client 与 Node 使用 Control 返回的 Runtime 短期访问票据派生 AES-256-GCM 会话密钥；HTTP 方法、路径、请求正文、响应元数据与 SSE/普通响应块都在端到端密文里。每个响应块带严格递增序号并作为认证附加数据，阻止 Relay 重放或跨方向搬运密文。ACP 只存在于 Runtime 内部 Goose 委派外部 Coding Agent Provider 的边界，不经过 Relay。

Node 隧道和 Client/SDK HTTP 请求都通过 `Authorization: Bearer <connection-ticket>` 提交 Identity 签发的短期 Connection Ticket，并必须携带 RFC 9449 形状的 `DPoP` Ed25519 Proof。Ticket 的 `cnf.jkt` 固定 Holder 公钥 Thumbprint；Proof 同时绑定 HTTP Method、由部署配置确定的绝对 Public URI、Ticket SHA-256、签发时间和唯一 JTI。Relay 只持有 Identity Ed25519 公钥 Trust Bundle，不持有共享 HMAC 或任何签票私钥，因此仅泄漏 Ticket 不能建立 Tunnel 或代理请求，Relay 失陷也不能伪造新票据。

Connection Ticket 固定校验 `typ=praxis-connection+jwt`、`aud=praxis-relay`、Identity issuer、`azp=service:praxis-control`、Tenant、User、Runtime、Node、Route、Authorization Revision、`cnf.jkt` 和最长两分钟 TTL。Node 隧道票据必须是 `purpose=relay_node_tunnel` 且单次使用；Client 代理票据必须是 `purpose=relay_client_proxy`，两者不能互换。Node 隧道和 Client 请求只有完整 Scope 和 PoP Key 一致时才会匹配；Proof JTI 在票据有效期内只能消费一次。

Relay 数据面不发布 CORS Header 并拒绝任何 `Origin`，浏览器不能直接调用。Ticket 只能放在唯一的 Bearer Header 中；带 Query String 的请求会被拒绝，避免 Token 进入访问日志、浏览器历史或 URL 错误追踪。

```bash
praxis-relay \
  --listen 0.0.0.0:31910 \
  --public-origin https://relay.example.com \
  --identity-issuer https://identity.example.com/runtime \
  --identity-trust-bundle /etc/praxis/identity-jwks.json
```

`identity-jwks.json` 使用 Praxis Identity 的 `GET /praxis/.well-known/jwks.json` 响应格式。部署系统应以原子替换方式刷新该文件；最终文件必须是单硬链接、非符号链接的普通文件且不可被 group/world 写入，父目录也不可被 group/world 写入。Relay 在 Unix 主机上以 `O_NOFOLLOW|O_CLOEXEC` 打开，读取前后核对文件及父目录的身份、权限、大小和修改状态，并执行 64 KiB 有界读取；非 Unix 主机 fail closed。Relay 每 30 秒验证并热加载新文件；原子替换若撞上读取或新文件非法，本次更新会被拒绝并继续使用上一份可信 Key Set。`Debug` 和读取错误不暴露宿主文件路径。Identity 在轮换窗口内同时发布当前和上一把公钥，Relay 不需要同步调用 Identity 才能验票。

路由：

- Node Tunnel：`GET /v1/nodes/{node_id}/runtimes/{runtime_id}/routes/{route_id}/tunnel`
- Client Proxy：`POST /v1/routes/{route_id}/nodes/{node_id}/runtimes/{runtime_id}`

Trust Bundle 只包含公钥，不包含 Runtime、Provider、LLM Token、云凭证或用户 Secret。Relay 日志不记录 Bearer Token、请求 Body、Prompt、代码或密文载荷。

Relay 的 Tunnel、Node Ticket 和 DPoP Replay Cache 都是实例本地状态。多副本部署必须按 `route_id` 做一致性路由，让同一路由的 Node 与 Client 落到同一实例；否则 Client 无法找到该实例内的 Tunnel。实例为 Node Ticket 和每个 Proof 保留至票据过期时间的 JTI，并限制并发请求数与全局在途 Body 字节数，避免慢 Node 造成无界内存增长。进程重启会丢失 Replay Cache，但 Ticket 本身仍绑定 Holder 私钥；仅窃取 Bearer 票据不能利用这个窗口。

Relay 没有业务持久化，也不参加 DB0 数据库可移植矩阵：Route、Pending Request 和 Replay Cache 都是有界内存中的短生命周期数据，进程退出即丢弃。Relay 不得为“通过数据库 Gate”保存 Prompt、代码、密文载荷、Ticket 或 Tenant 路由历史；跨实例路由和重启后的防重放必须由短期票据的 Proof-of-Possession/Source Owner 合同解决，不能把 Relay 扩成新的租户业务数据库。
