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
  --identity-trust-bundle /etc/praxis/identity-jwks.json \
  --monitoring-token-file /etc/praxis/relay-monitoring-token
```

`identity-jwks.json` 使用 Praxis Identity 的 `GET /praxis/.well-known/jwks.json` 响应格式。部署系统应以原子替换方式刷新该文件；最终文件必须是单硬链接、非符号链接的普通文件且不可被 group/world 写入，父目录也不可被 group/world 写入。Relay 在 Unix 主机上以 `O_NOFOLLOW|O_CLOEXEC` 打开，读取前后核对文件及父目录的身份、权限、大小和修改状态，并执行 64 KiB 有界读取；非 Unix 主机 fail closed。Relay 每 30 秒验证并热加载新文件；原子替换若撞上读取或新文件非法，本次更新会被拒绝并继续使用上一份可信 Key Set。`Debug` 和读取错误不暴露宿主文件路径。Identity 在轮换窗口内同时发布当前和上一把公钥，Relay 不需要同步调用 Identity 才能验票。

路由：

- Node Tunnel：`GET /v1/nodes/{node_id}/runtimes/{runtime_id}/routes/{route_id}/tunnel`
- Client Proxy：`POST /v1/routes/{route_id}/nodes/{node_id}/runtimes/{runtime_id}`

Trust Bundle 只包含公钥，不包含 Runtime、Provider、LLM Token、云凭证或用户 Secret。Relay 日志不记录 Bearer Token、请求 Body、Prompt、代码或密文载荷。

`relay-monitoring-token` 是部署系统生成的本机监控凭据：长度 32–4096 字节、内容不得包含空白或控制字符，文件必须是单硬链接、非符号链接、Owner 可读且无任何 Group/World/Execute 权限的普通文件（部署建议 `0600`，只读挂载可用 `0400`）。Relay 只在内存中保存 token 的 SHA-256 摘要，并以常量时间比较；不会把 token、摘要或文件路径写入日志。

Relay 在同一个 `31910` 服务上提供 `/metrics`、`/internal/monitoring/v2/descriptor` 和 `/internal/monitoring/v2/snapshot`，不另起管理端口。当前 Rust 侧尚无正式 Praxis Workload Service Principal SDK，因此这三个入口只接受操作系统观察到的 loopback 来源和唯一的 `x-praxis-monitoring-token`，并拒绝 Query、浏览器 Header、Bearer/DPoP、Tenant/User/Principal Header 与请求正文相关 Header。该入口只适合节点本机采集；中央 Monitoring 不能把这个本地 token 保存成租户 Target 凭据，后续必须以正式 Rust Workload Principal 验证替换。

Relay Snapshot 只输出 Source Owner 定义的低基数聚合：Tunnel/请求连接/在途密文字节/Replay Cache 容量，Node 与响应投递队列，Identity Trust Bundle 依赖，以及 Ticket 校验、Tunnel 和 Forward 的五分钟 SLO。Snapshot 使用固定 `praxis_relay_global` Runtime ID，不包含 Tenant、User、Node、Runtime、Route、Authorization Revision、Token、Secret、Prompt、代码、路径、错误正文或密文载荷。Relay 是共享数据面，不能伪造一个租户身份把平台级事实当成租户级数据。

Relay 的 Tunnel、Node Ticket 和 DPoP Replay Cache 都是实例本地状态。多副本部署必须按 `route_id` 做一致性路由，让同一路由的 Node 与 Client 落到同一实例；否则 Client 无法找到该实例内的 Tunnel。实例为 Node Ticket 和每个 Proof 保留至票据过期时间的 JTI，并限制并发请求数与全局在途 Body 字节数，避免慢 Node 造成无界内存增长。进程重启会丢失 Replay Cache，但 Ticket 本身仍绑定 Holder 私钥；仅窃取 Bearer 票据不能利用这个窗口。

实例最多保留 16,384 个活动 Node Tunnel、1,024 个并发转发请求和 64 MiB 全局在途密文 Body。Relay 的 HTTP 密文承载上限为 4 MiB，经过 JSON/Base64 封装后的 Tunnel Message 上限为 6 MiB，与 Node 接收边界一致；Client 必须提交唯一、规范且精确匹配实际 Body 的 `Content-Length`，Relay 在读取 Body 前先按 Base64 后的队列内存申请全局 Permit，拒绝 Chunked/歧义长度，避免先分配后限流。Node 出站队列和响应投递队列均使用非阻塞 `try_send`：队列满时快速返回背压结果，不允许慢 Node 或慢 Client 长期占住连接和 Body Permit；响应密文同样计入全局在途字节。WebSocket 无论正常退出还是协议错误都会执行当前 generation 的 Tunnel 与 Pending Request 清理，避免陈旧路由继续占用内存或被错误复用。

Relay 没有业务持久化，也不参加 DB0 数据库可移植矩阵：Route、Pending Request 和 Replay Cache 都是有界内存中的短生命周期数据，进程退出即丢弃。Relay 不得为“通过数据库 Gate”保存 Prompt、代码、密文载荷、Ticket 或 Tenant 路由历史；跨实例路由和重启后的防重放必须由短期票据的 Proof-of-Possession/Source Owner 合同解决，不能把 Relay 扩成新的租户业务数据库。
