# rust-openssl-pki

基于 **Rust + OpenSSL** 的 PKI（公钥基础设施）项目，采用 Cargo **workspace** 组织，分为两部分应用 + 一个共享库：

| Crate | 类型 | 说明 |
|-------|------|------|
| `pki-admin` | 桌面应用 (bin) | **自带 UI 的管理后台软件**，基于 egui / eframe 原生 GUI |
| `pki-api` | Web 服务 (bin) | **REST API 接口的 web 应用**，基于 axum |
| `pki-core` | 库 (lib) | 两者共享的核心领域逻辑（后续落地证书 / 密钥能力） |

## 目录结构

```
rust-openssl-pki/
├── Cargo.toml              # workspace 根（统一 version / edition / 元数据）
├── Cargo.lock              # 依赖锁定（建议提交，保证可复现构建）
├── .gitignore
├── README.md
├── LICENSE-MIT             # 双许可：MIT
├── LICENSE-APACHE          # 双许可：Apache-2.0
├── .github/
│   └── workflows/
│       └── ci.yml          # CI 质量门禁：fmt / clippy / test / build
├── .vscode/                # 调试与推荐配置
│   ├── settings.json
│   ├── launch.json
│   └── extensions.json
└── crates/
    ├── pki-core/           # 共享核心库
    │   └── src/lib.rs
    ├── pki-api/            # REST API 服务（axum）
    │   └── src/main.rs
    └── pki-admin/          # 管理后台桌面应用（egui）
        └── src/main.rs
```

## 环境要求

- **Rust** 1.100+（rustup 管理）。本仓库**不提交 `rust-toolchain.toml`**，避免锁定到某个补丁版本导致本地/CI 反复下载工具链；CI 统一使用最新 `stable`。
- PostgreSQL 14+（`pki-api` 的数据库健康检查使用）
- VS Code 插件：`rust-analyzer`、`CodeLLDB`、`Even Better TOML`、`Error Lens`

## 配置（敏感信息）

数据库等敏感配置通过本地 `.env` 文件提供，**该文件已被 `.gitignore` 忽略，不会提交到 Git / GitHub**：

```powershell
Copy-Item .env.example .env   # 首次使用：复制模板后填入真实值
```

- `.env`：本地真实配置（含账号密码），**切勿提交**。
- `.env.example`：可提交的模板，只放占位值（`CHANGE_ME`）。
- 注意：`DATABASE_URL` 中若密码含有 `@`、`:`、`/` 等字符，必须做 **URL 编码**（例如 `@` → `%40`）；`DB_PASSWORD` 等拆分字段保持原文即可。

### 运行时可调参数（环境变量）

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `DATABASE_URL` | 无（**必填**） | PostgreSQL 连接串，缺失时服务启动即报错退出 |
| `PKI_API_ADDR` | `127.0.0.1:8083` | HTTP 监听地址，形如 `0.0.0.0:8083` |
| `PKI_DB_MAX_CONNS` | `5` | 连接池最大连接数；非法值回退默认 |
| `RUST_LOG` | `info` | 日志级别/过滤，如 `RUST_LOG=pki_api=debug,tower_http=debug` |

> 安全提示：默认只监听回环地址 `127.0.0.1`。**改为 `0.0.0.0` 对外暴露前，必须先加认证层**（Token 或 mTLS），否则等同于开放无鉴权的 PKI 操作入口。

## 构建

```powershell
cargo build            # 构建全部 crate
cargo build -p pki-api # 仅构建 API 服务
```

## 运行

### REST API 服务（pki-api）

> 需要本地已运行 PostgreSQL，并在 `.env` 中配置 `DATABASE_URL`（见「配置（敏感信息）」章节）。服务启动时自动加载 `.env`。

```powershell
cargo run -p pki-api
# 默认监听 http://127.0.0.1:8083

# 覆盖监听地址与连接池上限
$env:PKI_API_ADDR = "127.0.0.1:9090"
$env:PKI_DB_MAX_CONNS = "10"
$env:RUST_LOG = "pki_api=debug,tower_http=info"
cargo run -p pki-api
```

已提供的占位接口：

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/health` | 健康检查，返回服务状态 JSON |
| GET | `/api/v1/status` | 系统状态 JSON |
| GET | `/api/v1/db/health` | 数据库连通性检查（`SELECT 1`）：成功 `200 {"database":"ok"}`；失败 `503 {"database":"unavailable"}` |

响应约定：

- `/health` 与 `/api/v1/status` 返回 `{"app":"rust-openssl-pki","status":"ok"}`。
- `/api/v1/db/health` **不会把数据库错误详情返回给客户端**，仅返回 `unavailable`；具体原因（连接串、驱动错误等）写入**服务端日志**（`tracing::error!`），便于排查又不外泄内部信息。
- 服务使用**延迟连接**（`connect_lazy`），数据库暂不可用时进程仍可启动，真实连接在首次请求时建立。

示例：

```powershell
curl http://127.0.0.1:8083/health
```

### 管理后台（pki-admin）

```powershell
cargo run -p pki-admin
```

打开一个原生桌面窗口，界面包含「REST API 服务地址」输入框、「测试连接」按钮以及证书 / 密钥 / 系统设置等占位菜单。

## 测试与质量门禁

```powershell
cargo fmt --all -- --check                          # 格式检查
cargo clippy --workspace --all-targets -- -D warnings  # 静态检查（警告即失败）
cargo test --workspace                              # 单元测试
cargo build --workspace --all-targets               # 构建
```

上述四步与 CI（`.github/workflows/ci.yml`）完全一致，提交前建议本地跑一遍。当前测试覆盖：

- `/health` 正常路径（`200` + `status=ok`）
- `/api/v1/db/health` 失败路径（`503` + 响应体**不含** `error` 字段，防止信息泄露回归）

## 优雅停机

`pki-api` 监听 `Ctrl+C`（Windows / Unix）与 `SIGTERM`（Unix），收到信号后停止接受新请求并等待在途请求完成，随后进程退出。

## 调试（VS Code + CodeLLDB）

已提供 `.vscode/launch.json`，在「运行和调试」面板选择：

- `调试 pki-api`
- `调试 pki-admin`

即可断点调试。

## 后续计划

- [ ] 在 `pki-core` 中接入 `openssl`，实现证书签发、密钥管理等核心能力
- [ ] `pki-api` 提供证书 / 密钥相关 REST 接口
- [ ] `pki-admin` 通过 REST 接口与 `pki-api` 联调，实现可视化管理
- [ ] 增加持久化（数据库 / 文件存储）与认证鉴权

## 许可证

本项目采用 **MIT OR Apache-2.0** 双许可，可任选其一使用：

- [LICENSE-MIT](LICENSE-MIT)
- [LICENSE-APACHE](LICENSE-APACHE)
