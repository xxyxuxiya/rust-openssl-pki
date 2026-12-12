# rust-openssl-pki

基于 **Rust + OpenSSL** 的 PKI（公钥基础设施）项目，采用 Cargo **workspace** 组织，包含三个应用 + 两个共享库：

| Crate | 类型 | 说明 |
|-------|------|------|
| `pki-admin` | 桌面应用 (bin) | **Tauri 2 管理后台**（WebView + 原生 HTML/CSS/JS） |
| `pki-admin-gpui` | 桌面应用 (bin) | **GPUI 管理后台**（gpui-kit 原生 GPU 界面） |
| `pki-api` | Web 服务 (bin) | **REST API 接口的 web 应用**，基于 axum |
| `pki-core` | 库 (lib) | 核心库：密钥 / 证书 / CSR / P12、签发模板（OpenSSL 密码学后端） |
| `pki-admin-core` | 库 (lib) | 管理端共享后端：状态、签发、P12、模板数据库 |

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
└── crates/
    ├── pki-core/           # 共享核心库
    │   └── src/
    │       ├── lib.rs
    │       ├── pki.rs       # 高层封装（密钥 / CA / CSR / 签发 / P12）
    │       ├── template.rs  # 签发模板（ASN.1 结构文本存储）
    │       └── utils/       # serial / digest / kdf / aead / pem / keys / x509 / p12
    ├── pki-admin-core/     # 管理端共享后端
    │   └── src/
    │       ├── state.rs    # CA / 密钥 / 签发 / P12 状态与操作
    │       └── db.rs       # SQLite 模板 CRUD
    ├── pki-api/            # REST API 服务（axum）
    │   └── src/main.rs
    ├── pki-admin/          # Tauri 2 管理后台
    │   ├── src/main.rs     # Tauri 命令（薄封装）
    │   ├── ui/             # 原生 HTML / CSS / JS 前端
    │   ├── tauri.conf.json # Tauri 窗口与资源打包配置
    │   └── icons/          # 应用图标
    └── pki-admin-gpui/     # GPUI 管理后台
        └── src/main.rs     # gpui-kit 界面（5 个页签）
```

> `.vscode/`、`.agents/`、`.cargo/` 为本地配置，已由 `.gitignore` 忽略，不随仓库分发。

## 环境要求

- **Rust** 1.100+（rustup 管理）。本仓库**不提交 `rust-toolchain.toml`**，避免锁定到某个补丁版本导致本地/CI 反复下载工具链；CI 统一使用最新 `stable`。
- **OpenSSL 3.x / 4.x 开发文件**（`openssl` crate 链接所需）：Linux 安装 `libssl-dev` 与 `pkg-config`；Windows 将 `OPENSSL_DIR` 指向包含 `include/`、`lib/` 的安装目录（可另设 `OPENSSL_STATIC=1` 静态链接）。
- **Tauri 2 运行时**：Windows 需 WebView2（Windows 11 自带）；Linux 构建需 `libwebkit2gtk-4.1-dev`、`libgtk-3-dev` 等系统库（与 CI 一致）。
- **GPUI 运行时**：Windows 使用 DirectX；Linux 构建需 `libxkbcommon-dev`、`libwayland-dev`、`libx11-dev`、`libxcb1-dev`、`libfontconfig1-dev` 等（与 CI 一致）。
- **SQLite**（由 `sqlx` 内置，无需独立数据库服务；默认在**用户数据目录**创建 `pki.db`，不随安装包分发）
- VS Code 插件：`rust-analyzer`、`CodeLLDB`、`Even Better TOML`、`Error Lens`

## 数据存储与配置（SQLite）

数据库文件默认创建在**用户数据目录**（首次运行/初始化模板表时自动创建），不随安装包分发：

| 平台 | 默认路径 |
|------|----------|
| Windows | `%APPDATA%\rust-openssl-pki\pki.db` |
| Linux | `$XDG_DATA_HOME/rust-openssl-pki/pki.db`（或 `~/.local/share/rust-openssl-pki/pki.db`） |
| macOS | `~/Library/Application Support/rust-openssl-pki/pki.db` |

- 数据库文件（含 `-shm` / `-wal`）已被 `.gitignore` 忽略。
- schema 通过 `PRAGMA user_version` 管理（当前 v1）；初始化/首次访问时自动迁移，旧库无需手工处理。
- 如需覆盖默认路径（例如便携模式放到 exe 同目录），复制 `.env.example` 为 `.env` 并设置 `DATABASE_URL`；`.env` 已被忽略，**切勿提交**。
- 从 PostgreSQL 切换：旧库中的模板数据**不会自动迁移**；如需保留请手工导出/导入。

### 运行时可调参数（环境变量）

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `DATABASE_URL` | 用户数据目录下的 `pki.db` | SQLite 连接串；未设置时使用默认路径，文件不存在时自动创建 |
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

> 默认使用用户数据目录下的 `pki.db`（SQLite，自动创建），无需独立数据库服务；可通过 `.env` 的 `DATABASE_URL` 改路径。服务启动时自动加载 `.env`。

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
| GET | `/api/v1/db/health` | SQLite 连通性检查（`SELECT 1`）：成功 `200 {"database":"ok"}`；失败 `503 {"database":"unavailable"}` |

响应约定：

- `/health` 与 `/api/v1/status` 返回 `{"app":"rust-openssl-pki","status":"ok"}`。
- `/api/v1/db/health` **不会把数据库错误详情返回给客户端**，仅返回 `unavailable`；具体原因（连接串、驱动错误等）写入**服务端日志**（`tracing::error!`），便于排查又不外泄内部信息。
- 服务使用**延迟连接**（`connect_lazy_with` + `create_if_missing`），数据库暂不可用时进程仍可启动，真实连接在首次请求时建立。

示例：

```powershell
curl http://127.0.0.1:8083/health
```

### 管理后台（两个 UI，共用后端）

Tauri 版：

```powershell
cargo run -p pki-admin
```

打开 Tauri 窗口（WebView；DBX 风格布局：顶栏 / 标签栏 / 左侧对象树 / 中央工作区 / 右侧详情 / 状态栏），
本地完成：CA 管理（RSA/EC）、签发模板（多模板、ASN.1 结构预览）、按模板签发、导出 P12（口令外部输入）。

前端为 `ui/` 下的原生 HTML/CSS/JS，由 Tauri 在编译期嵌入二进制，**不需要 Node/npm 构建步骤**。

GPUI 版：

```powershell
cargo run -p pki-admin-gpui
```

基于 gpui-kit（GPUI + gpui-component）的原生 GPU 界面，提供同样的 5 个页签与功能。

> 架构说明：两个管理端都**不调用 `pki-api`**，模板等数据**直连 SQLite**（读 `.env` 的 `DATABASE_URL`），
> 并共用 `pki-admin-core` 的状态与签发逻辑。私钥只存在于内存，**程序退出即丢失**；
> 唯一持久化方式是导出 P12（CA 加密入库为后续计划）。

## 测试与质量门禁

```powershell
cargo fmt --all -- --check                          # 格式检查
cargo clippy --workspace --all-targets -- -D warnings  # 静态检查（警告即失败）
cargo test --workspace                              # 单元测试
cargo build --workspace --all-targets               # 构建
```

上述四步与 CI（`.github/workflows/ci.yml`）完全一致，提交前建议本地跑一遍。测试覆盖：

- pki-core（42 项）：RFC 5869 / RFC 4231 / PBKDF2 标准向量、AES-GCM 往返与篡改检测、
  RSA/EC 密钥、自签/CSR/签发往返、**叶子 AKI == CA.SKI**、**`openssl verify` 链验证**、
  CSR 篡改被拒、DN 注入被拒、模板 ASN.1 文本往返、P12 **可被 OpenSSL 读取**
- pki-admin-core（1 项）：外部 CSR 不绑定当前叶子私钥，P12 导出拒绝缺少私钥的证书
- pki-api（2 项）：`/health` 正常、`/api/v1/db/health` 失败路径（响应体不含 `error`）

## 优雅停机

`pki-api` 监听 `Ctrl+C`（Windows / Unix）与 `SIGTERM`（Unix），收到信号后停止接受新请求并等待在途请求完成，随后进程退出。

## 调试（VS Code + CodeLLDB）

已提供 `.vscode/launch.json`，在「运行和调试」面板选择：

- `调试 pki-api`
- `调试 pki-admin`

即可断点调试。

## 后续计划

- [x] `pki-core`：基于 OpenSSL 实现密钥、自签 CA、CSR（含验签）、签发、自定义 OID、P12、签发模板（证书元数据仍由 `x509-parser` 解析）
- [ ] `pki-api`：提供**仅接收 CSR** 的证书签发 REST 接口（+ 查询 / 吊销）
- [ ] `pki-admin`：CA 持久化（私钥 AES-256-GCM 加密入库）
- [ ] 模板扩展（SAN IP、Policy OID）与认证鉴权

## 许可证

本项目采用 **MIT OR Apache-2.0** 双许可，可任选其一使用：

- [LICENSE-MIT](LICENSE-MIT)
- [LICENSE-APACHE](LICENSE-APACHE)
