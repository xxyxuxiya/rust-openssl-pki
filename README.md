# rust-openssl-pki

基于 **Rust + OpenSSL** 的 PKI（公钥基础设施）项目，采用 Cargo **workspace** 组织，包含两个应用 + 一个共享库：

| Crate | 类型 | 说明 |
|-------|------|------|
| `pki-admin` | 桌面应用 (bin) | **GPUI 管理后台**（gpui-kit 原生 GPU 界面，含本地后端模块） |
| `pki-api` | Web 服务 (bin) | **REST API 接口的 web 应用**，基于 axum |
| `pki-core` | 库 (lib) | 核心库：密钥 / 证书 / CSR / P12、签发模板（OpenSSL 密码学后端） |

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
    │       ├── pki.rs       # 高层封装（密钥 / CA / 子 CA / CSR / 签发 / P12）
    │       ├── template.rs  # 签发模板（ASN.1 结构文本存储）
    │       └── utils/       # serial / digest / kdf / aead / pem / keys / x509 / x509_meta / p12
    ├── pki-api/            # REST API 服务（axum）
    │   └── src/
    │       ├── main.rs     # 启动入口、路由、健康检查
    │       ├── issue.rs    # CSR 签发（手动 / 模板）与 CA 加载
    │       ├── templates.rs # 模板列表 / 详情 / 入参预览
    │       └── error.rs    # 统一错误响应
    └── pki-admin/          # GPUI 管理后台
        ├── src/
        │   ├── main.rs     # 启动入口（模块声明）
        │   ├── app.rs      # 应用状态与选中/主题/尺寸
        │   ├── ui.rs       # 调色板、通用控件、详情行
        │   ├── views/      # 6 个页签：概览 / 证书链 / 签发 / 模板 / CA 管理 / 设置
        │   ├── ops.rs      # CA、密钥、签发、P12、模板操作
        │   ├── state.rs    # 多 CA 层级 / 在线状态 / 签发 / P12 状态
        │   ├── db.rs       # SQLite / PostgreSQL / MySQL 模板访问
        │   ├── db_settings.rs # 数据库设置页动作
        │   └── config.rs   # config.json 与系统凭据（keyring）
        ├── build.rs        # Windows 图标资源嵌入
        └── icons/          # 应用图标（ICO / PNG）
```

> `.vscode/`、`.agents/`、`.cargo/` 为本地配置，已由 `.gitignore` 忽略，不随仓库分发。

## 环境要求

- **Rust** 1.100+（rustup 管理）。本仓库**不提交 `rust-toolchain.toml`**，避免锁定到某个补丁版本导致本地/CI 反复下载工具链；CI 统一使用最新 `stable`。
- **OpenSSL 3.x / 4.x 开发文件**（`openssl` crate 链接所需）：Linux 安装 `libssl-dev` 与 `pkg-config`；Windows 将 `OPENSSL_DIR` 指向包含 `include/`、`lib/` 的安装目录（可另设 `OPENSSL_STATIC=1` 静态链接）。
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
- schema 通过 `pki_schema_migrations` 表管理（当前 v1）；初始化/首次访问时自动迁移，旧库无需手工处理。
- **管理端（`pki-admin`）**：设置页可选择 SQLite / PostgreSQL / MySQL，默认 SQLite。
  - 非敏感配置（类型、连接 URL）写入用户数据目录的 `config.json`。
  - 数据库密码写入 **Windows Credential Manager / 系统密钥环**，不写入 `config.json`；keyring 读写均在后台线程执行。
  - 启动时先用 SQLite 占位保证窗口立即可用，远程连接在后台进行（连接池超时 5 秒）；失败时自动回退 SQLite，并在设置页/状态栏显示警告。
- `pki-api` 仍从 `.env` 读取 `DATABASE_URL`；`.env` 已被忽略，**切勿提交**。
- 切换数据库：旧库中的模板数据**不会自动迁移**；如需保留请手工导出/导入。

### 运行时可调参数（环境变量）

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `DATABASE_URL` | 用户数据目录下的 `pki.db` | **仅 `pki-api` 使用**的 SQLite 连接串；管理端改用设置页配置 |
| `PKI_API_ADDR` | `127.0.0.1:8083` | HTTP 监听地址，形如 `0.0.0.0:8083` |
| `PKI_DB_MAX_CONNS` | `5` | 连接池最大连接数；非法值回退默认 |
| `PKI_CA_CERT` | 未配置 | **仅 `pki-api`**：签发 CA 证书 PEM 路径；未配置时签发接口返回 503 |
| `PKI_CA_KEY` | 未配置 | **仅 `pki-api`**：签发 CA 私钥 PEM 路径（未加密，PKCS#8） |
| `PKI_CA_CHAIN` | 未配置 | **仅 `pki-api`**：可选的附加证书链 PEM 路径（追加到响应 `chain_pem`） |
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

已提供的接口：

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/health` | 健康检查，返回服务状态 JSON |
| GET | `/api/v1/status` | 系统状态 JSON |
| GET | `/api/v1/db/health` | SQLite 连通性检查（`SELECT 1`）：成功 `200 {"database":"ok"}`；失败 `503 {"database":"unavailable"}` |
| GET | `/api/v1/templates` | 列出签发模板及 `required_inputs`（按模板调整入参的依据） |
| GET | `/api/v1/templates/{name}` | 获取单个模板详情与入参要求 |
| POST | `/api/v1/templates/{name}/preview` | 按模板合并 `inputs`，预览主体 DN、有效期与扩展（不签发、不需要 CA） |
| POST | `/api/v1/certificates/issue` | 按 CSR 签发证书；不传 `template` 为手动参数，传 `template` 为模板模式 |

响应约定：

- `/health` 与 `/api/v1/status` 返回 `{"app":"rust-openssl-pki","status":"ok"}`。
- `/api/v1/db/health` **不会把数据库错误详情返回给客户端**，仅返回 `unavailable`；具体原因（连接串、驱动错误等）写入**服务端日志**（`tracing::error!`），便于排查又不外泄内部信息。
- 其他接口的业务错误统一返回 `{"error":"..."}`；数据库/内部错误原始细节仅写服务端日志。
- 服务使用**延迟连接**（`connect_lazy_with` + `create_if_missing`），数据库暂不可用时进程仍可启动，真实连接在首次请求时建立。

**签发 CA 配置**：`pki-api` 启动时读取 `PKI_CA_CERT` 与 `PKI_CA_KEY`，校验 CA 证书、私钥匹配关系后加载（`PKI_CA_CHAIN` 可选）；未配置或校验失败时服务仍可启动，模板查询正常，签发接口返回 `503`。

#### 模板查询与入参预览

模板来自与管理端共用的 SQLite `certificate_template` 表（`DATABASE_URL` 指向的 `pki.db`，首次访问自动建表）。`GET /api/v1/templates/{name}` 返回模板固定值与 `required_inputs`：

```json
{
  "name": "server",
  "fixed_dn": "O=Demo,C=CN",
  "variable_dn": ["CN"],
  "validity_days": 90,
  "variable_validity": true,
  "key_usage": ["DigitalSignature", "KeyEncipherment"],
  "eku": ["ServerAuth"],
  "san_dns": ["fixed.example.com"],
  "variable_san": true,
  "custom_oids": [{ "oid": "1.2.3.4.5", "value": "", "critical": false, "variable": true }],
  "required_inputs": {
    "dn_values": ["CN"],
    "validity_days": true,
    "san_dns": true,
    "custom_oid_values": ["1.2.3.4.5"]
  }
}
```

`POST /api/v1/templates/{name}/preview` 接收 `inputs`（字段同下方模板签发），返回合并后的 `subject_dn`、`validity_days`、`key_usage`、`eku`、`san_dns`、`san_ips`、`custom_extensions`，便于客户端先用该 `subject_dn` 构造 CSR。

#### CSR 签发（手动参数）

```powershell
curl -X POST http://127.0.0.1:8083/api/v1/certificates/issue ^
  -H "Content-Type: application/json" ^
  -d '{"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----...","validity_days":365,"key_usage":["DigitalSignature","KeyEncipherment"],"eku":["ServerAuth"],"san_dns":["api.example.com"],"san_ips":["127.0.0.1"]}'
```

- `validity_days` 省略时默认 `365`（须 > 0）。
- `key_usage` 省略时默认 `DigitalSignature`、`KeyEncipherment`；`eku` 省略时默认 `ServerAuth`；传空数组表示不写入对应扩展。
- `san_dns` / `san_ips` 省略时为空；非法 IP 返回 400。

#### 按模板签发

在签发请求体中填写 `template` 与 `inputs`（不再传手动扩展字段，否则返回 400）：

```json
{
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----...",
  "template": "server",
  "inputs": {
    "dn_values": ["leaf.example.com"],
    "validity_days": 30,
    "san_dns": ["alt.example.com"],
    "custom_oid_values": ["hello"]
  }
}
```

- `inputs.dn_values` 按模板 `variable_dn` 顺序提供；`validity_days` 仅在 `variable_validity=true` 时使用；`san_dns` 仅在 `variable_san=true` 时合并到模板固定 SAN；`custom_oid_values` 按模板中 `variable=true` 的自定义 OID 顺序提供。
- 模板应用后得到的 `subject_dn` 必须与 CSR 主体 DN 一致（按 DN 属性集合比较，忽略属性顺序、ASN.1 字符串编码类型与空白差异），不一致返回 400；可用 preview 接口先确认期望 DN。
- 模板不存在返回 404；模板入参缺失/非法（如 DN 注入字符、变量个数不符）返回 400。

签发成功响应（两种模式相同）：

```json
{
  "serial": "...",
  "subject_dn": "CN=leaf.example.com,O=Demo,C=CN",
  "issuer_dn": "CN=API CA,O=Demo,C=CN",
  "not_before_unix": 1765800000,
  "not_after_unix": 1768388700,
  "certificate_pem": "-----BEGIN CERTIFICATE-----...",
  "chain_pem": ["-----BEGIN CERTIFICATE-----..."]
}
```

示例：

```powershell
curl http://127.0.0.1:8083/health
```

### 管理后台（GPUI）

```powershell
cargo run -p pki-admin
```

基于 gpui-kit（GPUI + gpui-component）的原生 GPU 界面，提供 6 个页签：
概览、证书链、签发证书、模板、CA 管理、设置。本地完成 CA 管理（RSA/EC）、签发模板（多模板、ASN.1 结构预览）、
按模板签发、导出 P12（口令外部输入）。

### CA 层级与证书链

- 支持层级：`Root → Policy → Issuing → Intermediate → Leaf`，以及
  `Root → Policy → Issuing → Leaf`、`Root → Issuing → Intermediate → Leaf`、`Root → Issuing → Leaf`
- 根 CA 只能创建一次：顶部“＋ 新建根 CA”负责创建根；CA 管理页负责创建/管理下级 CA
  （Policy CA / Issuing CA / Intermediate CA），并校验父 CA 的 `pathLenConstraint`
- CA 在线/离线状态可手动切换（Root 默认离线，下级默认在线）；离线 CA 不能签发叶子证书或子 CA。
  根 CA 创建后默认为离线，签发下级 CA 前需先在 CA 列表中将其设为在线；在线/离线为手动业务状态，不进行 OCSP/CRL 实时查询
- 左侧工作区只展示根证书 CA 清单；点击根 CA 进入“证书链”树形视图，节点显示 `[在线]` / `[离线]`
- 选中文凭后可导出证书链：从链上第一个在线 CA（业务根）开始，离线链头跳过、离线层级不可勾选；
  支持勾选导出层级，PEM 写入 `export/chain-<目标序列号>.pem`（`export/` 已忽略）
- 证书详情展示完整信息：版本、DN、序列号、KeyUsage、EKU、SAN、SKI、AKI、
  OCSP/CA Issuers、CRL、自定义 OID 与其他扩展、完整签名值；空值或“（无）”字段隐藏
- 界面响应式：窗口最大化/恢复、隐藏/显示详情时，侧栏（窗口宽度 13%）、详情栏（18%）、
  中间页面及主要预览/输入组件宽度与高度同步联动

> 架构说明：管理端**不调用 `pki-api`**，模板等数据通过设置页直连 SQLite / PostgreSQL / MySQL
> （密码存系统密钥环），使用本 crate 内置的 `state` / `db` / `config` 模块。私钥与 CA 只存在于内存，**程序退出即丢失**；
> 唯一持久化方式是导出 P12（CA 加密入库为后续计划）。

## 测试与质量门禁

```powershell
cargo fmt --all -- --check                          # 格式检查
cargo clippy --workspace --all-targets -- -W clippy::too_many_lines -W clippy::cognitive_complexity -D warnings  # 静态检查（警告即失败）
cargo test --workspace                              # 单元测试
cargo build --workspace --all-targets               # 构建
```

上述四步与 CI（`.github/workflows/ci.yml`）完全一致，提交前建议本地跑一遍。测试覆盖（共 **61** 项）：

- pki-core（40 项）：RFC 5869 / RFC 4231 / PBKDF2 标准向量、AES-GCM 往返与篡改检测、
  RSA/EC 密钥、自签/CSR/签发往返、**叶子 AKI == CA.SKI**、**`openssl verify` 链验证**、
  CSR 篡改被拒、DN 注入被拒、模板 ASN.1 文本往返、P12 **可被 OpenSSL 读取**、
  证书扩展元数据解析（KU/EKU/SAN/SKI/AKI/签名值）、按 CA 证书签发与密钥匹配、
  CSR 主体 DN 归一化比对（忽略顺序/编码类型）、KU/EKU 名称解析
- pki-admin（11 项）：多 CA 层级与 `pathLenConstraint`、多级链 `openssl verify`、离线 CA 禁止签发、
  外部 CSR 不绑定当前叶子私钥、P12 导出拒绝缺少私钥的证书、schema 迁移（2 项）、数据库配置/URL 校验（2 项）
- pki-api（10 项）：`/health` 正常、`/api/v1/db/health` 失败路径（响应体不含 `error`）、模板列表/详情与 `required_inputs`、
  模板入参预览、手动 CSR 签发（显式扩展 / 默认值）、模板签发（扩展与自定义 OID）、DN 不一致 / 无效 CSR / 未知模板 / 未配置 CA 等错误路径

## 优雅停机

`pki-api` 监听 `Ctrl+C`（Windows / Unix）与 `SIGTERM`（Unix），收到信号后停止接受新请求并等待在途请求完成，随后进程退出。

## 调试（VS Code + CodeLLDB）

本地 `.vscode/launch.json`（`.vscode/` 不入库）可用于调试：

- `调试 pki-api`

GPUI 管理端用 `cargo run -p pki-admin` 启动。

## 后续计划

- [x] `pki-core`：基于 OpenSSL 实现密钥、自签 CA、子 CA 签发（pathLen）、CSR（含验签）、签发、自定义 OID、P12、签发模板（证书元数据仍由 `x509-parser` 解析）
- [x] `pki-admin`：多 CA 层级、在线/离线状态、证书链与分层导出、完整证书详情、响应式布局、SQLite/PostgreSQL/MySQL 设置
- [x] `pki-api`：CSR 签发接口（手动扩展 / 按模板入参）、模板列表 / 详情 / 入参预览
- [ ] `pki-api`：证书查询 / 吊销与认证鉴权
- [ ] `pki-admin`：CA / 证书持久化（私钥 AES-256-GCM 加密入库）
- [ ] 模板扩展（SAN IP、Policy OID）、AIA/OCSP/CRL 互操作测试与认证鉴权

## 许可证

本项目采用 **MIT OR Apache-2.0** 双许可，可任选其一使用：

- [LICENSE-MIT](LICENSE-MIT)
- [LICENSE-APACHE](LICENSE-APACHE)
