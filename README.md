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
├── .gitignore
├── README.md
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

- **Rust** 1.100+（rustup 管理）
- VS Code 插件：`rust-analyzer`、`CodeLLDB`、`Even Better TOML`、`Error Lens`

## 配置（敏感信息）

数据库等敏感配置通过本地 `.env` 文件提供，**该文件已被 `.gitignore` 忽略，不会提交到 Git / GitHub**：

```powershell
Copy-Item .env.example .env   # 首次使用：复制模板后填入真实值
```

- `.env`：本地真实配置（含账号密码），**切勿提交**。
- `.env.example`：可提交的模板，只放占位值（`CHANGE_ME`）。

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
```

已提供的占位接口：

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/health` | 健康检查，返回服务状态 JSON |
| GET | `/api/v1/status` | 系统状态 JSON |
| GET | `/api/v1/db/health` | 数据库连通性检查（`SELECT 1`），成功 `200` / 失败 `503` |

示例：

```powershell
curl http://127.0.0.1:8083/health
```

### 管理后台（pki-admin）

```powershell
cargo run -p pki-admin
```

打开一个原生桌面窗口，界面包含「REST API 服务地址」输入框、「测试连接」按钮以及证书 / 密钥 / 系统设置等占位菜单。

## 测试

```powershell
cargo test
```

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
