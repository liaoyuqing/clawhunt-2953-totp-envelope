# 会员空间平台 IAM · TOTP 绑定与信封加密存储

工单 #2953（S2-IAM-006）。本仓库实现会员空间平台的 TOTP 二次验证绑定、登录校验、关闭流程，
以及 TOTP 密钥的信封加密存储；同时提供 PostgreSQL 迁移、自动化验收测试和运维文档。

## 1. 能力范围

- `POST /api/iam/me/totp/setup`：生成 160 位 Base32 密钥，返回 otpauth URI 与二维码 PNG（base64），
  信封加密后的 pending 记录写入 Redis `totp:pending:{user_id}`，过期时间 600 秒。
  明文密钥只存在于进程内，不写入 Redis。
- `POST /api/iam/me/totp/confirm`：校验待绑定密钥上的 6 位动态码，生成数据密钥（DEK），
  用 AES-256-GCM 加密 TOTP 密钥，再用 KMS 主密钥（KEK）包装 DEK，写入 `user_totp`；
  同时置 `users.totp_enabled = true`，并调用恢复码生成边界。
- `DELETE /api/iam/me/totp`：同时校验当前 TOTP 码和登录密码；策略角色（默认 `sys_admin`、
  `executive`、`ops_supervisor`）一律返回 403。
- 登录：已绑定 TOTP 的账号必须提交 `totp_code`；策略角色未绑定时只签发 `totp_setup` 作用域的令牌，
  该令牌只能访问 setup/confirm，其余接口返回 403 `totp_setup_required`。
- Alembic 迁移：`organizations`、`users`、`user_totp` 三张业务表，统一 `id`(UUID)、`org_id`、
  `site_id`、`created_at`、`created_by`、`updated_at`、`deleted_at` 七列，软删除 + 部分唯一索引。

## 2. 技术栈与目录

Python 3.11+、FastAPI、SQLAlchemy 2、Alembic、PostgreSQL 16、Redis、pyotp（SHA-1/6 位/30 秒）、
cryptography、qrcode（仅本地栅格化、不联网）、PyJWT。运行时不依赖任何境外 SaaS SDK。

```text
app/
  config.py            环境变量配置（pydantic-settings）
  errors.py            统一错误码与 HTTP 状态
  db.py                引擎与会话
  models.py            SQLAlchemy 模型与部分唯一索引
  security.py          scrypt 口令散列、HS256 访问令牌
  redis_store.py       pending 密钥的 Redis 读写与键名
  dependencies.py      鉴权上下文、作用域校验、KMS 注入
  schemas.py           请求/响应模型
  crypto/kms.py        KMS 边界与本地桩
  crypto/envelope.py   信封加密与解密
  services/totp.py     TOTP 生成、otpauth URI、二维码、校验与重放保护
  services/recovery.py 恢复码生成边界（桩）
  api/auth.py          登录与当前用户
  api/totp.py          setup / confirm / disable
  main.py              FastAPI 应用与错误处理
  cli.py               建机构、建账号的运维命令
alembic/versions/20261208_0001_create_iam_totp.py
tests/                 113 条自动化测试（36 条离线单元 + 77 条端到端）
docs/evidence/         实跑证据
```

## 3. 安全设计

1. **口令**：标准库 `hashlib.scrypt`（N=16384、r=8、p=1、dklen=32，每账号 16 字节随机盐），
   校验使用 `hmac.compare_digest`。数据库只存散列。
2. **待绑定密钥**：以信封加密记录写入 Redis，只保存 600 秒，confirm 成功后删除；
   Redis 值不含 Base32 明文，明文只存在于进程内。响应体不额外返回裸密钥；
   setup 的二维码 PNG 是同一 otpauth URI 的栅格化形式，不是第二份独立明文。pending 与生产记录使用不同 KEK 域：pending 密钥由 HKDF-SHA256 从主 KEK 派生，info=`member-space/totp-pending/v1`，key_version 为 `local-kek-v1-pending`，生产域不能直接解 pending 密文，反之亦然；主 KEK 仍是根。
   setup 在写 pending 后若构造响应失败，会删除该 pending 键并返回 500 `internal_error`；confirm 的数据库 commit 失败同样删除 pending 键，均不留下可继续的半状态。
3. **信封加密**：每条 `user_totp` 使用独立的 256 位 DEK；`secret_ciphertext` 为 AES-256-GCM 密文，
   AAD 绑定 `user_totp:{user_id}:{key_version}`；`data_key_ciphertext` 为 KEK 包装后的 DEK，
   `key_version` 单独成列，支持后续轮换时按版本解旧数据。
4. **重放保护**：登录、confirm、disable 三处都按 RFC 6238 的步进值校验，
   只拒绝步进小于 `last_used_step` 的旧码；同一步进（同一 30 秒窗口）允许重复提交，
   兼容 ±1 窗口与时钟偏差；成功后写入或推进 `last_used_step`，跨窗口旧码仍拒绝。
5. **错误契约**：所有可预期失败返回 `{"code": "...", "message": "..."}`；不回显提交的密码或动态码。
6. **密钥来源**：数据库、Redis、JWT、KMS 主密钥全部来自环境变量，仓库内没有任何真实凭据。

## 4. 接口契约

### 4.1 登录

`POST /api/iam/auth/login`

```json
{"org_code": "acme", "login_name": "member.one", "password": "...", "totp_code": "123456"}
```

- 普通账号未绑定：返回 `scope=session`、`totp_setup_required=false`。
- 策略角色未绑定：返回 `scope=totp_setup`、`totp_setup_required=true`。
- 已绑定但未提交 `totp_code`：401 `totp_required`；码错误：401 `invalid_totp_code`；
  提交步进早于已用步进：401 `totp_code_reused`；口令错误：401 `invalid_credentials`。认证类 401 只用于登录与密码错误；绑定/校验流程错误统一 400。

### 4.2 发起绑定

`POST /api/iam/me/totp/setup`（Bearer；session 或 totp_setup 作用域）

```json
{
  "otpauth_uri": "otpauth://totp/acme:member.one?secret=...&issuer=...",
  "qr_png_base64": "iVBORw0KGgo...",
  "issuer": "会员空间平台",
  "expires_in": 600
}
```

已启用时返回 409 `totp_already_enabled`。otpauth label 固定为 `{org_code}:{login_name}`，
issuer 单独作为查询参数。

### 4.3 确认绑定

`POST /api/iam/me/totp/confirm`

```json
{"code": "123456"}
```

成功返回 `totp_enabled`、`confirmed_at`、`key_version`、`last_used_step` 和恢复码元信息。
待绑定密钥不存在或已过期：400 `totp_setup_expired`；码错误：400 `invalid_totp_code`；
提交步进早于已用步进：400 `totp_code_reused`；已有活跃绑定：409 `totp_already_enabled`。

### 4.4 关闭 TOTP

`DELETE /api/iam/me/totp`（必须是 session 作用域）

默认只接受 JSON body；请求头通道默认关闭，只有设置
`APP_TOTP_ALLOW_HEADER_CREDENTIALS=true` 时才读取下列请求头：

```json
{"code": "123456", "password": "..."}
```

```
X-TOTP-Code: 123456
X-Password: <login password>
```

- 需求只要求“同时提交当前 TOTP 码与登录密码”，未限定传输位置；部分代理会丢弃
  DELETE body，因此提供大小写不敏感的 header 备用通道，但默认关闭。开启后 body
  优先，字段缺失时取 header；字段在两边同时出现且值相同则取 body。
- 只有部署在可信代理之后、且代理不记录请求头时才应开启；请求头可能进入代理或
  网关的访问日志，默认关闭可避免口令与动态码被旁路记录。
- 同一字段在 body 与 header 同时出现且值不同：400 `invalid_credentials`；两边都没有：422 `validation_error`。
- 策略角色：403 `totp_required_role`（先于任何凭据校验）。
- 未启用：409 `totp_not_enabled`；口令错误：401 `invalid_password`；码错误：400 `invalid_totp_code`；
  提交步进早于已用步进：400 `totp_code_reused`。
- 成功：软删除 `user_totp`、保留两段密文供审计、`users.totp_enabled=false`，返回 `disabled_at`。
  关闭保留密文而非物理清除；软删除行不参与校验。按合规要求清理时执行
  `python -m app.cli purge-disabled-totp --older-than-days 30`，物理删除 `deleted_at` 早于阈值的行。

### 4.5 其他

- `GET /api/iam/me`：当前账号、角色、`totp_enabled`、`totp_setup_required`。
- `GET /healthz`：数据库与 Redis 连通性。

## 5. 配置

所有配置来自环境变量，完整清单见 `.env.example`。关键项：

| 变量 | 必填 | 说明 |
| --- | --- | --- |
| `DATABASE_URL` | 是 | `postgresql+psycopg://...` |
| `REDIS_URL` | 是 | `redis://...`，建议独立库 |
| `JWT_SECRET` | 是 | 至少 32 字符 |
| `APP_KMS_MASTER_KEY_B64` | 是 | 32 字节高熵 KEK 的 base64；本地桩拒绝全零、单字节重复或不同字节少于 16 种的值 |
| `APP_KMS_BACKEND` | 是 | 本仓库提供 `local-stub` |
| `APP_KMS_KEY_VERSION` | 是 | 写入 `user_totp.key_version` |
| `APP_TOTP_REQUIRED_ROLES` | 是 | 逗号分隔，默认三个策略角色 |
| `APP_TOTP_PENDING_TTL_SECONDS` | 否 | 默认 600 |
| `APP_TOTP_VERIFY_WINDOW` | 否 | 0 或 1，默认 1（前后各一步） |
| `APP_TOTP_ALLOW_HEADER_CREDENTIALS` | 否 | 默认 false；开启后才读取 `X-TOTP-Code`/`X-Password` |
| `APP_RECOVERY_CODE_COUNT` | 否 | 默认 10，传给恢复码边界 |

生成两个随机值：

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"
```

KEK 不合法时启动直接报配置错误，错误消息带上述生成命令。

## 6. 本地运行

核心逻辑可离线自证（无需 Docker、PostgreSQL 或 Redis）：

```bash
pwsh ./scripts/verify-unit.ps1       # Windows PowerShell 可直接 & ./scripts/verify-unit.ps1
bash scripts/verify-unit.sh          # Linux / macOS
```

期望输出 `36 passed`。该子集覆盖 KEK 校验、信封 seal/open 与 AAD、pending/生产域隔离、
TOTP 步进与 ±1 窗口、错误码映射和配置解析。全量 `113` 项另需 PostgreSQL 16/Redis，
由下一节的一键脚本执行；首次拉镜像需要联网，镜像缓存后测试阶段不再访问网络。

### 6.1 一键复现（推荐）

安装 Docker 后，在仓库根目录执行（Windows 用 PowerShell 7 或 Windows PowerShell）：

```bash
pwsh ./scripts/verify.ps1          # Windows
bash scripts/verify.sh             # Linux / macOS
```

脚本会启动 `compose.test.yaml` 中的 PostgreSQL 16 与 Redis（容器名 `iam-totp-pg`、
`iam-totp-redis`，默认端口 5433/6379），等待健康检查，设置两个测试环境变量，
执行 `python -m pytest -q`，最后 `docker compose down -v` 并透传退出码。镜像首次
拉取需要联网，缓存后测试阶段不再访问网络。若默认端口被占用，可设置
`POSTGRES_PORT`/`REDIS_PORT` 改用其他端口（脚本会同步测试 URL）。

不采用 SQLite 替身：迁移使用 PostgreSQL 专有的 UUID、JSONB 与部分唯一索引，
替身会掩盖真实行为，因此复现依赖随仓库自带容器编排提供。

### 6.2 手工运行

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt

# 可选：只启动 PostgreSQL 16 与 Redis
# 先在 .env 中设置 POSTGRES_PASSWORD，再执行：
docker compose -f compose.yaml -f compose.test.yaml up -d postgres redis

cp .env.example .env
# 填写 .env 中所有空值，然后：
python -m alembic upgrade head
```

创建第一个机构和账号（口令通过环境变量传入，不进入命令行历史）：

```bash
export SEED_PASSWORD="a-long-initial-password"   # PowerShell: $env:SEED_PASSWORD="..."
python -m app.cli create-org --code acme --name "Acme Member Space"
python -m app.cli create-user --org-code acme --login-name member.one \
  --display-name "Member One" --role member --password-env SEED_PASSWORD
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
curl http://127.0.0.1:8000/healthz

# 物理清理 30 天前关闭的 TOTP 行（按合规窗口执行）
python -m app.cli purge-disabled-totp --older-than-days 30
```

## 7. 测试

测试会重建目标库的 `public` schema，必须使用独立测试库，不能指向生产库。
`scripts/verify.ps1` / `scripts/verify.sh` 是推荐入口；手工执行时先准备
PostgreSQL 16 与 Redis，再：

```bash
export TEST_DATABASE_URL="postgresql+psycopg://$PGUSER:$PGPASSWORD@127.0.0.1:5432/iam_totp_test"
export TEST_REDIS_URL="redis://127.0.0.1:6379/5"
python -m pytest -v
```

当前结果：`113 passed`（36 条离线单元 + 77 条端到端）。证据见
`docs/evidence/pytest-run.txt`、`docs/evidence/pytest-junit.xml` 与 `docs/evidence/unit-run.txt`。
四条验收标准的对应测试：

| 验收 | 测试 |
| --- | --- |
| AC1 setup URI 的 pyotp 码可 confirm | `tests/test_acceptance.py::test_ac1_pyotp_code_from_returned_uri_confirms_binding` |
| AC2 表中无明文密钥 | `tests/test_acceptance.py::test_ac2_no_plaintext_secret_in_user_totp` |
| AC3 sys_admin 关闭 403 | `tests/test_acceptance.py::test_ac3_policy_role_disable_is_forbidden` |
| AC4 pending 过期 400 | `tests/test_acceptance.py::test_ac4_expired_pending_secret_returns_400` |

安全回归：

- `tests/test_acceptance.py::test_pending_secret_is_encrypted_in_redis`；`test_pending_key_uses_separate_domain`
- `tests/test_acceptance.py::test_tampered_pending_ciphertext_is_rejected`；`test_setup_confirm_roundtrip_uses_production_domain`
- `tests/test_flow.py::test_recovery_code_failure_does_not_break_binding`
- `tests/test_flow.py::test_login_after_disable_is_single_factor`
- `tests/test_flow.py::test_disable_with_inactive_envelope_returns_not_enabled`
- `tests/test_flow.py::test_disable_retains_ciphertext_for_audit`
- `tests/test_flow.py::test_disable_with_headers_only_succeeds`
- `tests/test_flow.py::test_disable_conflicting_body_and_header_is_rejected`
- `tests/test_flow.py::test_headers_are_ignored_when_switch_is_off`
- `tests/test_flow.py::test_setup_response_disables_caching`
- `tests/test_flow.py::test_setup_failure_cleans_pending_key`；原子提交：`test_confirm_step_and_row_commit_atomically`、`test_confirm_commit_failure_clears_pending`；QR 离线：`tests/unit/test_qr_offline.py::test_qr_png_is_rendered_without_network`
- `tests/unit/test_password_hash.py`：scrypt 加盐、正确/错误口令、`password_hash` 非明文
- `tests/test_cli_purge.py::test_purge_disabled_totp_only_removes_rows_older_than_cutoff`
- `tests/test_flow.py::test_confirm_rejects_older_step_for_active_row`
- `tests/test_flow.py::test_disable_second_close_same_step_is_not_enabled`
- `tests/test_flow.py::test_confirm_calls_recovery_stub_once`；同窗口/旧步进：`test_same_step_code_is_accepted`、`test_disable_rejects_older_step`
- `tests/test_crypto.py::test_local_kms_rejects_low_entropy_or_short_kek`；pending 域隔离：`test_pending_domain_is_separate_from_stored_rows`
- `tests/test_crypto.py::test_settings_rejects_low_entropy_master_key`

## 8. KMS 对接点

服务只依赖 `app/crypto/kms.py` 中的 `KmsClient` 协议：

- `generate_data_key() -> DataKey`：返回明文 DEK、包装后的 DEK 和 `key_version`；
- `unwrap_data_key(wrapped, key_version) -> bytes`：按版本解包 DEK。

`LocalKmsStub` 仅在 `APP_KMS_BACKEND=local-stub` 时由 `build_kms()` 启用；它用
`APP_KMS_MASTER_KEY_B64` 作为 KEK、AES-256-GCM 包装 DEK，只用于开发和本工单交付。`build_kms()` 用主 KEK 域写 `user_totp`；`build_pending_kms()` 用 HKDF-SHA256（info=`member-space/totp-pending/v1`）派生独立 pending KEK，key_version 加 `-pending` 后缀，两个域的密文不能互相解出。
KEK 必须解码为恰好 32 字节且至少含 16 种不同字节值；全零、单字节重复和明显低熵值在构造时
即被拒绝，不会静默回退。接入云 KMS 后该环境变量不再使用。接入云 KMS 时：

1. 新增一个实现 `KmsClient` 的适配器，`generate_data_key` 调用云 KMS 的 GenerateDataKey，
   把返回的明文 DEK 与密文 DEK 填入 `DataKey`；
2. `unwrap_data_key` 调用云 KMS 的 Decrypt，按 `key_version` 选择对应主密钥；
3. 在 `build_kms()` 中按 `APP_KMS_BACKEND` 返回新适配器，保持 `key_version` 原样写入数据库；
4. 轮换时只新增版本，不覆盖旧版本，旧行仍可按 `key_version` 解密。

业务代码通过 `seal_secret` / `open_secret`（`app/crypto/envelope.py`）使用该协议，不直接接触云 SDK。

## 9. 恢复码对接点

`app/services/recovery.py::issue_recovery_codes` 是恢复码模块的调用边界。当前实现只返回
`count`、`backend`、`persisted=false` 元信息，不生成、不记录、不返回任何恢复码。
接入真实恢复码模块时，在同一函数内生成一次性码、只存散列、仅在 confirm 响应中返回一次。
confirm 已先提交 TOTP 绑定，再调用本边界；边界抛异常时只记录 warning，绑定保持成功，
响应返回 `issued=0`、`persisted=false`。

## 10. 已知边界

- `LocalKmsStub` 是本地桩，KEK 来自环境变量、密文在库，生产必须替换为云 KMS 或 HSM；
  本地桩只接受 32 字节高熵 KEK，替换云 KMS 后 `APP_KMS_MASTER_KEY_B64` 不再使用。
- pending 记录已信封加密（AAD `totp-pending:{user_id}:{key_version}`），Redis 中没有 Base32 明文；
  攻破 Redis 仍需 KMS KEK 才能解密。pending 使用独立派生的 KEK 域，不能与生产行互相解开。
- Python 无法确定性清零字符串内存；本实现仅在用完后 `del` 引用、不写日志、不落库，
  生产建议进程隔离/最小权限，并保持日志脱敏。
- 恢复码生成是边界桩，真实码表由同阶段其他工单提供；桩异常不影响已提交的绑定结果。
- 登录限流、审计日志落库、邮件通知不在本工单范围。
- 依赖服务器与客户端时钟同步；`APP_TOTP_VERIFY_WINDOW=1` 允许前后各 30 秒偏差。
- header 凭据通道默认关闭；开启后请求头可能进入代理日志，只应在可信代理且不记录
  请求头的部署中启用。
- 关闭流程需要同时持有登录密码与当前动态码；策略角色不因任何凭据而放行。
- 登录、confirm、disable 共享旧步进拒绝：只拒步进小于已用值的码，同一窗口同一步进可重复提交。
- 关闭后保留 `secret_ciphertext`/`data_key_ciphertext` 与 `key_version`，仅以 `deleted_at` 标记失效；
  登录只读取 active 行，关闭为校验旧步进读取最新一行（含软删）并在验码后判启用状态，
  空载荷在信封层被拒绝（`inactive seal`）。保留的密文需按合规窗口用
  `purge-disabled-totp --older-than-days N` 物理清理。
