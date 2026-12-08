# 证据索引

本目录保存工单 #2953 的实跑证据。所有命令均在仓库根目录执行。

| 文件 | 内容 |
| --- | --- |
| `pytest-run.txt` | `python -m pytest -v` 的完整输出，113 passed |
| `pytest-junit.xml` | 同一轮测试的 JUnit XML，供 CI/复核工具读取 |
| `unit-run.txt` | 离线单元子集的完整输出，36 passed |
| `alembic-current.txt` | 测试库迁移版本，应为 `20261208_0001 (head)` |
| `schema.txt` | 三张业务表的列、默认值、索引定义 |
| `verify-run.txt` | `python scripts/verify.py` 的一次性容器化 E2E 输出，113 passed |
| `repo-check.txt` | 文件清单、依赖版本、凭据模式扫描结果 |

## 验收对照

| 验收 | 自动化测试 |
| --- | --- |
| AC1：用 setup 返回 URI 生成的 pyotp 码完成 confirm | `tests/test_acceptance.py::test_ac1_pyotp_code_from_returned_uri_confirms_binding` |
| AC2：`user_totp` 查不到明文密钥 | `tests/test_acceptance.py::test_ac2_no_plaintext_secret_in_user_totp` |
| AC3：策略角色关闭接口返回 403 | `tests/test_acceptance.py::test_ac3_policy_role_disable_is_forbidden`（三个角色参数） |
| AC4：pending 过期后 confirm 返回 400 且 code=totp_setup_expired | `tests/test_acceptance.py::test_ac4_expired_pending_secret_returns_400` |

测试会清空并重建 `TEST_DATABASE_URL` 指向库的 `public` schema，必须使用独立测试库。