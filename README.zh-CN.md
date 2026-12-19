# omni-model-sign

[English README](README.md) · **中文说明**

**一句话定位：** 给本地 AI 模型文件做“来源签名”的小工具——在你加载 `.gguf`（或任何文件）之前，确认磁盘上的这一份，正是你信任的人签名过的那一份。

## 它解决什么问题

本地模型就是文件。文件会被替换、截断、从镜像站重新下载、改名。哈希只能证明“内容没变”，前提是你已经信任那个哈希；**签名**把这份完整性锚定到一把随你的应用一起分发的公钥上。

`omni-model-sign` 提供三件小事：

1. **签名**模型文件（离线私钥）→ 生成 `<file>.sig`；
2. **验证**模型文件（公钥）→ 返回 `signature_verified` / `signature_failed` / `unverified`；
3. **生成** P-256 密钥对。

它不会把模型读进内存（流式 SHA-256），不联网，对文件/格式问题返回结构化的结论而不是抛异常。

## 当前状态（请先读）

- **Preview `0.1.x`**（本包版本 `0.1.0`）：早期 API，从 [Omni](https://github.com/jiangyilun666/omni) 中提取。
- **不是正式版，不是标准，也没有做过第三方安全审计。**
- 零运行时依赖，TypeScript 源码，Apache-2.0；在 Node ≥ 22.18 / 24 上利用内置类型剥离直接运行，无需构建、打包器或 `node_modules`。
- 实际运行 `node --test`：**4 个测试用例全部通过（0 失败）**（其中 CLI 端到端用例占大部分耗时）。

## 术语表（专业词汇注释）

| 术语 | 白话解释 | 在本项目里的精确含义 |
| --- | --- | --- |
| 来源签名（provenance signature） | “我认得这份文件”的签字 | 对文件内容的 SHA-256 摘要签名，证明某个私钥持有者认可这一份摘要。它**不证明模型安全、不证明训练来源、不证明时间**。 |
| ECDSA P-256 | 一种常用的椭圆曲线签名算法 | 密钥短、WebCrypto/OpenSSL 都支持；本包用 Node 的 `node:crypto` 生成密钥并签名。 |
| ES256 / `ECDSA-P256-SHA256` | “ECDSA + P-256 + SHA-256”这套组合的名字 | 信封里的 `algorithm` 字段固定写 `"ECDSA-P256-SHA256"`（与 JOSE 的 `ES256` 对应同一曲线与摘要组合）；签名为 IEEE-P1363 原始 `r||s` 的 base64，**不是 DER**。 |
| SHA-256 | 给内容算一个 256 位“指纹” | 签名只覆盖 `<file>.sig` 里 `payload` 字段的 SHA-256 十六进制值；文件摘要以流式方式计算。 |
| 域分离（domain separation） | 给签名内容加专属前缀，防止串用 | 被签名的不是裸摘要，而是 UTF-8 字符串 `omni-model-v1:<64 位小写 sha256 十六进制>`。换协议/换版本就换前缀，同一把钥匙的签名不能跨用途复用。 |
| 公钥固定（pinning） | 应用只认自己内置的那把公钥 | 验证方应使用随应用/发布方分发并固定下来的公钥。**不要**把签名文件里自带的公钥当成信任来源——否则任何人都能自签自验。 |
| 自签名不等于可信 | “能验过”只说明数学上匹配 | 任何人都能生成密钥对给任意文件签名。`verifyFile` 返回 `signature_verified` 只表示该文件与**你传入的那把公钥**匹配；这把公钥属于谁，是你的策略问题。 |
| 分离签名信封（detached signature） | 签名单独存一个文件，原文件不动 | 签名为 `<file>.sig` 的 JSON 信封：`algorithm`、`payload`、`signature`、`file`、`sizeBytes`。`file` 只是提示信息；`sizeBytes` 在 `verifyFile` 中会被核对。 |

## 示例说明

需要 Node 24（或 ≥ 22.18）直接运行 TypeScript 源码。

### 1. 命令行：生成密钥 → 签名 → 验证

```bash
# 1. 生成签名密钥对（私钥请离线保存；只分发公钥）
node src/cli.ts keygen --private model-signing-key.pem --public model-public-key.pem

# 2. 签名模型文件 → model.gguf.sig
node src/cli.ts sign model.gguf --key model-signing-key.pem

# 3. 验证（退出码：0 = verified，1 = failed，2 = 用法/IO 错误）
node src/cli.ts verify model.gguf --key model-public-key.pem
node src/cli.ts verify model.gguf --key model-public-key.pem --json
```

补充：`keygen` 默认拒绝覆盖已存在的密钥文件，除非显式传 `--force`；`sign` 可用 `--out <path>` 指定签名输出路径；`verify` 可用 `--sig <path>` 指定签名文件。

### 2. 在代码里使用

```ts
import { generateKeyPair, signFile, verifyFile } from 'omni-model-sign';

const keys = generateKeyPair(); // { privateKeyPem, publicKeyPem }
const { envelope, outPath } = await signFile('models/qwen.gguf', keys.privateKeyPem);
// outPath === 'models/qwen.gguf.sig'

const result = await verifyFile('models/qwen.gguf', keys.publicKeyPem);
// { ok: true, state: 'signature_verified', sha256, sizeBytes, signatureFile: true, ... }
```

`verifyFile` 对文件/格式问题不抛异常，而是给出结构化状态：

| 情形 | `state` | `reason` |
| --- | --- | --- |
| 文件内容、签名、声明的 `sizeBytes` 全部匹配 | `signature_verified` | — |
| 文件旁没有 `.sig` | `unverified` | `missing-signature` |
| 文件内容被改（摘要与 `payload` 不符） | `signature_failed` | `bad-payload` |
| 签名验不过 / 用了错误的公钥 | `signature_failed` | `bad-signature` |
| 声明的 `sizeBytes` 与实际文件大小不符 | `signature_failed` | `size-mismatch` |
| `.sig` 格式错误 / 算法不符 | `signature_failed` | `bad-envelope` / `algorithm-mismatch` |
| 模型文件缺失/不可读，或公钥非法 | `ok: false`，附 `code` | — |

### 3. 典型场景（白话）

你从镜像站下载了 `qwen.gguf`，准备交给桌面应用加载。应用内置了发布方公钥：

- 旁边有正确的 `.sig` 且验证通过 → `signature_verified`，可以加载；
- 文件在下载中被替换或改名凑数 → 摘要对不上 → `signature_failed`（`bad-payload`）；
- 有人用自己的密钥重新签了一份 → 用应用内置的公钥验不过 → `bad-signature`；
- 根本没有任何签名 → `unverified`（**“没签名”不是“通过”**）。

## 诚实边界

- **签名有效 ≠ 模型安全。** 它只证明某个私钥持有者签过这份摘要；是否信任这把钥匙、这个签名者和这个模型的行为，是你的策略。
- **密钥管理由你负责。** CLI 在支持的平台上以 `0600` 权限写私钥，但离线保存、HSM、密钥轮换与吊销都不在本包范围内。
- **没有透明日志 / 时间戳。** 签名证明完整性与私钥持有，不证明“什么时候签的”。
- **不做模型格式/分词器检查。** 任何字节都能被签名。
- **元数据提醒：** `verifyFile` 会核对 `sizeBytes`（存在时）；`file` 字段只是提示，不要从中推导信任。
- **私钥一旦泄露，签名就失去意义**；`generateKeyPair` 与 CLI 的密钥生成使用 Node 加密实现，不涉及硬件保护。
- **Preview、未经审计。** 请以 `0.1.x` 的早期心态审查。安全报告见 [`SECURITY.md`](SECURITY.md)。名称“Omni”独立使用，与 The Omni Group 无关联。

## 与兄弟项目的关系

以下仓库真实存在，均在 `github.com/jiangyilun666/` 下：

- **[Omni](https://github.com/jiangyilun666/omni)** —— 本工具提取自那个自托管的桌面“数字员工”产品；其 Electron 主进程在信任/加载本地模型前验证同样的格式。
- **[omni-trust](https://github.com/jiangyilun666/omni-trust)** —— 策略、审批规则、审计、SSRF 与 AES-GCM 保险库内核。
- **[omni-connector-contract](https://github.com/jiangyilun666/omni-connector-contract)** —— 连接器协议、动作清单与审批指纹（TOCTOU）原语。
- **[omni-guard](https://github.com/jiangyilun666/omni-guard)** —— 面向已有工具调用栈的“信任守卫”补丁。
- **[omni-receipt](https://github.com/jiangyilun666/omni-receipt)** —— 行动回执（format v1，预览）：可离线验证的双签证明。
- **[omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo)** —— 端到端证据链演示（`agent-supply` + `omni-guard` + `omni-receipt`）。**它不涉及模型文件签名，也不直接依赖本包**；列在这里是为了说明同族项目的整体关系。

## 测试

```bash
node --test
```

本次实测（Node 24）：**4 个测试用例，4 通过 / 0 失败**。覆盖：密钥生成与摘要签名/验证；文件签名及 `verifyFile` 的每种状态/原因（正文篡改、签名篡改、错误公钥、错误大小、信封格式错误、算法错误、缺签名、缺模型、非法公钥）；纯函数 `verifyEnvelope`；CLI 端到端（keygen、拒绝覆盖、签名输出、verify 退出码与 `--json`、失败与用法错误路径）。

## 来源与许可

从 [Omni](https://github.com/jiangyilun666/omni) 提取（Apache-2.0），用于守护本地模型信任边界（见 Omni 的 `docs/MODEL-SIGNING.md` 与 `electron/model-trust.cjs`）。规范细节见 [`SPEC.md`](SPEC.md)。

Apache-2.0. Copyright 2026 Omni contributors.
