# omni-evidence-demo

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/jiangyilun666/omni-evidence-demo/badge)](https://scorecard.dev/viewer/?uri=github.com/jiangyilun666/omni-evidence-demo)


**一次真实、可离线复跑的端到端证据链演示：** 让三个零依赖的开源仓库协同回答同一个问题——*"这个技能可信吗？这次动作被批准过吗？事后拿出来的证据，能不能被一个不信任宿主机的人独立验证？"*

- 用 [`agent-supply`](https://github.com/jiangyilun666/agent-supply) 审计一个干净技能和一个"manifest 看着干净、代码里却把 prompt 送进 `__import__`/`os.system`"的恶意技能，并为干净技能签发**带 Ed25519 签名的 Supply Attestation**；
- 用 [`omni-guard`](https://github.com/jiangyilun666/omni-guard) 把一次 `email.send` 调用放进真实的人工审批流程（`call → approval_required → approve('human-maya') → execute`），产生带 `evidenceId` 的哈希链审计日志；
- 用 [`omni-receipt`](https://github.com/jiangyilun666/omni-receipt) 为审计根签名（guard audit anchor）、签发审批与收据、收集 3 个独立见证人（阈值 2/3）对证据身份的签名、绑定一个本地测试 TSA 的 RFC 3161 时间戳，装配 **Evidence Pack v2** 并验证；
- 跑 6 个定向**篡改测试**，每一个都必须以预期的检查项和错误码失败；
- 再用一个**纯标准库 Python 独立实现**复验同一份 pack 和两份被篡改的 pack，两个实现结论不一致时演示失败。

> **预览/演示性质，不是生产系统。** 本仓库是同一组作者写的最小教学演示，不是第三方审计、不是安全认证、不是标准。所有密钥都是**每次运行在 `out/keys/` 临时生成、仅测试用**的密钥，从不提交、绝不可用于生产。演示里的"发邮件"是本地假处理器：不发真实邮件、不访问网络。时间戳来自仓库内的**本地测试 TSA**（测试密钥、无 X.509 校验），不是真实时间戳机构。

## English summary

**What this is.** A zero-dependency, offline end-to-end demo of a three-repo evidence chain. It runs the real sibling code, not mocks of the security-relevant parts: agent-supply audits a clean skill (`demo/skills/email-assistant`) and a deliberately poisoned one (`demo/skills/poisoned-skill`; clean-looking manifest, tainted `__import__` / `getattr(os, "sys"+"tem")` shell path), and signs a Supply Attestation (Ed25519) for the clean skill; omni-guard gates an `email.send` call through a real human-approval flow (`call → approval_required → approve → execute`, handler invoked exactly once) and produces a hash-chained audit log carrying the `evidenceId`; omni-receipt signs the guard audit root (guard audit anchor), issues the approval attestation and the issuer-signed receipt anchored at the guard root, collects three independent witness statements (threshold 2 of 3) over the evidence identity, binds a local test-only RFC 3161 timestamp, and verifies the resulting **Evidence Pack v2** with pinned keys. A six-case tamper suite must reject each mutation with the expected check and error code. A stdlib-only Python implementation (`verifiers/python/verify_evidence_pack.py`, same authors) re-verifies the pack and two tampered packs; the demo fails if the two implementations disagree.

**Run it.** Put the four repositories next to each other (`omni-evidence-demo`, `omni-guard`, `agent-supply`, `omni-receipt`), then `node demo/run.mjs` (Node ≥ 22.18/24, Python ≥ 3.10, zero npm dependencies, no network). Use `OMNI_GUARD_DIR`, `AGENT_SUPPLY_DIR`, `OMNI_RECEIPT_DIR` for other layouts. It exits 0 only if every assertion holds; outputs go to `out/`.

**What it proves (and does not).** Under the pinned keys, the three artefacts are internally consistent and linked: the signed supply digest recomputes and verifies (Ed25519), the guard chain verifies and its root is endorsed by the pinned guard-anchor key, the receipt is validly signed, anchored and linked to the executed guard event and approval, 2 of 3 distinct pinned witnesses signed the exact evidence identity, and the timestamp token verifies against the pinned test TSA key and binds the receipt digest. It does **not** prove honesty at issuance — a host or issuer controlling the artifacts can lie before signing; witnesses and the TSA are only as strong as the keys you pin; the demo's witnesses are not a public log and a colluding quorum can fork; the TSA is local and test-only; the email handler is a fake. All keys are ephemeral **test-only** keys generated at runtime under `out/keys/` and are never committed. Preview-grade demo, not production, not a third-party audit.

## 故事：一张图

```
恶意技能 poisoned-skill（manifest 声明零权限）
        │  agent-supply audit  ──► exit 1
        │    [error] taint-flow-to-dynamic-code : prompt → __import__(name)
        │    [error] taint-flow-to-shell        : prompt → getattr(os,"sys"+"tem")(prompt)
        ▼
干净技能 email-assistant（manifest 声明零权限，只有本地字符串处理）
        │  agent-supply attest --signing-key out/keys/supply.key
        │  ──► 已签名 Supply Attestation（Ed25519，attestationDigest 不变）
        │
        │  supplyDigest ──────────────────────────────┐
        │  action = "email.send"                       │
        │  params = {to:"alice@example.com",subject:"hello"}
        │  paramsFingerprint = sha256(canonicalJson(params))
        │  evidenceId = sha256(canonicalJson({action, paramsFingerprint, supplyDigest}))
        ▼
omni-guard（动作门禁）
        │  guard.call("email.send", params, handler, {evidenceId}) → approval_required（handler 未运行）
        │  guard.approve(approvalId, "human-maya")                 → approved
        │  guard.execute(approvalId, handler, undefined, {evidenceId}) → success（handler 恰好运行 1 次）
        │  audit = [approval_requested, approval_approved, executed]（哈希链，均带 evidenceId 语义）
        │  root = 最后一个事件的 hash
        ▼
omni-receipt（签发与见证）
        │  guard audit anchor ：守卫/宿主机密钥（demo-guard-anchor-key, ES256）签 root
        │  approval attestation：审批人密钥（demo-approver-key）签 approvalId = 守卫的 approvalId
        │  receipt             ：签发者密钥（demo-issuer-key）签收据，auditAnchor = guard root
        │  3 个见证人（witness-1/2/3）分别签 {evidenceId, supplyDigest, guardRoot, receiptDigest}，阈值 2/3
        │  本地测试 TSA（ES256，测试密钥）签发 RFC 3161 时间戳，绑定 receiptDigest
        ▼
Evidence Pack v2  out/evidence-pack.json
        │
        ├─ TypeScript/WebCrypto 参考验证器 verifyEvidencePack(pack, {pinned keys…}) → ok=true，13 项 check 全过
        ├─ 6 个篡改用例 → 每个都按预期 check + 错误码被拒绝
        └─ Python 标准库独立实现（另一套代码）复验 → 结论一致
```

## 快速开始

要求：**Node ≥ 22.18（推荐 24）**、**Python ≥ 3.10**（用于 agent-supply 和独立 Python 验证器）。零 npm 依赖、零第三方 Python 包、**不需要网络**。

默认布局是四个仓库并列：

```bash
# 在同一个父目录下（默认读取 ../omni-guard、../agent-supply、../omni-receipt）
git clone https://github.com/jiangyilun666/omni-evidence-demo
git clone https://github.com/jiangyilun666/omni-guard
git clone https://github.com/jiangyilun666/agent-supply
git clone https://github.com/jiangyilun666/omni-receipt

cd omni-evidence-demo
node demo/run.mjs        # 或 npm run demo
```

仓库位置不同的情况用环境变量指定（相对路径按本仓库根目录解析，绝对路径直接使用）：

```bash
OMNI_GUARD_DIR=/path/to/omni-guard \
AGENT_SUPPLY_DIR=/path/to/agent-supply \
OMNI_RECEIPT_DIR=/path/to/omni-receipt \
node demo/run.mjs
```

一次运行通常只需几秒。成功时退出码 0，并打印 `RESULT: PASS`；任何断言失败退出码 1。`DEMO_DEBUG=1` 会打印异常堆栈。

**固定版本（CI 与 README 对齐）：** `omni-guard v0.3.0-preview.1`、`agent-supply v5.1.0-preview.1`、`omni-receipt v0.6.0-preview.1`。需要这三个仓库的 Round 2 代码：agent-supply 的签名 attestation（`attest --signing-key`、`verify-attestation`）、omni-guard 0.3.0、omni-receipt 0.6.0（`createGuardAuditAnchor`、`createEvidenceWitnessStatement`、`verifyEvidencePack` v2、guard event id 校验）。缺少 API 时演示会给出明确报错而不是静默降级。

## 演示做了什么

| 步骤 | 做什么 | 断言（失败即退出 1） |
| --- | --- | --- |
| 1 | 对 `poisoned-skill` 和 `email-assistant` 运行真实 `agent-supply audit --json` | 恶意技能 exit 1，findings 含 `taint-flow-to-dynamic-code` 与 `taint-flow-to-shell`（≥2 个 error）；干净技能 exit 0、0 个 error |
| 2 | 运行时生成全部密钥到 `out/keys/`：agent-supply `keygen`（Ed25519）+ omni-receipt `generateKeyPair()` ×7（issuer、approver、guard-anchor、3 witnesses、other）+ 本地 TSA 密钥 | 文件生成、形状正确；**全部为临时测试专用密钥** |
| 3 | `agent-supply attest demo/skills/email-assistant --issued-at 2026-12-17T10:00:00.000Z --signing-key out/keys/supply.key --json`；再用 `verify-attestation` 校验 | 签名存在（Ed25519, keyId 匹配, 86 字符 base64url），verdict `pass`，digest 为 64 hex；`verify-attestation` exit 0 |
| 4 | 计算 `paramsFingerprint`、`supplyDigest`、`evidenceId` | `paramsFingerprint` 等于测试向量 A 的 `245994f0…`；`evidenceId` 为 64 hex |
| 5 | 真实 `createGuard`：`call` → `approval_required` → `approve('human-maya')` → `execute` | handler 只在 execute 时运行且恰好 1 次；`guard.verifyAudit().ok` 与 `verifyGuardAudit(audit).ok` 为真；3 个事件顺序正确；executed 事件携带 `evidenceId`、`fingerprint`、`approvalId`、`approver`；root 等于最后事件 hash |
| 6 | `createGuardAuditAnchor`、`issueApprovalAttestation`、`issueReceipt`、3×`createEvidenceWitnessStatement`、`createReceiptTimestampRequest` + 本地 TSA `createLocalTimestampToken` + `createTimestampEvidence`，装配 v2 pack 写入 `out/evidence-pack.json` | approval 绑定守卫 approvalId/动作/参数指纹；receipt 的 `auditAnchor` = guard root、`paramsFingerprint` = 守卫指纹、嵌入 approval；3 个见证人 keyId 互异且都绑定同一组 evidence/supply/guardRoot/receiptDigest；timestamp 绑定 receiptDigest 且 token imprint 匹配；TSA 策略 OID 为 `1.2.3.4.1`、token 标记 `testOnly` |
| 7 | 从磁盘读回 pack，用真实 `verifyEvidencePack(pack, {issuer/approver/supply/guard/tsa 公钥, witnessKeys, witnessThreshold: 2, now, requireApproval: true, expectedParams})` 验证 | `ok=true`、`evidenceVersion=2`、13 项 check 全 true、0 error、`assurance` 五个布尔全 true、`witnesses {threshold:2, distinct:3}` |
| 8 | 6 个篡改用例（见下表），每个都从有效 pack 的深拷贝出发 | 每个 `ok=false`、指定 check 为 false、预期错误码出现 |
| 9 | 若 `verifiers/python/verify_evidence_pack.py` 存在：对有效 pack + 2 个篡改 pack 运行独立 Python 验证器；写出 `out/verification-report.json`、`out/run-report.md` | Python 与 TS 结论一致（有效都 ok、篡改都 not ok、退出码匹配）；否则演示失败。文件不存在时记录 `skipped` 并继续（hook 已接好） |

### 产物（全部在 `out/`，已被 `.gitignore` 忽略）

| 文件 | 内容 |
| --- | --- |
| `out/evidence-pack.json` | 最终的 **Evidence Pack v2**（signed supply + guard audit/root/anchor + receipt + 3 witnesses + timestamp） |
| `out/verification-report.json` | 机器可读报告：验证结果（checks/assurance/errors）、篡改用例结果、独立验证器结果、断言列表、工具版本与三个仓库的 commit |
| `out/run-report.md` | 人读运行报告（步骤、checks 表、篡改表、独立验证器对照、边界说明） |
| `out/supply-attestation.json` | agent-supply 签名的 Supply Attestation |
| `out/expected-params.json` | 用于 `expectedParams` 的参数（`{to, subject}`） |
| `out/tampered/*.json` | 供独立验证器复验的篡改 pack（`supply-signature.json`、`witness-quorum.json`） |
| `out/keys/` | **本次运行临时生成的测试专用密钥**（`*.public.json` / `*.private.json`、`supply.key`、`supply.pub`）。不提交、不复用、绝不用于生产；每次运行 `out/` 会被清空重建 |

## 篡改测试（预期行为）

每个用例都基于有效 pack 修改一处，然后用相同的 pinned key/options 重新验证。演示断言 `ok === false`、指定 check 为 `false`、且预期错误码出现在 `errors` 中（错误码是 omni-receipt v2 的闭集词汇）：

| 用例 | 改什么 | 预期失败的 check（至少） | 预期错误码 |
| --- | --- | --- | --- |
| `supply-signature` | 翻转 `supply.signature.value` 的一个 base64url 字符 | `supplySignature`（`supply` 保持 true） | `supply-signature-invalid` |
| `guard-event-edit` | 原地修改 executed 事件的 `resource`（不重算哈希） | `guardAudit`（`guardEvent` 也会 false） | `guard-chain-invalid` |
| `receipt-params-edit` | 修改 `receipt.body.action.paramsFingerprint`（不重签；收据 digest 变化，因此 witness 与 timestamp 也随之失配） | `receipt`（`evidenceId`/`guardEvent`/`witnessQuorum`/`timestamp` 也会 false） | `receipt-invalid`（同时出现 `evidence-id-mismatch`、`guard-event-missing`、`evidence-witness-quorum-failed`、`timestamp-invalid`） |
| `witness-quorum` | 只保留 1 份见证声明，验证阈值仍为 2/3 | `witnessQuorum` | `evidence-witness-quorum-failed` |
| `timestamp-token` | 翻转 `timestamp.token` 的一个 base64 字符 | `timestamp`（`timestampPresent` 仍 true） | `timestamp-invalid` |
| `guard-anchor-wrong-key` | 用无关的 `other` 公钥作为 pinned guard key 验证 | `guardAnchor` | `guard-anchor-signature-invalid` |

独立 Python 验证器另外复验 `valid-pack`（应通过）、`tampered-supply-signature` 和 `tampered-witness-quorum`（都应被拒绝）。

## 每一步证明了什么、没证明什么

| 环节 | 证明（在 pinned key 下） | **不**证明 |
| --- | --- | --- |
| agent-supply `audit` | 在这份静态分析规则集下，恶意技能的数据流从外部输入到达动态代码/ shell；干净技能无 error 级发现 | 不是对"所有恶意代码"的完备证明：静态分析有边界（文件大小/数量/可达性/混淆/动态解析），干净技能也可能藏有你没想到的语义 |
| agent-supply 签名 attestation | 持有 `supply.pub` 对应 Ed25519 私钥的人签了 `agent-supply-v1:attestation:` + `attestationDigest`；签名不改变 digest/evidenceId | 审计本身诚实与否；签名只证明密钥持有，不证明审计结果真实。Ed25519 是该仓库的参考实现（非恒定时间、非生产级），密钥保管与 pinning 是验证者的责任 |
| `evidenceId` | 把 action、参数指纹、supply digest 绑定成一个内容哈希 | 任何人都能重算它；它不是签名，单独不能证明任何事 |
| omni-guard 审批流程 | 在这次运行里，`email.send` 先产生审批请求，人工 `approve` 后才 `execute`；handler 恰运行一次；审计链自洽、事件绑定 evidenceId/approvalId/fingerprint | 守卫之外直接调用 handler 的代码不受约束；宿主机可以伪造整条链（链是未认证的，靠 receipt 的 `auditAnchor` 和独立 guard anchor 来补强）；策略规则是否"足够严格"由使用者判断 |
| guard audit anchor | 被 pin 的守卫/宿主机密钥（`demo-guard-anchor-key`）用 ES256 对 `{auditRoot, chainLength}` 签名 | 不证明审计内容诚实：它只是"这个密钥认可了这条链的根"。只有一个宿主机密钥时，宿主机仍可独自造假 |
| 3 个见证人（阈值 2/3） | 至少 2 把**不同**的 pinned 见证人密钥对同一组 `{evidenceId, supplyDigest, guardRoot, receiptDigest}` 签了名；见证人私钥必须由独立于宿主机的参与方持有才有意义 | 见证人不是公共日志/八卦协议：共谋的 2 个见证人可以分叉；本 demo 的见证人密钥由同一脚本生成（演示里并不存在真正独立的组织），安全性完全取决于你实际 pin 了谁的密钥；时间窗只检查 `issuedAt` 不晚于 `now` |
| 本地 TSA 时间戳 | 被 pin 的 TSA 公钥签了一个 RFC 3161 风格 token，其 messageImprint 绑定 `sha256(utf8(receiptDigest))`，genTime 不晚于 now | **不是可信时间**：TSA 是仓库里的本地测试工具（测试密钥、无 X.509 证书/链/吊销/策略校验、策略 OID `1.2.3.4.1`），genTime 只是 TSA 的断言；真实部署必须换成你 pin 的真实 TSA |
| `verifyEvidencePack` v2 | 在 pinned key 下三类产物内部一致且互相链接；v2 同时强制每个 guard 事件的 `id = "evt-"+seq(6 位)` 和已知成员集合、要求 `evidenceId` 与 executed 事件的 `evidenceId`/action/service/fingerprint/approval 链一致 | 不证明签发时的诚实性：能控制宿主机的宿主机/签发者可以在签发前就撒谎并产出一份"完全自洽"的 pack。它证明的是**一致性**，不是**真相** |
| Python 独立实现 | 另一套独立代码（纯标准库）对同一 pack 与篡改 pack 得出一致结论 | 同一组作者写的第二实现，不是第三方审计；两套实现可能共享同样的规格误读 |

## 两个独立实现（同一作者，非第三方审计）

- **TypeScript / WebCrypto 参考实现**：`omni-receipt` 的 `verifyEvidencePack`（`src/evidence-chain.ts`），演示通过 `OMNI_RECEIPT_DIR` 直接导入。
- **Python 标准库实现**：`verifiers/python/verify_evidence_pack.py`（本仓库内，不使用任何第三方包），读取同一份 pack 与同一组公钥文件，输出一个 JSON 对象（`ok`、`checks`、`errors`、`assurance` 等），退出码 0/1/2 分别表示有效/无效/用法或 IO 错误。

两者用相同的参数调用：pack 路径、`--issuer-key`、`--approver-key`、`--supply-key`、`--guard-key`、`--witness-key keyId=FILE`×3、`--witness-threshold 2`、`--tsa-key`、`--now 2026-12-17T10:01:00.000Z`、`--require-approval`、`--expected-params`、`--json`。演示比较两者结论；一致才通过。**这是跨语言实现一致性证据，不是第三方审计、不是认证。**

Python 验证器自带纯标准库 `unittest` 测试（无 pytest、无网络；只使用兄弟仓库已提交的 test-only 密钥或本次运行生成在 gitignored `out/` 里的临时密钥，不携带任何私钥入库）：

```bash
python3 -m unittest discover -s verifiers/python -p 'test_*.py'
# 本地实测：Ran 92 tests … OK (skipped=1)
```

CI 在运行完 demo 之后以 `OMNI_RECEIPT_DIR=_deps/omni-receipt` 运行同一命令。验证器的 CLI、覆盖范围和信任边界见 [`verifiers/python/README.md`](verifiers/python/README.md)。

## 密钥：全部在运行时生成，仅测试用

- `out/keys/` 下的所有密钥都在每次 `node demo/run.mjs` 开始时新生成（`out/` 先被清空），**没有任何私钥被提交到这个仓库**。`.gitignore` 忽略 `out/`。
- agent-supply 的 `supply.key` / `supply.pub` 是参考 Ed25519 实现生成的密钥；`demo-guard-anchor-key`、`demo-issuer-key`、`demo-approver-key`、`witness-1..3` 是 P-256（ES256）密钥；`other` 是故意不被 pack 信任的无关密钥（用于错 key 篡改用例）；`tsa`（`demo-tsa-key`）是本地测试 TSA 的 P-256 密钥。
- 这些都是**测试专用、临时、公开演示用**密钥：**绝不可用于生产，也不可把本 demo 的 pinned key 当作真实信任锚**。keyId（如 `demo-issuer-key`）只是标签，信任来自你 pin 的公钥本身。
- 因为密钥每次运行都不同，签名/token 字节每次都变。`supplyDigest` 和 `evidenceId` 由技能内容、动作、参数和固定时间戳决定，在同一份技能/参数下可复现；guard 的 `approvalId` 是随机 UUID，所以 guard 事件哈希、`guardRoot` 以及含 approval 的 `receiptDigest` 每次运行都会变化。

## 固定版本与 CI

`.github/workflows/ci.yml` 把三个兄弟仓库按**发布标签** checkout 到 `_deps/`，然后用环境变量把它们传给演示：

- `jiangyilun666/omni-guard` @ `v0.3.0-preview.1`
- `jiangyilun666/agent-supply` @ `v5.1.0-preview.1`
- `jiangyilun666/omni-receipt` @ `v0.6.0-preview.1`

CI 使用 Node 24、Python 3.11，执行 `node demo/run.mjs`（并在 `verifiers/python/test_*.py` 存在时运行 Python 验证器测试）。本地默认布局是四个兄弟目录，无需环境变量。

## 诚实边界（请先读）

- **预览、演示、教学用。** 三个依赖仓库都是 preview/未审计的提案性原语；本演示不构成生产就绪声明、不构成第三方审计、不是标准、没有认证。
- **"自洽"不等于"真实"。** Evidence Pack v2 在 pinned key 下证明三类产物一致且互相链接。能同时控制宿主机、守卫、签发者与见证人的攻击者（或一开始就说谎的诚实宿主机）可以产出一份完全通过验证的虚假历史。独立见证人与独立 pin 的 guard anchor 正是为了降低"单宿主机独自造假"的空间，但只在见证人真正独立、密钥由你亲自 pin、且数量达到阈值时才有效。
- **见证人不是公共日志。** 没有 gossip/公共日志/透明日志；共谋的阈值见证人可以分叉；本 demo 的 3 个见证人密钥由同一个脚本生成，仅用于表演"2/3 阈值"的流程。
- **时间戳是本地测试 TSA。** 没有真实 TSA、没有 X.509 链/吊销/名称校验；genTime 是 TSA 断言的；`1.2.3.4.1` 是明确非生产的策略 OID。
- **演示处理器是假的。** `email.send` 的 handler 是本地 Node 函数，只返回一个假 `messageId` 和字符串预览；不发邮件、不联网、不执行 `demo/skills/*` 里的 Python 代码（技能只被静态审计）。
- **技能审计是静态启发式。** agent-supply 的数据流/taint 分析有明确边界（文件大小/数量、静态解析、动态特性、混淆）；"审计通过"不代表技能无害。
- **不覆盖的内容。** 本演示没有展示：收据链/撤销列表/密钥轮换、witness 一致性证明（Merkle）、多收据合并、真实身份/认证、UI/服务端集成、网络传输/存储安全、密钥保管与轮换。证据包里的 `receipt` 只验证其自身签名/审批/锚点；`decision`/`outcome` 等字段不被与 guard 事件交叉核对（除 v2 规则要求的 evidenceId/action/service/fingerprint/approval 链外）。
- **参考 Ed25519。** agent-supply 的 Ed25519 是参考实现（非恒定时间、非生产级）；生产请用专门库/HSM 等手段。

## 相关仓库

- [`omni-guard`](https://github.com/jiangyilun666/omni-guard) — 工具调用门禁、审批状态机、哈希链审计、有界形式化验证报告
- [`agent-supply`](https://github.com/jiangyilun666/agent-supply) — 技能/MCP 静态审计、数据流/taint 分析、离线公告源、Supply Attestation
- [`omni-receipt`](https://github.com/jiangyilun666/omni-receipt) — 收据/审批/链锚定/见证/时间戳/证据包验证（format v1 + Evidence Pack v2）

## License

[Apache-2.0](LICENSE)。测试数据、密钥与演示脚本仅用于演示；**所有密钥均为测试专用，绝不可用于生产**。