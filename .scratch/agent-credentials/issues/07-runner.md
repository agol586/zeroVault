Status: ready-for-human

# 07 · 验证签名执行进程的交付边界

Priority: P0

Blocked by: 无

[任务索引](../map.md) · [产品方案](../../../specs/agent-credentials/spec.md) · [本机执行提案](../../../docs/adr/mcp-command-execution.md) · [验收范围](../../../docs/implementation-roadmap.md#当前重点)

## 交付目标

在签名开发版完成一次受控执行。宿主只向自己启动并核验的执行进程交付 mock 变量，桥接进程只收到退出状态。

## 验收条件

- [x] 真实运行签名宿主和独立执行进程。直接启动同一程序、复用请求或冒用来源均不能取得变量。不得经参数、明文文件或桥接环境传递保险箱变量。
- [x] 验证启动失败、锁箱和断连清理。记录边界和验证证据，隔离无法成立时阻止后续明文交付，保留现有 CLI 行为。
- [x] 仅使用 mock 数据，记录真实运行的环节、mock 范围和验证结果。

## Comments

签名验证原型通过，待产品集成。子代理运行 python3 -B scripts/test-signed-runner.py，以 Apple Development 签名临时 Swift 宿主与 Go 执行进程，真实验证签名、匿名管道、单次交付、直接启动、错误身份、重复请求、启动失败与进程清理。凭证、桥接端和锁箱信号使用 mock。此次只验证原型，实际产品接入与锁箱联动由 10、12 验收。

产品接入后已复测。正式执行路径由配对桥接进程启动同包签名子进程，宿主通过核验过的独立连接交付变量，详见[执行约定](../../../docs/adr/mcp-command-execution.md)及[12 的中断验证](12-recovery.md#comments)。
