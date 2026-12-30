# eth-vanity-cuda 维护指南

本仓库负责在 NVIDIA GPU 上搜索以太坊兼容地址，并提供离线验证工具。地址命中只说明找到了候选值，合约部署及链上验收另行处理。完整参数和运行示例见 [README](README.md) 和 [中文使用说明](使用说明.md)。

## 代码入口

- [src/main.cu](src/main.cu) 是唯一的正式构建入口，负责多卡调度、CPU 复算和结果写入。`archive/temp.cu.disabled` 是历史实验文件，不参与构建和发布。
- [src/run_options.h](src/run_options.h) 负责参数校验，[src/pattern_mask.h](src/pattern_mask.h) 负责前后缀匹配。默认搜索 EOA，`--contract` 搜索部署账户首次创建的合约地址（`nonce=0`）。`--contract2` 和 `--contract3` 输出 salt，不走私钥重构流程。
- [src/split_key.h](src/split_key.h) 与 [tools/offline.mjs](tools/offline.mjs) 分别处理搜索端和本地端的 split-key 逻辑。修改结果格式时，同步检查写入端、离线解析器和测试。参数或用法变化时更新中英文说明。

## 密钥与结果文件

- 可选 `--runs` 仅用于公钥模式的 EOA 与普通 CREATE。[首尾分类](src/runs.h)和[本地配额](tools/runs.mjs)须使用同一组 12 个字符。双端命中只写一条记录，保留两端最长长度。每类恰好 10 连最多 1,000 个，11 连以上不受该配额限制。
- 同一任务的所有轮次共用一个可信本地目录，每轮独立新基础密钥。保留 `.winner` 和配额账本。修改格式时同时验证旧结果、`RunsV1`、并发末位和失败恢复。
- 本仓库旁的 `../data/` 可能包含真实私钥。日常开发、测试和打包均跳过该目录。测试只用公开固定样例或一次性测试数据。
- 在租用或共享 GPU 上搜索 EOA 或普通 CREATE 地址时，只传基础公钥，使用 `--public-key`。基础私钥的生成和最终私钥的重构都留在可信本地设备。每个最终密钥使用独立的基础密钥，多台机器的结果统一交给同一个本地基础文件目录处理，保留隐藏的 `.winner` 登记文件。
- `--allow-plaintext-private-key` 仅限可信本机显式启用。密钥和结果文件保存在仓库外，禁止把私钥写入终端、日志、聊天、Git 或 CI 产物。保留独占新建和限制文件权限的行为，写入失败时报告错误，不覆盖或追加旧文件。
- 保留 CPU 对候选地址的复算。离线重构时，用 viem 独立计算完整地址，与结果文件中的地址比对，并核验本地指定的模式和前后缀。校验失败时不得写出密钥。

## 第二阶段单卡实机验收

2026-12-29，单张 RTX 4090 在 CUDA 12.8（`sm_89`）下通过了全部 6 项[自动检查](tests/phase2/README.md)。验收工具版本为 `8087a3e`，生产源码基线为 `58444b0`。

生产程序完成设备初始化并拒绝覆盖已有文件。[验收程序](tests/phase2/device_check.cu)在 GPU 上复验公开固定样例，连续运行 15 分钟，记录 90 次有效心跳和 451 个样本，监控错误为 0。单独的 SIGTERM 演练按预期返回 `130`。

### 2026-12-30 追加验收 · `--runs` 24 类

单张 RTX 4090（CUDA 12.8，`sm_89`）通过全部 6 项自动检查。验收工具版本为 `d1a47f1`，生产源码基线为 `8728b4e`。15 分钟固定样例测试记录了 90 次心跳、451 个样本，监控错误为 0。

另用 4,532 条公开固定输入和 50 种配额掩码核验 12 类前缀和 12 类后缀。GPU 保留 3,720 条、过滤 812 条，与 CPU 和独立字符串规则逐条一致。双端命中只回传一条并保留两端标签。恰好 10 连的满额限制未拦截 11 连及以上的结果。[配额账本测试](tools/runs.test.mjs)在本地单独执行，9 项通过。

引用[首轮结果](README.md#phase-2-single-gpu-results)或[新版专项结果](README.md#single-gpu-results-for-24-run-categories)时，区分固定样例、额外的分类对照和本地账本测试。两轮均未启动正式搜索，不能据此推算实际命中率、生产吞吐量或多卡扩展效率。对外只发布汇总，原始报告、遥测和运行日志留在仓库外。

## 验证与交付

从仓库根目录运行主机测试，使用 C++17 和 Node.js 22。修改参数或匹配逻辑时补充 [C++ 测试](tests/host_test.cpp)，修改离线流程时补充 [Node.js 测试](tools/offline.test.mjs)。

```sh
bash tests/run-host.sh
SANITIZE=1 bash tests/run-host.sh
```

[CI](.github/workflows/ci.yml) 还会编译 CUDA 程序并执行 `--help`。报告时分开说明主机测试、CUDA 编译和 GPU 实测。涉及性能的结论需附相同硬件和参数下的实测数据，测量方法见 README。

修改 [运行状态](src/run_state.h) 和 [结果写入](src/result_file.h) 时，分别补充 [状态测试](tests/run_state_test.cpp) 和 [文件测试](tests/result_file_test.cpp)。实机验收时核对退出码、已验证记录数、设备错误和溢出提示。未指定结果数量时，退出码 `0` 也可能没有命中。发生缓冲区溢出时，不能把已保存的记录当作全部命中。`--max-seconds` 在启动批次前和逐条处理结果时检查，不会自动关闭云实例。

[huahuahua1223/eth-vanity-cuda](https://github.com/huahuahua1223/eth-vanity-cuda) 是独立仓库。当前工作区仅保留 `origin`，拉取和推送均指向该仓库，本地 `main` 跟踪 `origin/main`。

提交使用英文 Conventional Commits。推送前用 `git remote -v` 和 `git branch -vv` 核对目标仓库与跟踪分支。[标签工作流](.github/workflows/main.yml) 会构建 Linux 和 Windows 发布产物并创建或更新草稿，打标签前确认发布范围。
