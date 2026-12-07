# GTA 6 Xbox → PC 存档迁移工具

[English](README.md)

项目目标是把 Xbox 的 GTA 6 剧情存档迁移到 Rockstar 官方 PC 版。现阶段可以为已导出的存档生成清单、校验 SHA-256、打包归档并比对清单。官方 PC 存档转换要等拿到原生样本并验证格式后实现。

## 快速开始

需要 Python 3.11 或更新版本。先用[独立工具](docs/TOOLS.md)导出自己的 Xbox 云存档，将文件副本放在 `evidence/xbox` 下，并保留配套的 Data、Header 和导出清单。

```sh
python -m gta6_prep inventory --root evidence/xbox --label xbox-export --output artifacts/xbox.json
python -m gta6_prep verify --root evidence/xbox --manifest artifacts/xbox.json
python -m gta6_prep pack --root evidence/xbox --manifest artifacts/xbox.json --output artifacts/xbox.zip
```

清单、校验报告和 ZIP 都应输出到证据目录之外。ZIP 根部的 `manifest.json` 由工具生成，源文件中的同名清单可保留在导出的子目录中。可用 `--metadata` 加入游戏版本、导出时间和工具版本等信息。[元数据模板](examples/source-metadata.example.json)

## 解析、本地密钥解密与 JSAV 区块比对（为官方 PC 版做准备）

免密钥解析 ASAV v1/v2 头部、296 字节 Xbox `Save Game Header` 链式配对，以及已解密的 JSAV v3（自动区分主线推进中与主线 100% 通关后的世界总收集度）：

```sh
python -m gta6_prep inspect --input evidence/xbox --output artifacts/inspect.json
```

使用用户本地自行提供的密钥文件（仓库**不内置任何游戏密钥**；支持 JSON `{"key","counter"}` 或含 `SAVE_KEY` / `INITIAL_COUNTER` 的文本，也可通过环境变量 `GTA6_PREP_KEY_FILE` 指定）将 ASAV 解包为明文 `JSAV v3`（内置纯 Python 标准库 AES-256-CTR 与 LZ4 解压，若安装了 `cryptography` 会自动加速）：

```sh
python -m gta6_prep decrypt --input evidence/xbox --key-file path/to/local-keys.json --output artifacts/decrypted-xbox --report artifacts/decrypt-report.json
```

待拿到官方 PC 版解密后的 JSAV 样本后，可按数据块哈希与 35 项 100% 完成度统计做精准对比：

```sh
python -m gta6_prep jsav-diff --left artifacts/decrypted-xbox/SARC0010.jsav --right artifacts/decrypted-pc/SARC0010.jsav --output artifacts/jsav-diff.json
```

## 官方 PC 样本到位后

按[采集清单](docs/OFFICIAL_PC_CHECKLIST.md)保存官方 PC 原生手动档、自动档和相关容器，再生成两份清单做比对。

```sh
python -m gta6_prep inventory --root evidence/pc --label official-pc-export --output artifacts/pc.json
python -m gta6_prep compare --xbox artifacts/xbox.json --pc artifacts/pc.json --output artifacts/comparison.json
```

清单比对覆盖相对路径和哈希。跨平台兼容性还需要核对容器和内部区块，并在官方 PC 版中实际读档。

```sh
python -m unittest discover -s tests -v
```

请在本地保留存档、证据 ZIP、凭据和游戏资产。上传日志前检查绝对路径和元数据，提交问题时优先使用合成样本。

[开发状态](docs/PROJECT_STATUS.md) · [Xbox 格式记录](docs/XBOX_FORMAT.md) · [MIT 许可证](LICENSE)
