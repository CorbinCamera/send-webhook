---
name: send-webhook
description: 注册带别名的 webhook，或按已保存的别名发送消息。适用于用户要求通过 webhook 通知某处，或说“给〈通知别名〉发……”的场景。
---

# 按别名发送 webhook 消息

首次使用时，如果用户还没指定目标，问「请提供接收消息的 webhook 地址，如果已经保存过，也可以直接告诉我别名。」收到新地址后，再问「以后想用什么别名称呼它？」用户已经给出的地址、别名或正文直接沿用。只要求登记时，保存后结束。

用户指定已有别名和正文时，直接调用 `send`。只给别名时，沿用当前请求中已明确要发送的正文，缺正文才问「要发送什么内容？」如果别名不存在，告知用户并询问对应地址，用刚才的别名登记后继续。若新地址与已有别名冲突，请用户换一个别名，避免向旧地址误发。用户同时提供地址和别名时，先执行 `save` 核对绑定。

## 调用脚本

使用 Python 3.9+，从本 skill 目录启动 `scripts/webhook.py`，或使用脚本绝对路径。通过标准输入传入一个 UTF-8 JSON 对象，从标准输出读取 JSON 结果。构造请求时使用 JSON 序列化器保留正文中的引号、换行等字符。回复中保留别名，省略地址和密钥。

| 运行环境 | 准备与启动 |
| --- | --- |
| Windows | 安装 Python 3，运行 `py -3 scripts/webhook.py` 或 `python scripts/webhook.py`。已有 PowerShell 调用也可继续使用。 |
| Linux、macOS | 使用含 `cryptography` 的 Python 运行 `python3 scripts/webhook.py`。如需安装依赖，在虚拟环境中运行 `python3 -m pip install -r requirements.txt`。 |
| Android（Termux） | 在 Termux 中运行 `pkg install python python-cryptography`，然后运行 `python scripts/webhook.py`。将数据留在应用私有目录。 |

Linux、macOS、Termux 调用示例：

```sh
python3 scripts/webhook.py <<'JSON'
{"action":"list"}
JSON
```

Windows PowerShell 的兼容入口：

```powershell
$request = @'
{"action":"save","alias":"项目通知","url":"https://example.invalid/webhook"}
'@
& ./scripts/webhook.ps1 -Request $request
```

| 请求 | 用途 |
| --- | --- |
| `{"action":"save","alias":"项目通知","url":"https://example.invalid/webhook"}` | 在当前设备登记别名 |
| `{"action":"send","alias":"项目通知","text":"构建通过"}` | 按别名发送一次文本 |
| `{"action":"list"}` | 列出已保存的别名 |
| `{"action":"send","alias":"项目通知","payload":{"message":"构建通过"}}` | 当接收端约定其他 JSON 字段时，发送相应对象 |

钉钉机器人启用加签时，把用户给的 SEC 密钥作为 `save` 的 `secret` 字段。脚本会加密保存密钥，每次发送时重新计算签名。用户同时给出全称和缩写时，用同一地址和密钥分别登记两个名字，检查两次结果；发送时只调用用户指定的一个名字。遇到 `signing_secret_conflict` 时告知用户凭据冲突，停止发送。回复中只展示别名。

脚本默认对普通地址发送 `{"text":"…"}`，并按飞书、企业微信、钉钉、Discord 官方 webhook 域名自动选择文本格式。自定义格式通过 `payload` 传入，和 `text` 二选一。仅有 URL 时支持地址本身已包含所需凭据的 POST 接口。

读取脚本输出的 JSON。`accepted` 表示接收端接受了请求。`unknown_alias` 表示需要登记，`alias_conflict` 表示已有其他地址占用了别名。`missing_cryptography` 表示应为当前 Python 安装上表中的依赖。对于 `delivery_unknown`（如超时、连接中断）向用户说明送达情况未确定，由用户决定是否重发。其他失败报告状态码或错误名。

Windows 继续使用 `%LOCALAPPDATA%\send-webhook\aliases` 和当前用户的 DPAPI，原有别名可直接使用。macOS 使用 `~/Library/Application Support/send-webhook/aliases`。Linux 和 Termux 使用 `$XDG_DATA_HOME/send-webhook/aliases`，默认是 `~/.local/share/send-webhook/aliases`。后三者用 Fernet 加密地址和签名密钥，解密密钥 `storage.key` 和密文都在该用户的私有目录中。换设备时可重新登记别名。
