# Echo-32 · M6 项目源码展示

这是网页展示用的 **已脱敏源码摘录**，来自实际通过 Keil 与 Arduino builder 编译的 M6 工程。它适合阅读架构和关键实现，不是可直接编译的完整 SDK 工程。

## 目录

```text
stm32/User/main.c                        主状态机、人设交互、音乐盒、本地合成
stm32/Drivers/BSP/COMM/ctrl.c/.h         CTRL 首行 JSON 解析（亮度/反色/音量/语速）
stm32/Drivers/BSP/COMM/llm.c/.h          提示词、3 轮上下文、请求构建
stm32/Drivers/BSP/COMM/auth.c            鉴权入口（密钥已替换为占位符）
stm32/Drivers/BSP/TTS/tts_text.c/.h      分句、base64、动态 volume/speed 的 TTS 请求
stm32/Drivers/BSP/AUDIO/spk_stream.c/.h  8KB 播放环、I2S DMA、本地提示音
esp8266/m6_gateway.ino                   ESP8266 流式网关（WiFi 凭据已替换为占位符）
```

## M6 实现要点

- **自然口语人设**：system prompt 温和、简洁、略带幽默，CTRL 协议和 40 字限制保持刚性。
- **语音设置**：`volume` 0–100、`speed` 30–80；进入 TTS 请求并在本轮确认语立即使用。
- **本地提示音**：1000Hz/96ms 高音后开麦；停麦后 500Hz/96ms 低音确认；不调用云端。
- **本地音乐盒**：8kHz 单声道三角波合成，《小星星》《欢乐颂》循环播放，仅占少量 Flash/RAM。
- **可复现**：STM32 固件 `M6-STM-2026-12-24-C-MUSIC`，Keil 0 Error / 0 Warning；网关在 Arduino IDE 中编译。

> 安全说明：仓库中不包含任何真实 API Key、APISecret、DeepSeek Key、WiFi 账号或密码。`auth.c` 与 `m6_gateway.ino` 中均为占位符。完整工程还包含厂商 SDK/HAL、字体与构建产物，未在此展示包中重复分发。
