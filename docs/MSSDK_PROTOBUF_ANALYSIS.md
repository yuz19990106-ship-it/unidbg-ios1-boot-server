# MSSDK 请求与响应协议解析（iOS 16.0.0）

> 分析对象：本地冷启动抓包 `data/captured/api-normal.doubao.com_2026_12_09_13_09_33.har`（共 147 条）中发往 `https://mssdk.bytedance.com` 的两条上报请求与响应：
> - `POST /ri/report`（HAR 1-based `#70` / 0-based `#69`，`mode=3`）
> - `POST /sdi/get_token`（HAR 1-based `#67` / 0-based `#66`，`mode=2`）
>
> **范围说明**：本文按原样完整记录抓包中的 URL、请求头、响应头及外层 **Protobuf Wire Format** 逐字节拆解与 ZigZag 时间戳解码；内层高熵密文（请求 `f4`、响应 `f6`）由 MetaSec ML 原生 VMP 保护模块在运行时结合会话上下文加解密，本文不含私有密钥提取或离线解密实现。

---

## 1. 结论速览

| 维度 | `POST /ri/report`（HAR `#70`） | `POST /sdi/get_token`（HAR `#67`） | 本地 Unidbg `getReportRaw` 对照 |
|---|---|---|---|
| **请求体编码** | 原始 Protobuf（`application/octet-stream`） | 原始 Protobuf（`application/octet-stream`） | `X-Khan` Base64 → 原始 Protobuf |
| **请求体长度** | `5,602 B` | `1,092 B` | `67 B`（不完整） |
| **请求体 MD5（`x-ss-stub`）** | `9FE0EABCB4C4A746CB8B0960C7C2B32F` | `849A05458547FF971CA0E976ABFC5E1C` | — |
| **请求外层魔数 `f1`** | `0x40400844`（`1077938244`） | `0x40400844`（`1077938244`） | `0x40400844`（同源） |
| **请求内层密文 `f4`** | `5,584 B`（熵 `7.97`） | `1,072 B`（熵 `7.79`） | `48 B`（缺传感器采集密文） |
| **响应体编码** | 原始 Protobuf（头标 `text/plain; charset=utf-8`） | 原始 Protobuf（头标 `text/plain; charset=utf-8`） | — |
| **响应体长度** | `56 B` | `76 B` | — |
| **响应外层魔数 `f1`** | `0x40240624`（`1076102692`） | `0x40240624`（`1076102692`） | — |
| **响应内层块 `f6`** | `32 B`（熵 `4.75`，16B 对齐） | `64 B`（熵 `5.71`，16B 对齐） | — |

---

## 2. 请求体解析（Protobuf 外层 + 内层密文）

```protobuf
message MssdkRequestEnvelope {
  uint32 magic_version = 1; // 0x40400844 (1077938244)
  uint32 envelope_ver  = 2; // 2
  uint32 mode          = 3; // /ri/report 省略；/sdi/get_token 为 2
  bytes  cipher_body   = 4; // 内层高熵密文（ri=5,584 B / sdi=1,072 B）
  sint64 client_ts_ms  = 5; // ZigZag 编码客户端毫秒时间戳
}
```

两条请求的 `x-ss-stub` 均严格等于原始 Protobuf 请求体字节的大写 MD5（已逐字节核验一致）。

### 2.1 `POST /ri/report`（HAR `#70`，5,602 字节）

- **完整 URL**：
  ```text
  https://mssdk.bytedance.com/ri/report?lc_id=183875662&platform=iOS&device_platform=ios&sdk_ver=v04.10.05-ml-iOS&sdk_ver_code=67765505&app_ver=16.0.0&version_code=16000047&aid=482431&sdkid=&subaid=&iid=3902583381432480&did=3541997363421228&device_id=3541997363421228&bd_did=&client_type=inhouse&region_type=ml&mode=3&full_update_version_code=16000047
  ```

- **完整请求头**：
  ```http
  content-length: 5602
  content-type: application/octet-stream
  user-agent: ByteDance-MSSDK
  accept: */*
  accept-encoding: gzip, deflate
  sdk-version: 2
  sdk_aid: 3019
  cookie: sessionid=
  passport-sdk-version: 5.19.0
  passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
  x-vc-bdturing-sdk-version: 4.0.2
  x-tt-request-tag: t=1;n=1;s=-1
  tt-request-time: 1796792925513
  x-tt-trace-id: 00-59343ef00dc956d86a4602c8b3975c7f-59343ef00dc956d8-01
  x-ss-stub: 9FE0EABCB4C4A746CB8B0960C7C2B32F
  x-argus: XeIYaw==
  x-gorgon: 8404e0a900006624a263ccfc527a3d39a420265860afd803259f
  x-helios: vXRlbrRzzqdOt2oWCOdytjcz1QdPjByTq3Ei8kLiJZxbHBWF
  x-khronos: 1796792925
  x-ladon: AAAAAA==
  x-medusa: WOIYa3CpV6EUlxUoYle2R3+P1D35KgECmkPP43F0ZAG1HRmsxSCCOuyIpOJdZSVUM9+OUz7yvqTEYpws7QPuyAS7y6UkCiOmjQ/gMFhile+sNDLfVpClkT+TE5ayTmORQs7mhEdHiz8eRlYqZwVTdrOgHBJOLAdpicFf7ILJ7M6FhM9d0LZhjACnK7SqSQVtkovj9LzK+0xkZdNsYRdgKwphlcS6bzIc9jTs80Sw7IWH9+7OvHwDiFgBqsxNjauLao08iSsB7VbpxGg7yQoG9xUQ7dmgGcPihAjpOo96FUrLEfQoM5u49kkTN+z9LKyWqb/cz7BW3fJCLH7pAxAmqkdYty00ugGhyBwkgHXTxC7Iut0NDRL0zpb9ueVDfB7gMbxjpAF11j9rAEZf2iQIyjb96svIdXQIL8Ky34zoU8nWY5mHwCMCoKZpTvnXVuBPbVXHr5dmv3xilVymIC9hY8QqJO4RnwoOvnMCAZx8UYOmNqvCkM4qAPapA/Fq0P/gHoE005c7pCeypYp9TjDfSMxdRKKbfuRcEU7eXGedU4yL7xTz3HnSwLqdlOwx5+i4dE1u46X7DZFGDdGYhj1EE9jZft7UI91zFzffx6nfDxtdatIwNaXPhHeT0Tv/YWYY2oA7fu0n+grVUsi6/gYD23H4mL24qK9q1SvEC/J+WBVElYRTZxbpFhEO/yc+amdWX1g7dqnaXH3Gj/kvTmiMO4Mwss9k1Vyq/shILYw5Zv9/kf1DaPVdObh/HYs1Zswc8Pf2vQlIPB28rH5X2hAOEY/N/jLyKUsDJXnQmWrHzGGqwpy3aTdYe9qryKTUsAe3lC2yiJU7x75gIdLz3lSNiTBFkXsZRtLrZQCpKAZ7lmMvz+zrYpM3N9qAfsMraywfzJl5QIGyXq+2hkhlsdYfSTNjYP/8N9v//DfbeV4=
  ```

- **请求体逐字节结构**（总长 `6 + 2 + 3 + 5584 + 7 = 5,602 B`）：
  ```text
  08 c4 90 80 82 04          -> Tag 0x08 (f1, varint) = 0x40400844 (1077938244)
  10 02                      -> Tag 0x10 (f2, varint) = 2
  22 d0 2b                   -> Tag 0x22 (f4, bytes), varint len = 0x2b<<7 | 0x50 = 5584
  <5584 bytes cipher_body>   -> head16: d62034037af6c173259c7b06f7001801
                                tail16: ea5307831b01fead9763c6c8d104d651
  28 ac f4 a1 93 cb 68       -> Tag 0x28 (f5, sint64 ZigZag) = 3593585850924 >> 1 = 1796792925462 ms
  ```

  - 头 64B hex：`08c490808204100222d02bd62034037af6c173259c7b06f700180152d9aa4fbf78be542c1f3b5598971059257216d1e24be47a9ea33320bb25e12f7b990aef25`
  - 尾 32B hex：`63336d30b3348153ea5307831b01fead9763c6c8d104d6513128acf4a193cb68`（末 7 字节为 `f5`）
  - 核对：`tt-request-time=1796792925513` 比包内 `f5=1796792925462` 晚 **51 ms**（组包到发包耗时）。

---

### 2.2 `POST /sdi/get_token`（HAR `#67`，1,092 字节）

- **完整 URL**：
  ```text
  https://mssdk.bytedance.com/sdi/get_token?lc_id=183875662&platform=iOS&device_platform=ios&sdk_ver=v04.10.05-ml-iOS&sdk_ver_code=67765505&app_ver=16.0.0&version_code=16000047&aid=482431&sdkid=&subaid=&iid=3902583381432480&did=3541997363421228&device_id=3541997363421228&bd_did=&client_type=inhouse&region_type=ml&mode=2&full_update_version_code=16000047
  ```

- **完整请求头**：
  ```http
  content-length: 1092
  content-type: application/octet-stream
  user-agent: ByteDance-MSSDK
  accept: */*
  accept-encoding: gzip, deflate
  sdk-version: 2
  sdk_aid: 3019
  cookie: sessionid=
  passport-sdk-version: 5.19.0
  passport-sdk-settings: device_transfer_s_0,device_transfer_ab_0
  x-vc-bdturing-sdk-version: 4.0.2
  x-tt-request-tag: t=1;n=1;s=-1
  tt-request-time: 1796792926357
  x-tt-trace-id: 00-5934423f0dc956d86a4602c378a75c7f-5934423f0dc956d8-01
  x-ss-stub: 849A05458547FF971CA0E976ABFC5E1C
  x-argus: XuIYaw==
  x-gorgon: 8404e088000045621b99baabab1a06fc8953b5cc7f74bb6bb9d0
  x-helios: 43H0ZAsXcf2vvEGxzADqxopg4bOIN871wTwbYgF3a05Px7nP
  x-khronos: 1796792926
  x-ladon: AAAAAA==
  x-medusa: W+IYa3OpV6EXlxUoYVe2R3yP1D0aKgECXjbOpGBGJxESHBj1dbyrp9xk6txkv3uk+W96WztOVjtpv8UylUgDHo2i7/+5AGuIuc3/bpRKx1ixDp+WdmWkWgjb8Fik2ek+3YQLFbe2cuLq6OSgo/EN0bqWj6gwuPWWcjeC8QtCZFls38kW6VR0MPS+IFRCBfDK+6DuFDPnZkPX8sGcMFzrK6D6k4nSZEI5nPQ7XjMY1kgKRyjHuOOb/zNU/lEjbrKFwCfhLqrecKyYH7XqqELZ7x51G+FS7L/L/PDYu23KUa3OtNnQs3NFZjLS/zj791jPBycR71ru4FbJeGN0KRkptq5RGdCJlACTGfntkO89nK71Y+1LL/IdcrQqrwIb/+jUb4SddvSsFjsJ8B5MrYPvsbxE2RErSDrGdsPlp2HBRoZeKZ9XpuCWdHwdFJa9XdjL4L7AojTYUUcdTc/r/aH9TnxytyBANNPKIghKkgT3vaIr348NS6itwZz2vA/iOYPJo6gizAHbfqwE+s1vrvLL44YVPntRKaJ7azIZEypX58Mmpj4XKqkB/HD4jnimUBQjmQYzF+OV1T65iF5bzHOYTnYDsqTYFHyEdOUwy/lTwf/H83JsxpimXq76mL+F9zQ3Vgg/jZHVhTK9bvLR/zGhftgyZyZt0miocl/lVXrMizH4XgNtUIFC/84/UD7RhPrCE3IydwgCt/grY+ROgM9nUA79nqsEUKiw0TRnHrtxnAhyr3+G/b8maY8DO2OCe+/WBI7AaKjn3jO00WBEVDt45KJF/c3HWMwiRQ23bd6D3v2Hq2NPpxt/cuj+HcCrWWoQ/iWMtkEQRb0Qd467bv1FyH4tprj/pUWqct74dLjQqr5i1JcQ6KF0d7Rc6S/5CzcjiNzqQLJbLWVqjlMIvaIJ4b8JOP/4T1L/+E9S9lw=
  ```

- **请求体逐字节结构**（总长 `6 + 2 + 2 + 3 + 1072 + 7 = 1,092 B`）：
  ```text
  08 c4 90 80 82 04          -> Tag 0x08 (f1, varint) = 0x40400844 (1077938244)
  10 02                      -> Tag 0x10 (f2, varint) = 2
  18 02                      -> Tag 0x18 (f3, varint) = 2 (mode=2)
  22 b0 08                   -> Tag 0x22 (f4, bytes), varint len = 0x08<<7 | 0x30 = 1072
  <1072 bytes cipher_body>   -> head16: 6616c0247178e72d8556ca3ed81b02c9
                                tail16: e2765c79cb5295bdb4366e16c2fac78d
  28 96 82 a2 93 cb 68       -> Tag 0x28 (f5, sint64 ZigZag) = 3593585852694 >> 1 = 1796792926347 ms
  ```

  - 头 64B hex：`08c4908082041002180222b0086616c0247178e72d8556ca3ed81b02c94269544f3c04b937e86bc990e01a864058f291e277a2d292f2c1f679a2afcadbb7bd12`
  - 尾 32B hex：`5ad3c632b9e3ea9ae2765c79cb5295bdb4366e16c2fac78d5c289682a293cb68`（末 7 字节为 `f5`）
  - 核对：`tt-request-time=1796792926357` 比包内 `f5=1796792926347` 晚 **10 ms**。

---

## 3. 响应体解析（Protobuf 外层 + 内层令牌块）

两条响应 HTTP 状态均为 `200`，响应头声明 `content-type: text/plain; charset=utf-8`，实际载荷为**原始 Protobuf 二进制**。

```protobuf
message MssdkResponseEnvelope {
  uint32 magic_version = 1; // 0x40240624 (1076102692)
  uint32 envelope_ver  = 2; // 2
  uint32 mode          = 5; // 仅 /sdi/get_token 出现，值=2
  bytes  token_blob    = 6; // 服务端返回密文/令牌块（ri=32B, sdi=64B）
  sint64 server_ts_ms  = 7; // 仅 /ri/report 出现，ZigZag 编码毫秒时间戳
  uint64 resp_ts_ms    = 8; // 仅 /ri/report 出现，原始 varint 毫秒时间戳
}
```

### 3.1 `POST /ri/report` 响应（HAR `#70`，56 字节）

- **完整响应头**：
  ```http
  :status: 200
  server: Tengine
  content-type: text/plain; charset=utf-8
  content-length: 56
  date: Wed, 09 Dec 2026 05:08:46 GMT
  x-tt-logid: 2026120913084668B69F2E9E73203E7B6F
  server-timing: inner; dur=27
  x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
  x-tt-trace-id: 00-59343ef00dc956d86a4602c8b3975c7f-59343ef00dc956d8-01
  x-tt-timestamp: 1796792926.323
  via: ens-dynamic2.cn9424[86,0]
  timing-allow-origin: *
  eagleid: 3cddc23217967929262501848e
  ```

- **原始 Base64（HAR 原文）**：
  ```text
  CKSMkIEEEAIyIBMbIONWSASNUDhwVt7VrdX/+mqdTCBzsYbwqHDleIybOOCBopPLaEC8h9HJpTQ=
  ```

- **原始 Hex（56 字节）**：
  ```text
  08a48c90810410023220131b20e35648048d50387056ded5add5fffa6a9d4c2073b186f0a870e5788c9b38e081a293cb6840bc87d1c9a534
  ```

- **逐字节拆分**（总长 `6 + 2 + 2 + 32 + 7 + 7 = 56 B`）：
  ```text
  08 a4 8c 90 81 04          -> f1 (varint)  = 0x40240624 (1076102692)
  10 02                      -> f2 (varint)  = 2
  32 20                      -> f6 (bytes)   len = 32 (0x20), entropy = 4.75
    131b20e35648048d50387056ded5add5fffa6a9d4c2073b186f0a870e5788c9b
  38 e0 81 a2 93 cb 68       -> f7 (sint64)  = 3593585852640 >> 1 = 1796792926320 ms
  40 bc 87 d1 c9 a5 34       -> f8 (varint)  = 1796792927164 ms
  ```

| Field | Wire Type | 原始值 | 含义与核验 |
|---|---|---|---|
| `f1` | `varint` (0) | `0x40240624`（`1076102692`） | 响应魔数（与请求 `0x40400844` 配对） |
| `f2` | `varint` (0) | `2` | 信封版本 |
| `f6` | `bytes` (2, 32B) | `131b20e35648048d50387056ded5add5fffa6a9d4c2073b186f0a870e5788c9b` | 服务端返回 32B 密文/令牌块（16B 对齐） |
| `f7` | `sint64` (0, ZigZag) | `3593585852640` → **`1796792926320` ms** | 与响应头 `x-tt-timestamp: 1796792926.323` 仅差 **3 ms** |
| `f8` | `varint` (0) | **`1796792927164` ms** | 毫秒时间戳（比 `f7` 晚 `844 ms`） |

---

### 3.2 `POST /sdi/get_token` 响应（HAR `#67`，76 字节）

- **完整响应头**：
  ```http
  :status: 200
  server: Tengine
  content-type: text/plain; charset=utf-8
  content-length: 76
  date: Wed, 09 Dec 2026 05:08:46 GMT
  x-tt-logid: 20261209130846FD9EDCF9B4962533C9B0
  server-timing: inner; dur=49
  x-tt-trace-tag: id=03;cdn-cache=miss;type=dyn
  x-tt-trace-id: 00-5934423f0dc956d86a4602c378a75c7f-5934423f0dc956d8-01
  x-tt-timestamp: 1796792926.675
  via: ens-dynamic2.cn9424[119,0]
  timing-allow-origin: *
  eagleid: 3cddc23217967929265703845e
  ```

- **原始 Base64（HAR 原文）**：
  ```text
  CKSMkIEEEAIoAjJAFp4qD+AgcEe/tq50ERJJ525tzW9nuJMefXkcnBcRD8FhdIs/botUfs5DXEjqArSEblSrVdwcVYFrRsBou8knsg==
  ```

- **原始 Hex（76 字节）**：
  ```text
  08a48c908104100228023240169e2a0fe0207047bfb6ae74111249e76e6dcd6f67b8931e7d791c9c17110fc161748b3f6e8b547ece435c48ea02b4846e54ab55dc1c55816b46c068bbc927b2
  ```

- **逐字节拆分**（总长 `6 + 2 + 2 + 2 + 64 = 76 B`）：
  ```text
  08 a4 8c 90 81 04          -> f1 (varint)  = 0x40240624 (1076102692)
  10 02                      -> f2 (varint)  = 2
  28 02                      -> f5 (varint)  = 2 (mode=2)
  32 40                      -> f6 (bytes)   len = 64 (0x40), entropy = 5.71
    169e2a0fe0207047bfb6ae74111249e76e6dcd6f67b8931e7d791c9c17110fc1
    61748b3f6e8b547ece435c48ea02b4846e54ab55dc1c55816b46c068bbc927b2
  ```

| Field | Wire Type | 原始值 | 含义 |
|---|---|---|---|
| `f1` | `varint` (0) | `0x40240624`（`1076102692`） | 响应魔数 |
| `f2` | `varint` (0) | `2` | 信封版本 |
| `f5` | `varint` (0) | `2` | 回显请求模式 `mode=2` |
| `f6` | `bytes` (2, 64B) | `169e2a0fe0207047bfb6ae74111249e76e6dcd6f67b8931e7d791c9c17110fc161748b3f6e8b547ece435c48ea02b4846e54ab55dc1c55816b46c068bbc927b2` | 服务端返回 64B token 密文块（16B 对齐） |

---

## 4. ZigZag（`sint64`）时间戳全链路核验

Protobuf `sint64` 对非负时间戳 `ts` 的编码为 `ts << 1`，解码公式为 `(val >> 1) ^ -(val & 1)`：

| 阶段 | 来源 | 原始值 | 解码毫秒时间戳 | 相对间隔 |
|---|---|---|---|---|
| 1 | `#70 /ri/report` 请求 `f5` (`sint64`) | `3593585850924` | `1796792925462` | `T+0 ms` |
| 2 | `#70 /ri/report` 请求头 `tt-request-time` | `1796792925513` | `1796792925513` | `+51 ms` |
| 3 | `#70 /ri/report` 响应 `f7` (`sint64`) | `3593585852640` | `1796792926320` | `+858 ms` |
| 4 | `#70 /ri/report` 响应头 `x-tt-timestamp` | `1796792926.323` | `1796792926323` | `+861 ms` |
| 5 | `#67 /sdi/get_token` 请求 `f5` (`sint64`) | `3593585852694` | `1796792926347` | `+885 ms`（距 `#70` 响应 `+24 ms`） |
| 6 | `#67 /sdi/get_token` 请求头 `tt-request-time` | `1796792926357` | `1796792926357` | `+895 ms` |
| 7 | `#67 /sdi/get_token` 响应头 `x-tt-timestamp` | `1796792926.675` | `1796792926675` | `+1213 ms` |

---

## 5. 16.3.0 最新真机新建容器抓包对照与 MetaSec 原生调用链（2026-12-26 实测更新）

> 数据源：`2026-12-25 21:04` 真机 `iPhone12,1`（iOS 16.1.1 / 豆包 `16.3.0 (16030045)`）新建空白 Crane 容器冷启动至首次游客 `/chat/completion` 成功抓包（`/Users/tbs/.hermes/cache/scratch/doubao163/records.jsonl` + `/private/tmp/reqable_guest_2104/capture/`，`device_id=2319294798814256`，`install_id=2319294798818352`）。

### 5.1 16.3.0 真机 vs 16.0.0 HAR vs 本地 Unidbg 对比

| 维度 | 16.0.0 HAR (12-09) | 16.3.0 真机新容器 (12-25 `guest2104`) | 本地 Unidbg 原生线程捕获 (`ae5d57c`+`631cd80`) |
|---|---|---|---|
| **`/sdi/get_token` 域名** | `mssdk.bytedance.com` | `mssdk.bytedance.com` (`id=635`/`646`) | `mssdk.bytedance.com` |
| **`/ri/report` 域名** | `mssdk.bytedance.com` | **`mssdk.doubao.com`** (`id=687`，域名切分) | `mssdk.bytedance.com` |
| **`/sdi/get_token` 请求体 / `f4`** | `1,092 B` / `1,072 B` | **`1,076 B` / `1,056 B`**（熵 `7.83`/`7.82`） | `~756 B` / `~736 B`（**缺 ~320 B**） |
| **`/ri/report` 请求体 / `f4`** | `5,602 B` / `5,584 B` | **`5,330 B` / `5,312 B`**（熵 `7.97`） | `~3,170 B` / `~3,152 B`（**缺 ~2,160 B**） |
| **`/sdi/get_token` 响应 / `f6`** | `76 B` / `64 B` | **`76 B` / `64 B`**（熵 `5.77`/`5.75`） | 环回回灌 `76 B` 正常消费 |
| **`/ri/report` 响应 / `f6`** | `56 B` / `32 B` | **`56 B` / `32 B`**（`f7=0x3455a9b4ae2`, `f8=0x1a2ad4dac16`） | 环回回灌 `56 B` 正常消费 |
| **是否带 `bd-ticket-guard` v3 头** | 否 | **是**（全带 `version: 3`、`ree-public-key`、`sec-ts`、`static-sign`、`client-data`） | Python 转发层已叠加 v3 头 |
| **`User-Agent`** | `ByteDance-MSSDK` | `Grace 16.3.0 rv:16030045 (iPhone; iOS 16.1.1; zh_CN) Cronet` | `ByteDance-MSSDK` |

### 5.2 `guest2104` 逐包 Protobuf 摘要

- **`id=635` `POST https://mssdk.bytedance.com/sdi/get_token`**（`x-ss-stub: 61126B1370D09BDE6D28849C0AE103C1`）：
  - 请求体 `1076B`：`f1=0x40400844`, `f2=2`, `f3=2`, `f4=1056B`（`head12=bce3031ce5a18fd7c9d4a27f`, `tail8=4d07d872f4b3dcf4`, 熵 `7.83`）, `f5=1798203872557`
  - 响应体 `76B`：`f1=0x40240624`, `f2=2`, `f5=1`（ZigZag 编码 `0x28 0x02`）, `f6=64B`（`head12=7d02d32a0e820957b61c934b`, `tail8=2d623b876a0926cb`, 熵 `5.77`）
- **`id=646` `POST https://mssdk.bytedance.com/sdi/get_token`**（`x-ss-stub: AA8B281E153EAF780C7F853EC7A278B8`）：
  - 请求体 `1076B`：`f1=0x40400844`, `f2=2`, `f3=2`, `f4=1056B`（`head12=87f6a3c0c4206ca14053f0b5`, `tail8=05610e2b8e7a78bd`, 熵 `7.82`）, `f5=1798203872556`
  - 响应体 `76B`：`f1=0x40240624`, `f2=2`, `f5=1`, `f6=64B`（`head12=20a1b7f7c2159e55f40ddfbe`, `tail8=b5143990c128c5fb`, 熵 `5.75`）
- **`id=687` `POST https://mssdk.doubao.com/ri/report`**（`x-ss-stub: 2DAF08565BCBF5958612BEBA4A070944`，带完整游客 Cookie + `x-ss-dp: 482431`）：
  - 请求体 `5330B`：`f1=0x40400844`, `f2=2`, `f4=5312B`（`head12=349245a71d350b090297c689`, `tail8=61914af6ba711e12`, 熵 `7.97`）, `f5=1798203875008`
  - 响应体 `56B`：`f1=0x40240624`, `f2=2`, `f6=32B`（`head12=505f458290a3f8bf275f4d2b`, `tail8=3e42509b8450376f`, 熵 `4.73`）, `f7=0x3455a9b4ae2`（ZigZag `1798203875697 ms`）, `f8=0x1a2ad4dac16`（`1798203876374 ms`）

### 5.3 `Grace` 原生组包、加密/解密 VMP 架构与密码学边界（`Grace` 静态反汇编实锤）

- **版本一致性确认**：`16.0.0` 主二进制 `Grace` 与 `16.3.0` 真机抓包 `guest2104` 使用完全相同的 MetaSec ML SDK 版本 `v04.10.05-ml-iOS`（`sdk_ver_code=67765505`）。
- **统一发包层**：`sub_1133C2918`（内部检查联网标志并循环重试）→ `0x1133c2a18: bl #0x1134d5fbc`（HTTP POST 发送入口）。
- **统一 `f4` 加密入口（`0x1133f5604`）**：被全部 10 处 MetaSec 上报路径调用（含 `/sdi/get_token` @ `0x1134662b0` 传 `w1=0`、`/ri/report` @ `0x1134c00d4` 与 `0x1134c1504` 传 `w1=2`）：
  - 入参：`x0` = MetaSec 会话/加密上下文对象（`[sp+0x2f8]`），`x1` = 通道类型（`0`/`2`），`x2` = `mode`，**`x3` = `shared_ptr<ByteBuffer>`（`f4` 加密前明文）**，`x4` = 扩展选项，`x8` = 输出 `shared_ptr<ByteBuffer>`（外层 Protobuf `08 c4 90 80 82 04 ... 22 <f4> 28 <f5>`）。
  - `ByteBuffer` 精确内存布局（反汇编 `0x1134ceaa8` / `0x1134ceb20` 实锤）：`+0x00` `vtable`（`0x11ce00c70`）、`+0x08` `int32_t capacity`、`+0x0C` `int32_t len`、`+0x10` `uint8_t* data`。
- **统一 `f6` 响应解密入口**：
  - `/ri/report` 32B `f6` 解密：`0x1133f5adc`（调用点 `0x1134bf87c`、`0x1134be12c`、`0x11346856c`、`0x11346e9f0`；字节码 `0x117accec0` 17 KB；指针表偏移混淆常量 `K=0x1240da0`，27/27 桥接 thunk 全命中）。
  - `/sdi/get_token` 64B `f6` 解密：`0x1133f5b50`（调用点 `0x113466708`，入参 `x3` 为 76B 原始响应、`x8` 为解密输出；字节码 `0x117ad11a0` 16 KB；指针表偏移混淆常量 `K=0x12904f8`，27/27 桥接 thunk 全命中，其 `x2[22..29]` 含外/内层 Protobuf 字段描述符表 `field 1..11`）。
- **MetaSec 自定义 64-Opcode 寄存器 VMP 与底层密码特征**：
  - 解释器入口 `0x1133ac364`：每条 VM 指令为 32-bit，`opcode = w & 0x3f`；经 MBA 表达式（偏移 `-3220560`）解算得 64 项 handler 跳转表 **`0x11cdd9430`**（48 个唯一 handler，每项减常量 `0x40e8c`）；全解释器仅有 1 处外部调用 `0x1133aeb38`，经 `0x1133f8258`（106 个桥接 thunk）跳入原生函数；
  - MetaSec 代码段（`0x1133a0000..0x113520000`）调用外部 OS/BoringSSL 加密符号为 **0**（`CCCrypt=0`、`EVP_*=0`、ARMv8 硬件 `aese`/`aesd`=0），全为自研静态内嵌 + OLLVM 扁平化 + 多层嵌套 VMP：含 `0x1133f71c0` 大端 `TEA/XTEA`（`0x9e3779b9`/`0x61c88647`）、`0x113488f38` 内嵌 `SHA-256`（`SHA256_K @ 0x117b07bd4`）、`0x117b293a0` 5×256B 自定义 S-box 及 `0x1134cac64..0x1134cd314` 共 **81 个 VMP 虚拟化子函数**（字节码 `0x117b70000..0x117c07000`，约 600 KB）；
  - **离线解密边界证明**：
    1. 长度边界证明 `f4`/`f6` 必为 **16B 对称分组密码体制**（`/ri/report` `f6`=32B、最小 `f4`=48B，均严格 16B 对齐且无法容纳 RSA-2048 256B 或 ECDH 公钥 33–65B）；
    2. 但客户端仅内置 `f4` 加密端（`0x1133f5604`）、不含 `f4` 解密端，且完整加密轮函数与密钥逻辑分散在 ~700 KB 自定义 64-opcode VMP 字节码与多层嵌套虚调用中，**无法直接提取单一静态公式离线解密真机抓包里的 `id=635`/`646`/`687` `f4` 密文**（离线还原需完整反虚拟化 48 个 VM handler 及 ~700 KB 字节码）；若仅需对比明文字段，应在运行时直接读取 `0x1133f5604` 入口 `x3`（明文 `ByteBuffer`）及 `0x1133f5b50`/`0x1133f5adc` 出口 `x8`。
- **Unidbg 环境下已知的 `f4` 体积缺口来源（静态核对 `GraceIpaEngine.java`）**：
  1. `_SecItemCopyMatching`（L1490）恒返 `-25300`（`errSecItemNotFound`），缺失 Keychain 持久化项；
  2. `sysctl(CTL_NET, PF_ROUTE, ..., NET_RT_IFLIST)`（L884）被强制置 `0B`，导致 `getifaddrs` 网卡特征为空；
  3. `mach_msg_trap` 对非 flavor=9 的 `mach_vm_region`（`msgh_id=4816`）（L714）返回 `KERN_INVALID_ADDRESS(1)`；
  4. 离线沙盒缺失部分真机系统文件与硬件/传感器实时条目，导致 `f4` 较真机少约 `2,160 B`（`/ri/report`）与 `320 B`（`/sdi/get_token`）。

---

## 6. 内层密文（`f4` / `f6`）边界说明

1. **请求内层 `f4`（真机 `5,312–5,584 B` / `1,056–1,072 B`）**：由 MetaSec ML VMP（`0x1133ac364`）汇总环境、传感器、网络、Keychain 与完整性体检数据加密生成；离线直调 `getReportRaw:customInfo:mode:` 仅得 `67 B`（`f4=48 B`），而驱动原生后台线程在 Unidbg 中当前可产 `~3,152 B` / `~736 B`。
2. **响应内层 `f6`（`32 B` / `64 B`）**：严格 16 字节块对齐，由客户端 MetaSec VMP 保护代码消费并写回 `Library/.iphonems/mssdk/ml/` 与 Keychain。

---

## 7. 2026-12-30 真机 16.3.0 vs 本地 Unidbg `/ri/report` 与 `/sdi/get_token` 明文逐字段对照

> 样本来源：
> - 真机 16.3.0 冷启明文（`0x14a5a604` 入口 `ByteBuffer`）：`/sdi/get_token` = `1,692 B`、`/ri/report` = **`16,154 B`**；
> - 本地 Unidbg（开启 `UNIDBG_MS_FILL_MODE2=1` + `UNIDBG_MS_FILL_814=1`）：`/sdi/get_token` = `1,704 B`、`/ri/report` = **`11,195 B`**（原 `8,153 B`，与真机仍差 **`4,959 B`**，且设备 `1439687237193548` 等待 4.5 分钟后仍返回 `710022002`）。

### 7.1 顶层分段体积对比

| 分段 | 真机 `16.3.0` | 本地 Unidbg（双开关） | 差值 | 核心说明 |
|---|---:|---:|---:|---|
| `top.2` ~ `top.5` | `797 B` | `807 B` | `-10 B` | 真机多 `4.15`（`b64-...`）；本地多 `3.15`、`4.23` |
| `top.6` | `861 B` | `826 B` | `+35 B` | 见下表（`6.18` / `6.2002` uptime 时间基准错位） |
| `top.7` | `509 B` | `480 B` | `+29 B` | `7.13` 网卡列表结构差异 |
| `top.8` | `6,967 B` | `6,474 B` | `+493 B` | 见下表（`8.8` / `8.13` / `8.69` / `8.73` 等） |
| `top.10` | **`6,792 B`** | **`2,380 B`** | **`+4,412 B`** | **`4,959 B` 体积差中 `4,332 B` 集中在 `top.10.1`** |
| `top.11` / `top.12` / `top.13` / `top.14` | `0 / 0 / 62 / 66 B` | `0 / 0 / 62 / 66 B` | `0 B` | 结构一致 |

### 7.2 实测确认的 11 项高显著性字段差异（含 4 处既有逻辑与真机方向相反）

| # | 字段 | 真机 `16.3.0` 实测值 | 本地 Unidbg 当前值 | 归因 |
|---|---|---|---|---|
| 1 | `top.6.18` / `top.6.2002` | `2748` / `"2748483496000"`（开机相对秒/纳秒） | `1798628787` / `"1798628787511000000"` | 本地填成了 Unix 纪元秒/纳秒 |
| 2 | `top.8.8` | `1`（`launchd` 父进程 PID） | `29775`（等于自身 `pid`） | `getppid()` 返回值异常 |
| 3 | `top.8.13` / `top.8.73` | 均不存在（`MISSING`） | `8.13=256`、`8.73=1` | 本地多出异常标志字段 |
| 4 | `top.8.69` | `base64("com.bot.doubaosubject.CN*Hcdqq")` | `base64("*Hcdcom.bot.doubaoqqC")` | 证书 Subject 字符串拼接错乱 |
| 5 | `top.10.1.fc` | 6 段 16B ARM64 指令 hex 嵌套 JSON 字符串 | `"[\"\",\"\",\"\",\"\",\"\",\"\"]"`（全空） | 现有 `replace` 未匹配嵌套转义引号，0 次命中 |
| 6 | `top.10.1.dyn_feature.2003.oc` | 15 项完整框架/镜像路径数组（含 `libobjc.A.dylib`） | 全空字符串数组 | 现有逻辑反向清空了 `libobjc.A.dylib` |
| 7 | `top.10.1.opps` / `cpps` | `""` / `""`（均为空串） | `"7393"` / `"7393:1784"` | 现有补丁与真机方向相反 |
| 8 | `top.10.10.d20` / `d21` | `false` / `false` | `true` / `true` | 现有补丁将 `false` 反向改为了 `true` |
| 9 | `top.10.10.d26` / `d27` | `83671304` / `48546387`（与 `/sdi/get_token` 的 `1.140`/`1.141` 完全相等） | `302255165000` / `302255164000`（12 位数） | 单位放大 1000 倍且与 `1.140`/`1.141` 脱节 |
| 10 | `top.10.11` | `s100=-1, s101=-1, s102=1`、`s111="45"`、`s115=1, s118=79, s119=987` | `s100..s102=0`、`s111="1793254388"`、`s115/118/119=0` | `s100..s102` 与 `s111` 补丁方向均与真机相反 |
| 11 | `top.6.3` / `6.6` / `6.8` & `top.4.15` / `4.23` & `top.10.12.a105` | `6.3="zh-Hans-CN"`, `6.6=<UUID>`, `6.8="ARM64E"`, `4.15="b64-..."`, `4.23=MISSING`, `a105=当前秒` | `6.3="zh"`, `6.6=MISSING`, `6.8="arm64e"`, `4.15=MISSING`, `4.23=epoch`, `a105=安装秒` | 地区/架构/字段存在性与时间戳策略不一致 |

---

## 8. 本地复现解析命令

```bash
# 查看结构化解析结果
python3 scripts/mssdk_and_dtrait_requests.py --raw

# 输出 JSON
python3 scripts/mssdk_and_dtrait_requests.py --json
```

相关文件：
- `docs/ENV_DETECTION_TO_CHAT_ANALYSIS.md`
- `docs/SECURITY_SDK_ANALYSIS.md`
- `scripts/mssdk_and_dtrait_requests.py`
- `src/main/java/com/anjia/unidbgserver/service/MssdkService.java`
