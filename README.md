# ipcheck

IP 定位 + 威胁评估 CLI 工具，零依赖，仅使用 Python 标准库。

## 安装

```bash
# 需要 Python 3.7+
cp ipcheck /usr/local/bin/ipcheck
chmod +x /usr/local/bin/ipcheck
```

## 用法

```bash
# 基础查询
ipcheck 8.8.8.8

# 多个 IP 空格分隔
ipcheck 8.8.8.8 1.1.1.1 185.220.101.1

# JSON 输出（方便脚本调用）
ipcheck --json 1.1.1.1

# 版本号
ipcheck --version
```

## 白名单

准备一个 txt 文件，每行一个 IP 或 CIDR 网段，`#` 开头为注释：

```text
# goodip.txt - 可信 IP 白名单
101.231.216.80/28
116.228.174.176/28
211.95.66.64/26
8.8.8.8
```

用 `-w` 指定白名单文件，命中的 IP 会显示绿色提示"建议不封禁"：

```bash
ipcheck -w goodip.txt 101.231.216.81
```

输出示例：

```text
  ┌─ 101.231.216.81
  │ ✓ Whitelist  in whitelist (goodip.txt) — 建议不封禁
  │ Geo     China / Shanghai / Shanghai
  │ ISP     China Telecom (Group) (Chinanet SH)
  │ AS      AS4812 China Telecom (Group)
  │
  │ Threat  ░░░░░░░░░░░░░░░░░░░░ 安全 (safe, 0/100)
  │         · no threat signals detected
  └──────────────────────────────────────────────────
```

`-w` 放在 IP 前后都行，多个 IP 也能一起查：

```bash
ipcheck -w goodip.txt 101.231.216.81 8.8.8.8 1.2.3.4
ipcheck 8.8.8.8 1.1.1.1 -w goodip.txt
```

## 输出示例

```text
  ┌─ 185.220.101.1
  │ Geo     Germany / Brandenburg / Brandenburg an der Havel
  │ ISP     Stiftung Erneuerbare Freiheit (Artikel10 e.V)
  │ AS      AS60729 Stiftung Erneuerbare Freiheit
  │
  │ Threat  ██████████░░░░░░░░░░ 恶意 (malicious, 50/100)
  │         · listed on 2 blacklist(s): UCEPROTECT-L2, S5H
  │         · proxy/VPN/Tor
  │
  │ DNSBL   2 hit(s): UCEPROTECT-L2, S5H
  └──────────────────────────────────────────────────
```

## 数据源

| 来源 | 用途 | 是否需要 API Key |
|------|------|-----------------|
| ip-api.com | 地理定位 + proxy/hosting 标记 | 否（免费，45 req/min） |
| DNSBL × 11 | 黑名单查询 | 否 |

### DNSBL 黑名单列表

- Spamhaus (zen.spamhaus.org)
- SpamCop (bl.spamcop.net)
- Barracuda (b.barracudacentral.org)
- SORBS (dnsbl.sorbs.net)
- SORBS-Spam (spam.dnsbl.sorbs.net)
- CBL (cbl.abuseat.org)
- UCEPROTECT L1/L2/L3 (dnsbl-{1,2,3}.uceprotect.net)
- PSBL (psbl.surriel.com)
- S5H (all.s5h.net)

## 威胁等级

| 等级 | 分数范围 | 含义 |
|------|---------|------|
| `safe` | 0-19 | 安全，未检测到威胁信号 |
| `low` | 20-39 | 低风险，可能有 hosting 标记 |
| `suspicious` | 40-69 | 可疑，有黑名单命中或 proxy 标记 |
| `malicious` | 70-99 | 恶意，多项威胁指标 |
| `high-risk` | 100 | 高危，严重威胁 |
| `unknown` | 0 | 私有/保留地址，无公开数据 |

## 威胁评分规则

| 信号 | 分值 |
|------|------|
| 每个 DNSBL 命中 | +15 |
| proxy/VPN/Tor | +20 |
| hosting/数据中心 | +10 |
| 移动网络 | +5 |

## 扩展：添加 AbuseIPDB

设置 `ABUSEIPDB_KEY` 环境变量可启用额外威胁情报：

```bash
export ABUSEIPDB_KEY=your_api_key_here
ipcheck 1.2.3.4
```

免费申请：https://www.abuseipdb.com/api （1000 req/day）
