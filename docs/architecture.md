# 架构与维护

当前运行目标是 BusyBox ash、Lua 5.1 和已有 OpenWrt 运行库。界面使用原生 JS/CSS，继承 LuCI 主题；不引入前端框架、路由器端 Python/Node 或额外重型守护进程。

[使用说明](user-guide.md) · [当前 Todo](roadmap.md) · [文档索引](README.md)

## 运行架构

```mermaid
flowchart TB
    config[UCI 配置与身份档案] --> service[rc.common / procd 生命周期]
    service --> collector[devmon-collect.sh 唯一采集调度者]
    service --> watcher[devmon-watch.sh 独立健康探测]
    service --> engine{执行引擎}
    engine --> unified[devmon-net.sh 统一网络执行器]
    engine --> legacy[已发布 legacy 分体引擎]
    legacy --> blocks[devmon-policy.sh 禁网]
    legacy --> sqm[devmon-sqm.sh 整形]

    collector --> counters[devmon-stats.sh 设备计数与账本]
    collector --> dpi[devmon-dpi.sh + dpi.lua 可选影子分类]
    collector --> peak[devmon-capacity.sh 小时流量峰值]
    counters --> kernel[tc / netfilter 计数]
    dpi --> visible[conntrack 可见流与可信 DNS 关联]
    watcher --> probes[WAN / 网关 / ICMP / DNS / HTTP]
    watcher --> evidence[diagnostics.lua 事件导出]
    watcher --> local[事件内 LAN 与限量 WAN ICMP 证据]
    unified --> rules[policy.lua + identity.lua 规则解析]
    unified --> shaping[HTB + fq_codel / QDMA / REJECT]
    unified --> rtt[fast-rtt.sh + fast_rtt.lua 只读快速 RTT]
    rtt --> autorate[devmon-autorate.sh 纯速率决策]
    autorate --> unified

    collector --> ram[/tmp/devmon 运行状态]
    watcher --> ram
    unified --> ram
    counters --> history[/etc/devmon 历史]
    dpi --> history
    peak --> history
    evidence --> history
    ram --> api[Lua LuCI controller 认证端点]
    history --> api
    api --> ui[devmon.js / devmon.css 紧凑设备管理页]
    ui -->|显式保存 / 应用| config
```

选择 `engine=net` 时由 `devmon-net.sh` 统一写 tc、禁网和硬件队列；不能同时启动分体网络执行器。`legacy` 是已有发布版本的兼容路径，用于保留存量安装和回滚，不能当成无用文件删除。纯决策和 RTT 工具不写 tc；采集器的统计过滤器归统计模块所有。

LuCI 读取已发布 JSON，不在每次页面刷新时执行完整采集。表格按稳定行更新，暂停/切换页与错误状态由 JS 管理。长说明仅保存在仓库，不随 ipk 安装；点击帮助不由后台定时抓取。

## 生命周期与写入归属

- 服务实例和显式写入命令共享 service lock；停止等待已启动的后台写入任务完成。
- 各网络执行器的 apply、stop、内核修改和最终状态发布使用固定 inode 的 writer lock。子进程继承描述符，父进程退出不让尚在运行的写入任务失去互斥。
- 统一引擎快速探针在等待 RTT 时释放 writer lock，允许手动调速。探针前后核对 tmpfs 生命周期代次；stop 或新 loop 启动使旧样本失效，过期样本不写决策、速率或状态。普通手动 apply 与 setrate 不重启控制器。
- 只释放已有归属记录能够证明属于插件的对象。更新/回读失败保留重试依据，不把失败状态写成正常，也不清理外来 IFB/qdisc/过滤器。
- 第一次从旧服务升级，先用候选 init 的 `quiesce` 排空旧实例，再运行旧 prerm。配置、未落盘分类数据和历史先备份，安装后只恢复受支持的 RAM 状态。

## 数据与兼容边界

| 数据 | 写入者 | 权威位置 |
|---|---|---|
| 设备实时状态 | collector | `/tmp/devmon/status.json` |
| 网络探测 | watcher | `/tmp/devmon/watch/status.json` |
| 统一网络状态 | devmon-net | `/tmp/devmon/net/status.json` |
| 设备用量 | stats/collector | RAM 日账本与 `/etc/devmon/usage` |
| 分类明细 | dpi 调度与 Lua 处理 | `/tmp/devmon/stats/dpi` 与受预算约束的归档 |
| 事件 | watcher + diagnostics.lua | `/etc/devmon/evidence` |
| 小时峰值 | capacity | `/etc/devmon/capacity.tsv` |

事件 TSV 已发布过多种列数；导出只解释该历史版本实际有的字段，不补造新计数。日账本仍按 IPv4/IP 组织，不等于稳定设备身份与完整 IPv6 总量。分类明细和设备总量采用不同观测口径。

HNAT 会绕过部分 netfilter 与上行根队列；iptables 的 `flow_offloading` 开关不等于厂商 HNAT。状态中的规则/配置存在只证明本地条件，`lower-bound` 不升级为全量覆盖。

## 配置入口

普通用户在 LuCI 修改设置。完整默认键和注释见 [etc/config/devmon](../ipk/data/etc/config/devmon)。保存非空探针 UA 是显式配置；缺失/空值默认不发 UA。

| 配置 | 用途 |
|---|---|
| `main.interval` / `enable_rates` / `max_rules` | 设备采集、速率和容量上限 |
| `main.watch_enable` / `probe_interval` / `http_interval` / `ip_probe_interval` | 健康探测开关与周期 |
| `main.confirm_fail` / `recover_ok` / `tail_seconds` | 连续失败/恢复确认与事件尾段 |
| `main.http_user_agent` | 空表示省略 HTTP UA；不改变 UA2F |
| `main.engine` | `legacy` 或 `net`；升级保留 |
| `block.enabled` / 规则 section | 禁网开关、目标与时段 |
| `policy.enabled` / `total_down_kbit` / `total_up_kbit` | 总量整形与静态起点 |
| `policy.autorate_*` | 自适应下行范围、RTT 与恢复等待 |
| `main.stats_*` / `usage_retention_days` | 总量/可选影子分类、保留与落盘周期 |
| `main.event_max_*` / `persist_quota_bytes` / `write_budget_24h` | 事件保留与写入预算 |

命令行配置修改后运行 `/etc/init.d/devmon restart`，查看返回值和最新状态；失败应保留原因并先恢复，不能忽略 stop 失败继续 start。

## 验证与构建

`tests/run-tests.sh` 使用私有状态、假内核命令和回环接收端；产品环境与测试目录必须隔离。Linux BusyBox 全套提供真实 flock、进程、信号、文件权限语义；原生 Windows 缺少这些能力的路径会显式跳过，不能视为同等验证。

```sh
sh tests/run-tests.sh
python build-ipk.py
python build-ipk.py --verify dist/luci-app-devmon_0.13.14_all.ipk
```

CI 使用固定校验和的 OpenWrt musl 工具链构建 MIPS32r2 软件浮点与 AArch64 静态计时助手，通过 QEMU、BusyBox/Lua/JS/Python 检查后打包。`Architecture: all` 不表示没有编译组件。main push 产生构建制品；v* tag 才产生 GitHub Release。

发布前把全部直接相关源码和测试加入索引，核对 Git 可执行位、ipk 清单和包内源码。原始诊断、凭据与历史私人工具不加入提交。

诊断信息验收按 **包版本与文件 → 配置/历史保留 → 用户功能端点 → 跨周期稳态** 核对。性能对照从 LAN 客户端产生负载，交替多轮、同时测吞吐/RTT/CPU；路由器自身下载和单一镜像不能替代用户路径实测。生产不运行全库压力测试。

## UI 与文档取舍依据

采用两层信息结构：LuCI 放常用操作、短字段提示、错误与必要边界；仓库提供可搜索的完整使用说明、实现及历史。沿用现有主题字体、紫色操作强调、绿色/琥珀/红色状态色，不添加字体、动画或前端框架。

这主要减少 HTML 与安装包文字体积，持续 CPU 收益不能由删除静态说明推断。

- [NN/g：Progressive Disclosure](https://www.nngroup.com/articles/progressive-disclosure/)：常用功能优先，细节按需揭示，入口应清楚。
- [NN/g：Help and Documentation](https://www.nngroup.com/articles/help-and-documentation/)：短且相关的上下文帮助，与完整可查的文档配合。
- [W3C WAI：Form Instructions](https://www.w3.org/WAI/tutorials/forms/instructions/)：标签、格式和 `aria-describedby` 字段说明仍需要留在操作界面。
- [OpenWrt：LuCI essentials](https://openwrt.org/docs/guide-user/luci/luci.essentials)：LuCI 是管理入口，资源受设备容量约束。
- [OpenWrt 社区：Redesigning LuCI](https://forum.openwrt.org/t/redesigning-luci-openwrt/133469/6)：维护者解释页面/端点/主题的调用链，并在后续讨论建议改进现有系统，避免完全换框架。社区数字和评价不是本项目性能证据。
