# gotor 与 Tor 二进制 / torrc 兼容说明

**产物**：单一二进制 `bin/gotor`（`make build`）。

**范围**：客户端 + 洋葱服务托管 + ORPort 中继（含出口）。未知 torrc 键**静默忽略**。
**明确不做**：PT 生产路径（obfs4/Bridge 真连）、TransPort/NATDPort、完整 Windows NT service、Directory Authority。

## CLI（对齐 C Tor 0.4.9.x）

torrc、标准输入和命令行中的已知配置键不区分大小写。配置文件中引号外的 `#` 开始行尾注释，路径包含井号时请用双引号包住整个路径。文件中的 `DisableNetwork`、`ClientOnly`、`UseBridges`、`CookieAuthentication` 和三个代理策略开关不接受无效布尔值。`%include` 可以在洋葱服务块中引入端口行，导出配置时保留服务目录和端口的相对顺序。

```bash
gotor -f /etc/tor/torrc
gotor --torrc-file /etc/tor/torrc
gotor -f - < torrc
gotor --defaults-torrc defaults --config torrc
gotor --allow-missing-torrc -f /missing
gotor SocksPort 9150 ControlPort 9151
gotor --hash-password 'secret'    # 输出 16:...
gotor --verify-config
gotor --dump-config short|full
gotor --list-torrc-options
gotor --list-deprecated-options
gotor --list-modules
gotor --list-fingerprint [rsa|ed25519]  # 需已有 DataDirectory/keys，不自动生成
gotor --keygen
gotor --version                   # Tor version 0.4.9.11 (gotor).
```

`--quiet` / `--hush` 降低日志。`--dbg-*` 忽略。`--service` / `--nt-service` 明确报未实现后退出。

无 `-f` 时依次尝试：**`/etc/tor/torrc`**、**`$HOME/.torrc`**，然后 `./torrc`（额外便利，不覆盖 C Tor 顺序）。未指定 `--defaults-torrc` 时若存在则加载 `/etc/tor/torrc-defaults`。

`--verify-config` / `--dump-config` / `--list-fingerprint` / `--keygen` **不启动网络**。
`--list-fingerprint` 在 `DataDirectory/keys` 无身份钥时**报错退出**（不静默写钥；生成请用 `--keygen`）。
`--allow-missing-torrc` **仅**在文件不存在时忽略；权限/解析失败仍退出。

### 传输插件库的验证范围

`pkg/pt/obfs4` 支持独立的 obfs4proxy 和 Lyrebird。客户端按 [Tor 的逐连接参数规范](https://spec.torproject.org/pt-spec/per-connection-args.html) 通过 SOCKS 传递参数，仅读取回环地址上的插件端口。直接使用 `pkg/pt` 时可用 `TransportConfig.Method` 指定方法。若插件提供多个方法且未指定方法，拨号会报错。使用完客户端后需调用 `Close` 释放子进程。

设置 `GOTOR_TEST_LYREBIRD` 为可信的本机 Lyrebird 可执行文件绝对路径，运行 `go test -count=1 -v ./pkg/pt/obfs4 -run TestLyrebirdLoopback`。测试使用临时状态目录和本机回环端口，核对两个插件进程间的双向数据。未设置该变量时跳过此项。此测试只覆盖插件库。客户端设置 `UseBridges 1` 时拒绝启用网络，单独配置 `Bridge` 和 `ClientTransportPlugin` 不会启用网桥。

### 库 API 与二进制默认不同

`DefaultConfig()`（库）行为不变：自动选空闲端口、`~/.config/go-tor`。
`ParseCLI` 使用 `DefaultCLIConfig()`：SocksPort=9050、**ControlPort=0（默认不开放控制口，对齐 C Tor 0.4.9）**、DataDirectory=`~/.tor`（Windows: `%APPDATA%\tor`）、CacheDirectory 默认等于 DataDirectory。

要开控制口请显式写 `ControlPort 9051`（或 `ControlSocket`）。只要控制口会监听，gotor 会**默认启用 CookieAuthentication** 并写入 `DataDirectory/control_auth_cookie`（0600）；可与 `HashedControlPassword` 并存。CLI 路径**不接受**无认证的空 `AUTHENTICATE`。

### 控制器临时洋葱服务

客户端命令行启用控制口后，认证连接可用 `ADD_ONION NEW:BEST Flags=DiscardPK Port=80,127.0.0.1:8080` 创建内存中的 v3 服务。支持 `NEW:ED25519-V3` 和导入 `ED25519-V3` 扩展密钥。新生成的密钥默认随应答返回一次，指定 `DiscardPK` 可省略。不要记录含私钥的命令或应答。

通过 `GETINFO onions/current` 查询当前连接的服务。关闭连接会清理它们。`Flags=Detach` 创建的服务可由任意已认证控制器通过 `GETINFO onions/detached` 查询。用 `DEL_ONION` 加不含 `.onion` 后缀的服务标识删除。临时服务不会写入服务目录，进程退出后如需使用原地址，请妥善保存返回的密钥。

允许多次指定 `Port`，同一虚拟端口可分配多个后端。支持端口号、IP 与端口、`localhost` 和无空格的绝对 `unix:` 路径。当前临时服务不支持非匿名模式和客户端授权，收到这些选项会报错。

`ADD_ONION` 的 `MaxStreams` 和 torrc 的 `HiddenServiceMaxStreams` 都按每条会合电路分别限制并发流数，范围为 0 到 65535，默认 0 表示不限。不同电路使用相同流编号时，后端连接互相隔离。达到上限后默认忽略新流，指定 `Flags=MaxStreamsCloseCircuit` 或 `HiddenServiceMaxStreamsCloseCircuit 1` 则关闭触发超限的电路。拨号期间占用名额，拨号失败或流结束后释放。

禁用网络时只注册身份。重新启用后，通用电路就绪才开始建立介绍点和发布描述符。注册成功只表示控制器已持有该服务。使用 `GOTOR_TEST_TOR` 指定官方可执行文件，运行 `go test -count=1 ./cmd/gotor -run 'TestGotorControllerLifecycle/EphemeralOnion'` 可离线验证密钥双向导入和连接归属。

通过 `SETEVENTS HS_DESC` 订阅描述符上传事件。托管时按已验签共识获取 HSDir 微描述符，多个服务复用本地缓存。缺少目录身份时不会向任意其他节点发布。每个目标的 `UPLOAD` 表示进入上传队列，`UPLOADED` 表示对应目录通过 BEGIN_DIR 返回 HTTP 200，`FAILED` 表示该目标上传失败。目录接收成功仍需另行验证其他客户端能否访问该服务。

### 洋葱服务连接

第一次拨号时按已验签共识补齐服务目录身份，后续连接复用缓存。每次拨号使用独立的中继快照和会合状态。缺少共识或目录身份时终止本次连接。连接成功后释放介绍点电路，应用关闭后释放独占的会合电路。

设置 `TOR_INTEGRATION_TEST=1` 后运行 `go test -tags=integration -count=1 -timeout=7m -v ./integration -run '^TestRealControlledOnion$'`，可从空数据目录启动外部程序，使用 SOCKS 访问 Tor Project 的公开洋葱站点。可通过 `GOTOR_TEST_BINARY` 指定本地二进制的绝对路径。该测试不发布服务，不跟随 HTTP 重定向。

SOCKS 和 HTTP CONNECT 共用洋葱服务拨号流程。按 [Tor 洋葱服务流规范](https://spec.torproject.org/rend-spec/managing-streams.html)，会合电路上的 `BEGIN` 只携带以冒号开头的虚拟端口。服务端接通后端后回复空载荷的 `CONNECTED`，此时 SOCKS 才向应用报告连接成功。服务端拒绝请求并保留电路时统一回复 `END DONE`，不向对端区分端口未映射和本地连接失败。流数超限按前述配置处理。

### 控制器接入

认证后可通过 `GETINFO info/names` 查询多行键名和说明，通过 `features/names`、`events/names`、`signal/names` 查询可识别的协议特性、事件和信号。兼容 `USEFEATURE VERBOSE_NAMES EXTENDED_EVENTS` 和旧式 `SETEVENTS EXTENDED`，未知特性返回 552。信号列表仅表示能识别该名称，例如 `RELOAD` 目前不会重读 torrc。

`GETINFO process/pid` 返回运行进程的编号。`process/uid`、`process/user` 读取有效用户，Windows 上分别返回 -1 和空值。`process/descriptor-limit` 在 Unix 上读取当前文件描述符软限制，无法查询时返回 -1。

目录查询按 [Tor 控制协议](https://spec.torproject.org/control-spec/commands.html) 提供以下 `GETINFO` 键，查询本身不触发下载。

| 查询 | 数据来源 |
|------|----------|
| `dir/status-vote/current/consensus-microdesc` | 已验签的微描述符共识，缺失时返回 551 |
| `ns/all`、`ns/id/<指纹>`、`ns/name/<昵称>` | 共识中的中继状态。未找到时返回空值 |
| `md/all`、`md/id/<指纹>`、`md/name/<昵称>` | 当前共识引用且本地已有、摘要匹配的微描述符。单条缺失返回 552 |

按昵称查找只接受唯一匹配。客户端按需下载建路所需的文档，`md/all` 的数量通常少于 `ns/all`。启用 `AvoidDiskWrites` 时仍可查询内存中的微描述符。

客户端命令行启用控制口后，先接受认证，再异步获取和校验共识。`DisableNetwork 1` 启动时只开放控制口。发送 `SETCONF DisableNetwork=0` 绑定 SOCKS 并启动网络，发送 `SETCONF DisableNetwork=1` 取消目录请求、释放代理监听和电路。再次启用时复用控制口和地址映射。尚不能通过网桥启动，启用 `UseBridges` 时会拒绝直连。

受控客户端按 [Tor 配置命令](https://spec.torproject.org/control-spec/commands.html) 处理 `GETCONF`、`SETCONF` 和 `RESETCONF`。批量写入先校验整条命令。未知键返回 552，参数解析失败返回 512，选项值格式错误返回 513，配置冲突或绑定失败返回 553，失败时保留原配置。用 `RESETCONF MaxCircuitDirtiness` 恢复默认值。时长支持秒数和带单位的值，例如 `MaxCircuitDirtiness="12 minutes"`，查询返回秒数。

启动前可用 `SETCONF SocksPort=auto SocksPort="127.0.0.1:auto IsolateDestAddr" SafeSocks=1 DisableNetwork=0` 一次设置整组监听并联网。任一绑定失败都会释放本次新建的监听，保留原配置。库扩展选项需和网络开关分开设置。命令成功表示同步校验和监听成功，建路结果仍需查看启动进度。

联网后可直接用 `SETCONF SocksPort=auto SocksPort=auto` 替换整组监听。配置不变的自动端口会保留实际地址和隔离组。改变自动入口的标志可能重新分配端口，需再次查询。固定地址可原地更新策略，已接入的连接沿用接入时的端口策略。修改已有 Unix 套接字的组写权限需要先移除该监听。`SETCONF SocksPort=0` 停止接收新连接，现有流和电路继续工作。要同时断开现有连接可使用 `SETCONF DisableNetwork=1`。

`GETCONF SocksPort` 和 `GETCONF SocksPortLines` 按顺序返回显式配置，保留多次出现的 `auto`。单独设置 `SocksPort=0` 会禁用全部 SOCKS 监听，不能与其他地址混用。`RESETCONF SocksPort` 恢复隐式默认值 9050，查询没有显式值。读取实际端口应使用 `GETINFO net/listeners/socks`，每个地址单独加引号。只支持单地址的调用方应选定具体入口再拨号。

参照 [Tor 的 SocksPort 说明](https://manpages.debian.org/unstable/tor/tor.1.en.html#SocksPort)，普通出口连接和远端解析默认按监听器、TCP 客户端地址及 SOCKS 用户名和密码隔离。指定相同的 `SessionGroup=N` 且其余隔离条件匹配时允许跨端口复用。支持 `IsolateClientAddr`、`IsolateSOCKSAuth`、`IsolateDestAddr`、`IsolateDestPort`、`IsolateClientProtocol` 及对应的 `No` 前缀。保留原有的 `IsolateDestinations` 和 `IsolateClientPort`。每行可独立指定 `NoDNSRequest`、`NoOnionTraffic` 或 `OnionTrafficOnly`。本地地址映射命中可直接应答。洋葱服务会合电路走独立路径。尚未实现的标志会导致配置被拒绝。

SOCKS5 的普通出口请求默认允许 IPv4 和 IPv6，双栈时优先 IPv4。使用 `PreferIPv6` 向支持 IPv6 的出口表达偏好，使用 `NoIPv4Traffic` 强制只走 IPv6。选路和电路复用均检查出口的 IPv6 策略，客户端不在本机解析目标域名。配置的监听地址与出口连接使用的地址族彼此独立。以下三个本机入口分别允许双栈并优先 IPv6、仅允许 IPv6、仅允许 IPv4 并使用 IPv4 虚拟地址。

```text
SocksPort 127.0.0.1:9050 IPv6Traffic PreferIPv6
SocksPort 127.0.0.1:9052 NoIPv4Traffic
SocksPort 127.0.0.1:9053 NoIPv6Traffic NoPreferIPv6Automap
```

[RELAY_BEGIN 规范](https://spec.torproject.org/tor-spec/opening-streams.html)规定，域名请求未携带标志时出口只使用 IPv4。指定 IP 时忽略这些标志，代理入口仍先按配置拒绝不允许的地址族。控制口可用 `SETCONF` 整组切换。默认值及标志组合参照 [Tor 入口配置实现](https://tpo.pages.torproject.net/core/doc/tor/config_8c_source.html)和[建流实现](https://tpo.pages.torproject.net/core/doc/tor/connection__edge_8c_source.html)。

命令行按 [Tor 手册](https://manpages.debian.org/unstable/tor/tor.1.en.html) 默认开启 `ClientRejectInternalAddresses`，库的 `DefaultConfig()` 保留旧默认值。SOCKS CONNECT 和 HTTP CONNECT 在地址映射后检查内网 IP、localhost 及其子域、以 `.local` 结尾的主机名。此检查不会在本机解析普通域名。受控客户端支持在线设置和重置 `SafeSocks`、`TestSocks`、`ClientRejectInternalAddresses`，整批变更从下一次目标检查生效，不关闭已建立的连接。配置文件中这三个选项的无效布尔值会报错。

通过 `SETEVENTS CONF_CHANGED` 订阅已提交的配置变更。每条命令产生至多一条多行事件，重复的单值键只报告最终值，`SocksPort` 变更报告整组。设置失败或值没有变化时不发事件。可用另一个已认证连接监听，收到的变更顺序与提交顺序相同。

`GETINFO config/names` 列出受控客户端可查询的标准配置和类型。部分选项只能在启动时指定。`GETINFO config/defaults` 返回 gotor 内置默认值，省略文件路径和依赖其他配置的选项。`GETCONF HiddenServiceOptions` 按配置中的顺序返回静态洋葱服务的目录、端口和相关设置，也可单独查询 `HiddenServicePort`。临时服务仍通过 `GETINFO onions/current` 或 `onions/detached` 查询。

`GETINFO status/bootstrap-phase` 和 `SETEVENTS STATUS_CLIENT` 提供启动进度。请求共识期间为 20，取得目录信息后为 75，至少一条通用电路开放后才报告 100。目录暂时不可用时会退避重试。Go 库通过 `StartControlled` 采用该模式，原有 `Start` 保留同步初始化行为。

联网验收可设置环境变量 `TOR_INTEGRATION_TEST=1`，运行 `go test -tags=integration -count=1 -run '^TestRealControlledClient$' ./integration`。测试由 bine 启动独立客户端，自动发现 SOCKS 地址，经该代理访问 Tor Project 并检查 `IsTor`。

支持控制器传入 `--Key Value` 或 `--Key=Value`。配置 `ControlPort auto`、`SocksPort auto` 时由内核在监听时选择端口。`GETCONF` 保留 `auto`，`GETINFO net/listeners/control` 和 `net/listeners/socks` 返回实际监听地址。监听失败会向启动者报告错误。

`ControlPortWriteToFile` 可指向控制器预建的空文件。控制口写入 `PORT=地址:端口`，正常退出时只删除本进程写入且内容未变的记录。支持认证后的 `TAKEOWNERSHIP` 和 `DROPOWNERSHIP`。任一仍持有所有权的连接断开时触发退出，其他连接放弃所有权不会影响它。已认证的长连接不因空闲 30 秒断开。

客户端的 ControlPort 和 ControlSocket 等待控制器先发送 `PROTOCOLINFO 1`，连接后不主动发送问候行。认证方法和 Cookie 路径在同一条 AUTH 行中返回。口令使用带双引号的字符串或十六进制编码。成功的 `GETINFO` 在所有数据行后返回 `250 OK`。

直接使用 Go 控制库时，`control.NewTorServer` 采用上述格式。原有 `NewServer*` 构造函数保留旧的问候行和应答格式。已通过本机 TCP 上的 bine 控制器测试 SAFECOOKIE、HASHEDPASSWORD 和连续查询。

即使 DataDirectory 是相对路径，控制器收到的 Cookie 文件名也是绝对路径。认证后发送 `SIGNAL SHUTDOWN` 或 `SIGNAL HALT` 会让命令行程序清理资源并退出，兼容 `INT` 和 `TERM` 别名。当前两种信号共用关闭流程。

### 流和电路管理

认证后通过 `GETINFO stream-status` 或 `SETEVENTS STREAM` 获取流编号。它在同一进程中连续分配，与电路内部的流号分开。SOCKS 出口请求从建流开始可见，HTTP CONNECT 和洋葱服务拨号在远端确认连接后可见。

按 [Tor 控制命令](https://spec.torproject.org/control-spec/commands.html#closestream) 发送 `CLOSESTREAM <流编号> 6` 关闭指定连接。缺少参数返回 512，编号不存在或原因超出字节范围返回 552，已接受关闭返回 250。控制器可从 CLOSED 事件看到本地原因，向远端发送的结束消息使用 [通用原因](https://spec.torproject.org/tor-spec/closing-streams.html)。开启联网验收时可运行 `TestRealControlledClose` 检查事件、状态和应用端断开。

通过 `GETINFO circuit-status` 查询电路，发送 `CLOSECIRCUIT <电路编号> IfUnused` 只关闭空闲电路。仍有流占用时也会返回 250，可用状态列表确认电路是否保留。移除 `IfUnused` 会强制关闭电路及其连接。Conflux 的两条路径一并检查和释放，拆除后通过 `SETEVENTS CIRC` 可收到带有 `REASON=REQUESTED` 的关闭事件。

### 地址映射

认证后发送 `MAPADDRESS alias.test=target.test` 即可改变后续 SOCKS 和 HTTP CONNECT 的目标。发送 `MAPADDRESS alias.test=alias.test` 删除。可用 `0.0.0.0`、`::0` 和 `.` 请求分配 IPv4、IPv6 或以 `.virtual` 结尾的主机名。控制连接断开后映射继续有效，进程退出后清空。

通过 `GETINFO address-mappings/control` 查询控制器设置的映射，另有 `config`、`cache` 和 `all` 分类。仅支持精确主机映射，忽略大小写，最多查找 16 次。循环、未分配的虚拟地址和已经删除的虚拟地址在本地拒绝。映射后的实际目标仍需通过 SafeSocks 和内网策略检查。

启用 `AutomapHostsOnResolve 1` 后，匹配后缀的域名在本地分配虚拟地址。命令行 SOCKS5 RESOLVE 默认优先分配 IPv6 虚拟地址。仅使用 IPv4 的应用应配置 `NoIPv6Traffic NoPreferIPv6Automap`。单独指定 `NoIPv6Traffic` 时，默认分配的 IPv6 虚拟地址会被入口拒绝，返回状态码 4。DNSPort 的 A 和 AAAA 分别分配 IPv4 和 IPv6。自动分配的地址可经 SOCKS5 RESOLVE_PTR 查询，也可用于 SOCKS 和 HTTP CONNECT。DNS 回复的 TTL 为零，映射保留到显式删除或进程退出。当前不支持 `.exit` 选路，未显式改写的 `.exit` 请求在本地拒绝。

```text
AutomapHostsOnResolve 1
AutomapHostsSuffixes .onion
DNSPort 127.0.0.1:5353
```

以上配置只影响发送给 gotor 的请求。应用需要将域名解析交给该 DNSPort 或 SOCKS5 RESOLVE，并把后续连接也交给代理。不要直接连接虚拟 IP。

## 已识别并尽量生效的 torrc 键

| 键 | 行为 |
|----|------|
| SocksPort [addr:]port \| auto \| 0 \| unix:/path [Isolate*] | 可重复并混用 TCP 与 Unix 地址，所有监听共用连接上限。Unix 套接字默认权限 0600，行内 `GroupWritable` 或全局 `UnixSocksGroupWritable 1` 时为 0660。路径已存在时拒绝覆盖 |
| ControlPort / ControlSocket | **默认 0 不监听**；显式开启后默认 CookieAuthentication + `control_auth_cookie` 0600；unix socket `chmod 0600` |
| DataDirectory / CacheDirectory | 状态与目录缓存 |
| PidFile | 启动写、停止删 |
| RunAsDaemon | Unix re-exec；Windows 警告 |
| ClientOnly | 与 ExitRelay/ORPort 冲突则拒绝 |
| DisableNetwork | 受控客户端仅保留控制口，可动态启停网络。原有库 Start 模式保留本地监听，不拉共识、不建路 |
| HTTPTunnelPort | HTTP CONNECT，经电路转发；`unix:` 监听；复用 SafeSocks/RejectInternal/MapAddress；**RELAY_CONNECTED 成功后才 200**；失败 403/502/504；非回环绑定告警。不接受 GET（curl 对 HTTPS 会自动 CONNECT） |
| DNSPort | UDP DNS，优先处理本地映射，其他域名经 RELAY_RESOLVE，禁止本机 DNS，非回环绑定告警 |
| CookieAuthentication / CookieAuthFile | `control_auth_cookie` 0600 |
| HashedControlPassword | RFC2440 S2K |
| ClientUseIPv4 / ClientUseIPv6 / ClientPreferIPv6ORPort | 解析入库 |
| MapAddress / VirtualAddrNetworkIPv4 / VirtualAddrNetworkIPv6 | 静态地址与控制口共享，虚拟网段前缀长度上限分别为 16 和 104 |
| AutomapHostsOnResolve / AutomapHostsSuffixes | 默认关闭。后缀以逗号分隔，单个点匹配全部普通域名。修改配置后重启生效 |
| ClientOnionAuthDir | 加载 `*.auth_private` |
| SafeSocks / TestSocks / ClientRejectInternalAddresses | SOCKS 与 HTTPTunnel 拒绝 IP 字面量 / 记录 / 拒绝内网 |
| CircuitPadding / ReducedCircuitPadding / ConnectionPadding | 解析并接到已有 padding 开关 |
| SocksTimeout / FallbackDir / UseDefaultFallbackDirs / AvoidDiskWrites | 解析；FallbackDir 接到目录权威列表 |
| Log / LogLevel | 级别与可选 file |
| UseBridges / Bridge / ClientTransportPlugin | **仅解析**，无 PT 生产路径 |
| ExitNodes / EntryNodes / Exclude* / StrictNodes | 解析入库（选路接线持续完善） |
| HiddenServiceDir / Port / Version / MaxStreams / MaxStreamsCloseCircuit | 启动托管洋葱服务并按电路限制并发流数 |
| ORPort / Nickname / ContactInfo / Address | 中继身份与宣告地址；`ORPort` 必须 >0 才能当中继 |
| ExitRelay / ExitPolicy / ReduceExitPolicy / IPv6Exit | **ExitRelay 1 启用出口**；策略顺序匹配，无匹配默认 accept（C Tor）；`DefaultCLIConfig()` 默认 ExitRelay=0 |
| ExitPolicyRejectPrivate | 默认 1：拒绝 RFC1918/环回/链路本地/CGN/文档网段等 |
| ExitPolicyRejectLocalInterfaces | 默认 1：拒绝本机网卡地址 |
| DirPort / DirCache | 解析；DirCache 尽量用 CacheDirectory 落盘文件应答 BEGIN_DIR / 明文 DirPort |
| MyFamily / FamilyID | 解析；MyFamily 写入描述符 `family` 行 |
| RelayBandwidthRate/Burst、BandwidthRate/Burst | 接到出口数据面令牌桶 |
| TransPort / NATDPort | 非 0 拒绝启动（未实现） |
| %include / Include | 递归包含；通配符词法排序；目录忽略点文件 |
| 引号值 | `DataDirectory "/path with spaces"` |

## DataDirectory（C Tor 同名）

- `lock`（flock；占用则退出）
- `state` 按 [Tor 入口状态格式](https://spec.torproject.org/guard-spec/appendices.html) 保存默认入口组，读取时优先于 `guard_state.json`。共识中的 Base64 身份转成 40 位十六进制的 `rsa_id`。写回时保留其他入口组及扩展字段。普通电路和 Conflux 首条路径复用同一入口，第二条路径单独筛选并记录入口。入口不支持 Conflux 时优先保留入口，回退到普通电路。
- 设置 `GOTOR_TEST_TOR` 为官方 Tor 可执行文件路径后，运行 `go test -count=1 ./pkg/path -run '^TestGuardStateOfficialRoundTrip$'` 可用临时目录验证官方程序离线读取和写回合成入口记录。该测试不验证完整入口轮换算法。
- `control_auth_cookie`
- `keys/`（`--keygen` / `--list-fingerprint`；可读 C Tor `secret_id_key` / `ed25519_master_id_secret_key` / `secret_onion_key_ntor`）
- HiddenServiceDir 支持 C Tor v3 身份与旧版 gotor 身份，见下文
- CacheDirectory：`cached-certs`（DataDirectory，既有）、`cached-microdesc-consensus`（验签成功后原子写；启动再验签，过期不用）、`cached-microdescs` + `cached-microdescs.new`（`@last-listed`；哈希前去掉 `@` 行）

### 洋葱服务身份目录

以 `DisableNetwork 1` 启动时，仍会为配置了 `HiddenServicePort` 的目录创建或校验身份，多个端口共享同一目录。可从新目录的 `hostname` 读取地址。离线模式不建立介绍点、不发布描述符。`--verify-config` 只验配置，不创建服务身份。

通过 torrc 新建的服务使用 C Tor v3 的二进制密钥格式，生成 `hs_ed25519_secret_key`、`hs_ed25519_public_key` 和 `hostname`。读取已有目录时会校验密钥头、长度和已有公钥、地址的一致性。无法识别私钥或仅残留公钥、地址、旧状态时，启动会失败并保留原文件。不要同时用两个进程托管同一身份。

旧版 gotor 的十六进制身份和配套 `hs_ntor_secret_key` 继续可读，不自动迁移。Go 库直接调用 `NewService` 时，可设置 `ServiceConfig.TorKeyFormat` 选择新目录格式。旧版 `LoadIdentityKey` 和 `ExportKeys` 需要原始种子，不适用于官方扩展身份。备份时请保护整个目录。

本地复测可将 `GOTOR_TEST_TOR` 设为官方 Tor 可执行文件的绝对路径，再运行 `go test ./pkg/onion -run '^TestOfficialTorServiceIdentity$' -count=1`。使用 C Tor 0.4.9.18 已验证双方能读取对方生成的身份并得到相同地址。测试使用临时目录并设置 `DisableNetwork 1`，不涉及公网发布。

## 中继 / 出口（PARTIAL）

`ORPort > 0` 启用中继。`ExitRelay 1` 且 `ORPort > 0` 时作为出口：执行 ExitPolicy、处理 RELAY_BEGIN/DATA/END/RESOLVE，描述符写入真实 accept/reject。`ExitRelay 1` 且 `ORPort==0` 拒绝启动。策略最终等价 `reject *:*` 时仍启动，但不会放行常见端口（权威不会给 Exit flag）。

`DefaultCLIConfig()` **默认不打开** ExitRelay。未经验证的真网权威收录不得宣称 WORKING。
