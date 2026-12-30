package control

import (
	"fmt"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
)

// 这两项已是控制协议的默认行为，旧控制器仍可能显式请求启用。
var controlFeatures = []string{"VERBOSE_NAMES", "EXTENDED_EVENTS"}

// configCatalog 由提供配置目录的受控客户端实现。
type configCatalog interface {
	ConfigCatalog(defaults bool) string
}

func (s *Server) handleUseFeature(conn *connection, args []string) {
	if !conn.isAuthenticated() {
		conn.writeReply(514, "Authentication required")
		return
	}
	for _, feature := range args {
		if !slices.Contains(controlFeatures, strings.ToUpper(feature)) {
			conn.writeReply(552, fmt.Sprintf("Unrecognized feature %q", feature))
			return
		}
	}
	conn.writeReply(250, "OK")
}

// 仅通过有效用户编号查询名称，避免用未经核实的环境变量标识运行用户。
func processUser() string {
	uid := os.Geteuid()
	if uid < 0 {
		return ""
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil || strings.ContainsAny(u.Username, "\r\n") {
		return ""
	}
	return u.Username
}

// info/names 的每行包含键名和说明。带星号的前缀需要控制器补充参数。
const infoNames = `version 软件版本
address-mappings/all 当前地址映射
address-mappings/control 控制器添加的映射
address-mappings/config 配置中的映射
address-mappings/cache 缓存的映射
traffic/read 入口连接累计接收字节数
traffic/written 入口连接累计发送字节数
status/bootstrap-phase 最近一次启动进度
status/circuit-established 当前是否有已建立的电路
status/enough-dir-info 是否有足够的目录信息
status/circuits 活跃电路数
status/circuit-builds 建路次数
status/circuit-build-success 建路成功次数
status/circuit-build-failure 建路失败次数
status/guards/active 活跃入口数量
status/guards/confirmed 已确认入口数量
status/connection-attempts 连接尝试次数
status/uptime 运行秒数
config-file 配置文件路径
config-text 当前配置文本
net/listeners/socks SOCKS 监听地址
net/listeners/control 控制口监听地址
net/listeners/httptunnel HTTP 隧道监听地址
net/listeners/dns DNS 监听地址
net/listeners/or 中继监听地址
net/listeners/dir 目录监听地址
circuit-status 电路状态
stream-status 流状态
ns/all 共识中的中继状态
ns/id/* 按身份查询中继状态
ns/name/* 按昵称查询中继状态
md/all 本地微描述符
md/id/* 按身份查询微描述符
md/name/* 按昵称查询微描述符
desc/id/* 按身份查询服务器描述符
dir/status-vote/current/consensus-microdesc 已验签的微描述符共识
onions/current 当前控制连接持有的临时服务
onions/detached 已分离的临时服务
process/pid 进程编号
process/uid 有效用户编号
process/user 有效用户名
process/descriptor-limit 进程可用文件描述符上限
info/names 可查询的信息键
events/names 可订阅的事件
features/names 可请求的控制协议特性
signal/names 可识别的信号`

func (s *Server) getInfoNames() string {
	if s.torProtocol {
		if _, ok := s.clientGetter.GetConfig().(configCatalog); ok {
			return infoNames + "\nconfig/names 可查询的配置及其类型\nconfig/defaults 内置配置默认值"
		}
		return infoNames
	}
	// 保留旧库入口的单行格式及不带星号的前缀。
	var keys []string
	for line := range strings.SplitSeq(infoNames, "\n") {
		key, _, _ := strings.Cut(line, " ")
		keys = append(keys, strings.TrimSuffix(key, "*"))
	}
	return strings.Join(keys, " ")
}
