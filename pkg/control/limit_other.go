//go:build !unix

package control

// 没有可查询的文件描述符软限制时报告未知。
func descriptorLimit() string { return "-1" }
