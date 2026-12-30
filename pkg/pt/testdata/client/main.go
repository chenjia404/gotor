// 用独立的 Go 子进程覆盖跨平台启动、握手与退出流程。
package main

import (
	"fmt"
	"time"
)

func main() {
	fmt.Println("VERSION 1")
	fmt.Println("CMETHOD obfs4 socks5 127.0.0.1:9999")
	fmt.Println("CMETHODS DONE")
	time.Sleep(time.Minute)
}
