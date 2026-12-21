# 运维界面：单守护进程 + CLI + 本机控制接口，附三平台服务模板

部署形态是一个守护进程，`aisle` CLI 通过本机控制接口（JSON-RPC over Unix socket，Windows 为命名管道，不监听 TCP）查询与操作运行态；配置用 TOML。交付 Linux systemd、macOS launchd、Windows 服务模板与安装脚本。内嵌 Web 控制台不进内核，将来可作为应用层插件实现。理由：无中心网络没有自然位置的网络管理面板，运维界面只能落在本机守护进程上。
