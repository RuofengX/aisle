# 虚拟网卡落地为 TUN；全平台；硬件载体走 sans-IO 线协议

三层虚拟网络以操作系统 TUN 虚拟网卡落地，v1 支持 Linux、macOS、Windows。自带载体为 TCP、QUIC 与本机 IPC。串口、I2C 等硬件不进内核专属适配，而是以 sans-IO 的线协议 + 字节流/数据包流 trait 进入 v1，未来新增硬件只需实现该 trait。虚拟地址的 64 位网络前缀在建网时确定，后 64 位由公钥派生。
