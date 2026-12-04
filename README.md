# plutella.dec

离线解密 Project Sekai (PJSK) 安卓版的 `global-metadata.dat`，支持日服（JP）、国际服（EN）、韩服（KR）、港澳台服（TW）和国服（CN）。

## 使用

从同一版本的客户端提取 `global-metadata.dat` 和对应的 `.so` 文件。

| 类型 | 渠道 | `--variant` | `--lib` |
| --- | --- | --- | --- |
| 类日服 | 日服 & 国际服 | `jp` | `libil2cpp.so` |
| 类国服 | 国服 & 港澳台服 & 韩服 | `cn` | `libhhld-rt.so` |

将可执行文件和输入文件放在当前目录，按渠道运行对应的命令。

```sh

# 打开日志输出（可选）
# export RUST_LOG="info"

# 日服/国际服
./plutella_dec --variant jp --lib libil2cpp.so --input global-metadata.dat

# 国服/港澳台服/韩服
./plutella_dec --variant cn --lib libhhld-rt.so --input global-metadata.dat
```

默认输出到当前目录的 `global-metadata.dat.dec`。
可用 `--output` 指定其他路径。目标文件已存在时会被覆盖。

## 从源码构建

```sh
cargo build --locked --release
```

可执行文件位于 `target/release/`。