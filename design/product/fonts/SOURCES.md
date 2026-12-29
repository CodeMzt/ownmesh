# 字体来源

本带字体的导出页内嵌两份简体中文字体子集。源字体均依 SIL 开源字体许可证 1.1 分发，版权与保留字体名见同目录许可文件。

- [Noto Sans SC](https://github.com/google/fonts/tree/main/ofl/notosanssc) 2.004-H2，取自 Google Fonts 的 [NotoSansSC[wght].ttf](https://raw.githubusercontent.com/google/fonts/main/ofl/notosanssc/NotoSansSC%5Bwght%5D.ttf)。原始文件 SHA-256 为 `a3041811a78c361b1de50f953c805e0244951c21c5bd412f7232ef0d899af0da`。许可见 [sans-OFL.txt](sans-OFL.txt)。
- [Noto Serif SC](https://github.com/google/fonts/tree/main/ofl/notoserifsc) 2.003-H1，取自 Google Fonts 分发的 [SemiBold](https://fonts.gstatic.com/s/notoserifsc/v36/H4cyBXePl9DZ0Xe7gG9cyOj7uK2-n-D2rd4FY7RcrCWv.ttf)。原始文件 SHA-256 为 `a296d053443fb478924d9d7ef3b57054ac791acab0b1f48f56e1028478911562`。许可见 [serif-OFL.txt](serif-OFL.txt)。

## 离线打包

直接打开源码或按默认参数运行 [export.py](../export.py) 时，使用系统字体。制作带字体的试用版时，将上方两份原件分别保存为 `sans-full.ttf` 与 `serif-full.ttf`，放在仓库外同一目录。安装 `fonttools` 和 `brotli` 后，在 `design/product` 中执行以下命令。本轮使用 fontTools 4.69.1 和 Brotli 1.2.1。

```sh
python export.py OwnMesh.html Compare.html --fonts /path/to/fonts
```

导出工具先校验原件 SHA-256，再按样片文字及可打印 ASCII 裁剪并复核字形。黑体保留 400 至 600 可变字重，宋体保留 600。WOFF2 与两份许可证直接写入导出页，源码树不存字体二进制。自定义名称和输入的其他字符由系统字体补足。界面不联网获取字体。
