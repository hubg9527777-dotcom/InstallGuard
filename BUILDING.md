# InstallGuard V1.0.0 GitHub 构建与发布

固定仓库：https://github.com/hubg9527777-dotcom/InstallGuard

1. 将源码目录（含 `.github`、`.gitignore`、`.gitattributes`）提交至 main；不要提交部署日志、凭据、真实配置或本地生成的二进制。
2. `Windows build` 自动执行三组 Node 静态/模拟测试、C# 编译、核心自测、MSI 转发自测、六个 EXE 的文件版本检查、发布包内容和 SHA256 校验。构建使用 Windows x64，不启动真实保护；失败时查看 `Windows-build-log`，不得发布。
3. 成功后从对应 Actions 运行的 Artifacts 下载 `InstallGuard-v1.0.0-Windows-x64`，得到 ZIP 和 SHA256 文件。新发布 ZIP 的根目录包含 `Start-InstallGuard.exe`；普通启动无需打开 BAT。保留现有受保护源码快照构建、自测及恢复流程。
4. Windows 虚拟机验收：首先清理旧版，双击图形启动器并确认 UAC，检查有无持续黑窗、英文系统中文图形提示、最小化及关闭按钮（100%/125%/150% 缩放）；验证 EXE/MSI、已有商城及未打包扩展正常运行、未知商城及未打包扩展安装拦截、5/30分钟授权、到期未确认扩展不得获批、确认后扩展保留、浏览器重启及电脑重启、错误密码/正确密码清理和独立恢复。构建成功不代表实机验收通过。微软商城仍未全面覆盖。
5. 验收通过后，建立正式 Release 并上传 ZIP 和 SHA256。一般不要重用已经发布的版本号，推荐以后使用递增版本；相同 v1.0.0 不触发更新提醒。开发者如决定在首次发布阶段重新发布同一版本，必须确认旧 Release 可变、先备份旧资产及标签 SHA，再移除旧 Release 与远程 tag，随后以本次已验证构建的确切提交 SHA 创建 Release。不可变 Release 不允许重用已删除的标签。
6. GitHub Actions 固定官方完整 SHA、只读权限、不持久化 checkout 凭据、不自动发布。继续保持 MFA、秘密扫描、分支保护及发布权限管理。未使用 Authenticode 签名；固定 GitHub 地址与 SHA256 不等于发布者签名。

本地备选：Windows 可信目录中运行 Build-Release.bat。生成的 `dist` 软件包仅包含运行、构建、恢复和用户说明所需文件，不再打包历史安全报告及开发记录。历史开发记录应保存在开发者本地，不随公开源码或用户安装包上传。
