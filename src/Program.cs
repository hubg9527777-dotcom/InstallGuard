// Program.cs - entry point / CLI dispatch for InstallGuard.exe
using System;
using System.ServiceProcess;
using System.Threading;

namespace InstallGuard
{
    internal static class Program
    {
        static int Main(string[] args)
        {
            string cmd = args.Length==0?"help":args[0].ToLowerInvariant();
            if(cmd!="--service") try { Console.OutputEncoding = new System.Text.UTF8Encoding(false); } catch { }
            try
            {
                switch (cmd)
                {
                    case "--service":
                        ServiceBase.Run(new GuardService());
                        return 0;
                    case "selftest":
                        return SelfTest.Run();
                    case "help": case "-h": case "--help": case "/?":
                        PrintHelp();
                        return 0;
                }

                if (!Commands.IsAdmin())
                {
                    Console.Error.WriteLine("需要管理员权限：请在“以管理员身份运行”的命令提示符中执行（或使用 install.bat）。");
                    return 5;
                }

                using (var gate = OperationGate.Enter())
                {
                    if ((cmd=="disable"||cmd=="allow-ext"||cmd=="import-ext") && State.Load().Browser && !State.Load().Srp)
                    { Console.Error.WriteLine("统一版请使用受密码保护的管理界面或扩展授权入口。"); return 2; }
                switch (cmd)
                {
                    case "install": return Commands.Install(args);
                    case "uninstall": return Commands.Uninstall(args);
                    case "init": case "show-secret": case "show-secret-raw":
                    case "set-password": case "set-password-stdin": case "clear-password": case "verify":
                        Console.Error.WriteLine("统一授权不提供本机密钥显示、重置或命令行验证码检查。请由管理员在部署时配置。"); return 2;
                    case "maintenance-recover": return args.Length==2?Maintenance.Recover(args[1]):2;
                    case "apply": if(Maintenance.Pending){Console.Error.WriteLine("请先恢复维护模式");return 1;} return Commands.Apply();
                    case "status": return Commands.Status();
                    case "enable": if(Maintenance.Pending)Maintenance.End(); return Commands.SetEnabled(true);
                    case "disable": if(Maintenance.Pending)Maintenance.End(); return Commands.SetEnabled(false);
                    case "scan": return Commands.Scan();
                    case "list-ext": return Commands.ListExt();
                    case "allow-ext": if(Maintenance.Pending){Console.Error.WriteLine("请先恢复维护模式");return 1;} return Commands.AllowExt(args);
                    case "revoke-ext": if(Maintenance.Pending){Console.Error.WriteLine("请先恢复维护模式");return 1;} return Commands.RevokeExt(args);
                    case "import-ext": if(Maintenance.Pending){Console.Error.WriteLine("请先恢复维护模式");return 1;} return Commands.ImportExt();
                    default:
                        Console.Error.WriteLine("未知命令: " + cmd);
                        PrintHelp();
                        return 1;
                }
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("错误: " + ex.Message);
                Log.Error("CLI " + cmd + ": " + ex);
                return 1;
            }
        }

        static void PrintHelp()
        {
            Console.WriteLine(@"InstallGuard V1.0.0 - 内部管理命令（普通使用请打开主界面）

用法: InstallGuard.exe <命令>   (除 selftest/help 外都需要管理员权限)

部署
  scan                    安装前先运行：列出可能受影响的程序
  install --trial [--no-srp] [--no-browser]
                          安装并启动服务，生成 TOTP 密钥；--no-srp 只管浏览器扩展
  uninstall [--purge]     停止并删除服务、移除所有限制；--purge 同时删除密钥与配置
授权码
  管理员通过统一管理界面部署独立密码和 TOTP 密钥；本机不提供密钥显示命令。
浏览器扩展
  import-ext              扫描本机现有 Chrome/Edge/Brave 扩展并全部加入允许列表（仅在确认已有扩展可信后执行）
  allow-ext <ID|商店链接> / revoke-ext <ID> / list-ext
维护
  apply                   立即重新应用所有策略（不自动覆盖外部策略）
  status                  查看状态
  enable / disable        总开关：disable 会撤销所有限制但保留服务（排障用）
  selftest                运行内置自测（TOTP 标准测试向量等，不需要管理员）

配置文件目录: %ProgramData%\InstallGuard\  (blocked_paths.txt / exceptions.txt / allowed_extensions.txt / state.ini / audit.log)");
        }
    }
}
