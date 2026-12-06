using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;
using InstallGuard;

// Non-elevated Explorer file association relay. No password or installer execution here.
internal static class MsiEntry {
    [STAThread] static int Main(string[] args) {
        if(args.Length==1 && args[0]=="--probe")return 73;
        if(args.Length==1 && args[0]=="--relay-selftest")return MsiRelay.SelfTest()?0:1;
        try {
            Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
            if(args.Length!=2 || (args[0]!="--msi-default" && args[0]!="--msi-open" && args[0]!="--msi-install"))
                throw new ArgumentException("MSI 授权入口参数无效。");
            string path=Path.GetFullPath(args[1]);
            if(path.Length<3||path[1]!=':'||path.IndexOf(':',2)>=0||path.IndexOfAny(new[]{'"','\r','\n','*','?'})>=0||!File.Exists(path)||!String.Equals(Path.GetExtension(path),".msi",StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("请选择有效的本地 MSI 安装文件。");
            string manager=Path.Combine(Path.GetDirectoryName(Application.ExecutablePath),"IGUnified.exe");
            if(!File.Exists(manager))throw new IOException("授权程序不存在，请使用恢复工具。");
            string relay=MsiRelay.Forward(path);
            if(relay==MsiRelay.Accepted)return 0;
            if(relay!=MsiRelay.Unavailable){ChineseDialog.Show("管理窗口正在处理其他请求，或未能确认请求送达。请查看授权窗口后再试。","安装授权");return 2;}
            var info=new ProcessStartInfo(manager,args[0]+" \""+path+"\""){UseShellExecute=true,Verb="runas",WorkingDirectory=Path.GetDirectoryName(manager)};
            using(var proc=Process.Start(info)){if(proc==null)throw new IOException("无法启动安装授权窗口。");}
            return 0;
        }catch(System.ComponentModel.Win32Exception ex){if(ex.NativeErrorCode==1223)return 2;ChineseDialog.Show("无法打开授权窗口，请重新打开 InstallGuard 后重试。","InstallGuard");return 1;}
        catch(Exception ex){ChineseDialog.Show("安装授权入口无法使用，请确认文件有效并重新打开 InstallGuard。","安装授权");return 1;}
    }
}
