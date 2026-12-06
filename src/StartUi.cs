using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace InstallGuard {
    // Explicit administrator-launched product entry. Never used as a service or logon task.
    internal static class StartUi {
        static string BuildFacts(string directory){
            try{
                if(String.IsNullOrEmpty(directory))return "";
                string full=Path.GetFullPath(directory), parent=Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)).TrimEnd('\\');
                string name=Path.GetFileName(full);Guid id;
                if(!String.Equals(Path.GetDirectoryName(full),parent,StringComparison.OrdinalIgnoreCase)||!name.StartsWith("InstallGuard-Bootstrap-",StringComparison.Ordinal)||!Guid.TryParseExact(name.Substring("InstallGuard-Bootstrap-".Length),"N",out id))return "";
                string file=Path.Combine(full,"build-log.txt");
                if((File.GetAttributes(full)&FileAttributes.ReparsePoint)!=0||!File.Exists(file)||(File.GetAttributes(file)&FileAttributes.ReparsePoint)!=0||new FileInfo(file).Length>2*1024*1024)return "";
                var facts=new StringBuilder();int count=0;
                foreach(string line in File.ReadLines(file)){
                    var match=System.Text.RegularExpressions.Regex.Match(line,@"(?:error CS[0-9]{4}|\[STEP=[A-Z0-9_]+\]|CORE_SELFTEST_EXIT=[0-9]+|passed=[0-9]+ failed=[0-9]+)");
                    if(match.Success){facts.AppendLine(match.Value);if(++count>=100)break;}
                }
                return facts.ToString();
            }catch{return "";}
        }
        [STAThread]
        static int Main(string[] args) {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (args.Length != 0) { ChineseDialog.Show("启动参数无效。", "启动未完成"); return 1; }
            string root = AppDomain.CurrentDomain.BaseDirectory;
            string diagnostic = "";
            int exitCode = -1;
            try {
                if (!File.Exists(Path.Combine(root, "Run-InstallGuard.bat")) || !File.Exists(Path.Combine(root, "Start-Protected.ps1")))
                    throw new FileNotFoundException();
                var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/d /c Run-InstallGuard.bat") {
                    WorkingDirectory = root, UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8
                };
                info.EnvironmentVariables["IG_GUI_LAUNCH"] = "1";
                using (var p = Process.Start(info)) {
                    if (p == null) throw new IOException();
                    // Drain both streams concurrently. A resumed manager can outlive the shell,
                    // so do not wait indefinitely for inherited pipe handles to close.
                    var stdout = p.StandardOutput.ReadToEndAsync();
                    var stderr = p.StandardError.ReadToEndAsync();
                    p.WaitForExit();
                    Task.WaitAll(new Task[] { stdout, stderr }, 2000);
                    string output = stdout.Status == TaskStatus.RanToCompletion ? stdout.Result : "";
                    bool recovered = false;
                    using (var reader = new StringReader(output)) {
                        string line;
                        while ((line = reader.ReadLine()) != null) {
                            if (line.StartsWith("IG_GUI_DIAGNOSTIC=", StringComparison.Ordinal))
                                diagnostic = line.Substring("IG_GUI_DIAGNOSTIC=".Length);
                            if (line == "IG_GUI_RECOVERED=1") recovered = true;
                        }
                    }
                    exitCode = p.ExitCode;
                    if (p.ExitCode == 0) {
                        if (recovered) ChineseDialog.Show("旧版保护已恢复。请重新打开 InstallGuard。", "恢复完成");
                        return 0;
                    }
                    if (p.ExitCode == 2) return 2;
                }
            } catch (Exception) { /* Do not display raw exceptions, command lines or credentials. */ }
            string detail = "请确认已完整解压官方软件包。若旧版保护未清理，请使用恢复工具。";
            if (!String.IsNullOrWhiteSpace(diagnostic)) detail += "\n\n诊断目录：" + diagnostic + "\n请提供其中的 build-log.txt。";
            else detail += "\n如仍无法启动，请运行 Start.bat 进行诊断，并保留 build-log.txt 或恢复报告。";
            string report = ErrorReport.Save(root,"启动失败","退出代码："+exitCode+"\r\n"+BuildFacts(diagnostic)+"\r\n详细构建日志请查看错误窗口所示受保护目录。");
            detail += report == null ? "\n无法在安装包目录保存错误报告。" : "\n错误报告："+report;
            ChineseDialog.Show(detail, "启动未完成", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return 1;
        }
    }
}
