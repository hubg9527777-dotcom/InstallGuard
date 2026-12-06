using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Threading;
using System.Diagnostics.Eventing.Reader;
using System.Collections.Generic;
namespace InstallGuard
{
    internal static class ClientProgram
    {
        [STAThread] static void Main(string[] args)
        {
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            if(args.Length==1 && args[0]=="--watch") { using(var ctx=new WatchContext())Application.Run(ctx); return; }
            string value=null; int mode=0;
            if(args.Length==1 && args[0]=="--extensions") { mode=1; }
            else if(args.Length==1 && args[0]=="--local-picker") { mode=2; }
            else if(args.Length==2 && args[0]=="--store-uri") { value=UiLogic.StoreUri(args[1]); if(value==null){ChineseDialog.Show("无法识别扩展商店链接。","InstallGuard");return;} mode=1; }
            else if(args.Length==2 && args[0]=="--local") {mode=2;value=args[1];}
            else if(args.Length==1 && !args[0].StartsWith("--")) value=args[0];
            else if(args.Length!=0) return;
            if(mode>0)Application.Run(new ExtensionMaintenanceForm());else Application.Run(new MainForm(mode,value));
        }
    }
    // All extension entry points use the same explicit maintenance authorization.
    // No automatic CRX installation and no misleading per-ID success message.
    internal sealed class ExtensionMaintenanceForm : Form
    {
        bool busy;
        public ExtensionMaintenanceForm(){
            Text="InstallGuard · 临时授权";Font=new Font("Microsoft YaHei UI",10F);AutoScaleMode=AutoScaleMode.Font;StartPosition=FormStartPosition.CenterScreen;FormBorderStyle=FormBorderStyle.FixedDialog;MaximizeBox=false;MinimizeBox=false;BackColor=Color.White;ClientSize=new Size(520,315);
            var title=new Label{Text="安装扩展需要授权",Left=20,Top=16,Width=480,Height=40,Font=new Font(Font.FontFamily,20,FontStyle.Bold)};Controls.Add(title);
            Controls.Add(new Label{Text="请先获得管理员授权，再回到浏览器安装扩展。到期自动恢复限制。",Left=20,Top=62,Width=480,Height=53});
            var five=new RadioButton{Text="5分钟（默认）",Left=20,Top=118,Width=225,Checked=true};var thirty=new RadioButton{Text="30分钟",Left=268,Top=118,Width=225};Controls.Add(five);Controls.Add(thirty);
            Controls.Add(new Label{Text="管理员密码或6位动态码",Left=20,Top=151,Width=480,Height=24});
            var code=new TextBox{Left=20,Top=180,Width=480,UseSystemPasswordChar=true,MaxLength=128};Controls.Add(code);
            var status=new Label{Text="",Left=20,Top=212,Width=480,Height=40};Controls.Add(status);
            var cancel=new Button{Text="取消",Left=20,Top=260,Width=145,Height=38,DialogResult=DialogResult.Cancel};var ok=new Button{Text="授权并继续",Left=300,Top=260,Width=200,Height=38,BackColor=Color.FromArgb(31,99,192),ForeColor=Color.White,FlatStyle=FlatStyle.Flat};Controls.Add(cancel);Controls.Add(ok);CancelButton=cancel;AcceptButton=ok;
            FormClosing+=delegate(object sender,FormClosingEventArgs e){if(busy)e.Cancel=true;};
            ok.Click+=async delegate{
                if(busy||String.IsNullOrWhiteSpace(code.Text)){status.Text="请输入授权码。";return;}
                string value=code.Text.Trim(),minutes=thirty.Checked?"30":"5";code.Clear();busy=true;ok.Enabled=cancel.Enabled=code.Enabled=five.Enabled=thirty.Enabled=false;status.Text="正在验证授权…";bool success=false;
                try{string reply=await Task.Run(()=>PipeClient.Send("MAINTSTART|"+minutes+"|"+Protocol.EncodeCode(value),5000));success=reply!=null&&reply.StartsWith("OK|ACTIVE:",StringComparison.Ordinal);
                    status.Text=success?"临时授权已开启。":reply!=null&&reply.StartsWith("ERR|",StringComparison.Ordinal)?reply.Substring(4):"授权未确认，请查看主界面状态。";
                }catch{status.Text="授权服务未响应，请查看主界面状态。";}
                finally{busy=false;ok.Enabled=cancel.Enabled=code.Enabled=five.Enabled=thirty.Enabled=true;}
                if(success){ChineseDialog.Show(this,"授权成功，请回到浏览器重新安装扩展。若仍被拦截，请重新加载浏览器策略或重新打开浏览器。新增扩展需管理员确认后保留。","授权成功");Close();}
            };
        }
    }
    internal sealed class MainForm : Form
    {
        readonly TabControl tabs=new TabControl(); readonly TextBox file=new TextBox(), store=new TextBox(), folder=new TextBox(), code=new TextBox();
        readonly Label detail=new Label(), status=new Label(); readonly Button confirm=new Button(); readonly Button cancel=new Button();
        readonly Button reloadPolicy=new Button(), maintenanceFallback=new Button(); string lastBrowser;
        string fileHash, selectedFile; bool busy;
        static Color Navy=Color.FromArgb(30,52,83), Blue=Color.FromArgb(29,93,190), Muted=Color.FromArgb(85,98,116);
        static Label LabelAt(string text,int x,int y,int w,int h) {return new Label{Text=text,Location=new Point(x,y),Size=new Size(w,h),ForeColor=Navy};}
        static Button ButtonAt(string text,int x,int y,int w,int h) {return new Button{Text=text,Location=new Point(x,y),Size=new Size(w,h)};}
        public MainForm(int mode,string value)
        {
            Text="InstallGuard · 安装授权"; StartPosition=FormStartPosition.CenterScreen; FormBorderStyle=FormBorderStyle.FixedDialog; MaximizeBox=false; MinimizeBox=false;
            Font=new Font("Microsoft YaHei UI",10F); AutoScaleMode=AutoScaleMode.Font; ClientSize=new Size(620,510); BackColor=Color.White;
            var heading=LabelAt("安装授权",24,16,560,36);heading.Font=new Font(Font.FontFamily,21,FontStyle.Bold);Controls.Add(heading);
            Controls.Add(LabelAt("请先确认安装对象，再输入管理人员提供的授权码。",25,59,570,26));
            tabs.SetBounds(24,96,572,151);tabs.TabPages.Add("安装软件");tabs.TabPages.Add("商店扩展");tabs.TabPages.Add("自研扩展（Chrome）");
            foreach(TabPage p in tabs.TabPages)p.BackColor=Color.White;
            AddPicker(tabs.TabPages[0],"要安装的 EXE / MSI 文件",file,"选择文件",delegate{using(var d=new OpenFileDialog{Filter="安装包 (*.exe;*.msi)|*.exe;*.msi"})if(d.ShowDialog(this)==DialogResult.OK)SetFile(d.FileName);});
            file.ReadOnly=true;
            AddPicker(tabs.TabPages[1],"官方商店链接或扩展 ID",store,"粘贴链接",delegate{try{if(Clipboard.ContainsText())store.Text=Clipboard.GetText();}catch(Exception ex){Say("无法读取剪贴板，请手动粘贴链接。",true);}});
            AddPicker(tabs.TabPages[2],"自研扩展文件夹（可选，安装时在 Chrome 中选择）",folder,"选择文件夹",delegate{using(var d=new FolderBrowserDialog{Description="选择要授权的自研扩展目录"})if(d.ShowDialog(this)==DialogResult.OK)folder.Text=d.SelectedPath;});folder.ReadOnly=true;
            tabs.TabPages[0].Controls.Add(LabelAt("授权只启动当前文件；安装器仍可能包含其他组件。",12,82,525,35));
            tabs.TabPages[1].Controls.Add(LabelAt("授权指定 ID 后，回到浏览器完成官方安装确认。",12,82,525,35));
            tabs.TabPages[2].Controls.Add(LabelAt("请先临时授权，再在 Chrome 中加载已解压的扩展程序。",12,82,525,36));
            Controls.Add(tabs); detail.SetBounds(25,254,570,34);detail.ForeColor=Muted;Controls.Add(detail);
            Controls.Add(LabelAt("授权码 / 密码",25,294,550,24));code.SetBounds(25,320,423,30);code.UseSystemPasswordChar=true;code.MaxLength=512;Controls.Add(code);
            var show=new CheckBox{Text="显示",Location=new Point(463,322),AutoSize=true};show.CheckedChanged+=delegate{code.UseSystemPasswordChar=!show.Checked;};Controls.Add(show);
            confirm.Text="授权并继续";confirm.SetBounds(404,367,192,40);confirm.BackColor=Blue;confirm.ForeColor=Color.White;confirm.FlatStyle=FlatStyle.Flat;confirm.Click+=async delegate{await Submit();};Controls.Add(confirm);AcceptButton=confirm;
            cancel.Text="取消";cancel.SetBounds(24,367,120,40);cancel.Click+=delegate{Close();};Controls.Add(cancel);CancelButton=cancel;
            status.SetBounds(25,416,570,44);status.ForeColor=Muted;Controls.Add(status);
            reloadPolicy.Text="打开浏览器政策页";reloadPolicy.SetBounds(24,466,270,32);reloadPolicy.Enabled=false;reloadPolicy.Click+=delegate{OpenPolicy();};Controls.Add(reloadPolicy);
            maintenanceFallback.Text="授权5分钟维护（备用）";maintenanceFallback.SetBounds(306,466,290,32);maintenanceFallback.Click+=async delegate{await StartShortMaintenance();};Controls.Add(maintenanceFallback);
            tabs.SelectedIndexChanged+=delegate{RefreshDetail();};store.TextChanged+=delegate{RefreshDetail();};folder.TextChanged+=delegate{RefreshDetail();};
            if(mode==0){tabs.TabPages.RemoveAt(2);tabs.TabPages.RemoveAt(1);reloadPolicy.Visible=false;maintenanceFallback.Visible=false;ClientSize=new Size(620,470);}
            tabs.SelectedIndex=mode;if(mode==0 && value!=null)SetFile(value);else if(mode==1)store.Text=value??"";else if(mode==2)folder.Text=value??"";RefreshDetail();
            Shown+=delegate{if(!String.IsNullOrEmpty(value))code.Focus();};FormClosing+=delegate(object sender,FormClosingEventArgs e){if(busy)e.Cancel=true;};
        }
        void AddPicker(TabPage p,string label,TextBox field,string action,EventHandler click){p.Controls.Add(LabelAt(label,12,12,525,25));field.SetBounds(12,42,397,28);p.Controls.Add(field);var b=ButtonAt(action,419,40,125,31);b.Click+=click;p.Controls.Add(b);}
        void SetFile(string p){fileHash=null;selectedFile=null;file.Text=p;try{p=Path.GetFullPath(p);string ext=Path.GetExtension(p).ToLowerInvariant();if(ext!=".exe"&&ext!=".msi")throw new IOException("只支持 EXE / MSI");fileHash=UiLogic.FileHash(p);selectedFile=p;file.Text=p;}catch(Exception e){Say("无法读取安装包，请确认文件存在且可访问。",true);}RefreshDetail();}
        void RefreshDetail(){confirm.Text=tabs.SelectedIndex==2?"授权5分钟维护":"授权并继续";maintenanceFallback.Visible=false;if(tabs.SelectedIndex==0)detail.Text=fileHash==null?"请选择一个安装包。":"已选择安装文件";else if(tabs.SelectedIndex==1){string id=ExtId.Normalize(store.Text);detail.Text=id==null?"粘贴浏览器扩展商店页面地址。":"扩展 ID："+id;}else detail.Text="授权后在浏览器中加载扩展。";}
        void Say(string s,bool error){status.ForeColor=error?Color.Firebrick:Color.ForestGreen;status.Text=s;}
        void SetBusy(bool b){busy=b;tabs.Enabled=!b;code.Enabled=!b;confirm.Enabled=!b;cancel.Enabled=!b;maintenanceFallback.Enabled=!b;Cursor=b?Cursors.WaitCursor:Cursors.Default;}
        async Task StartShortMaintenance(){
            if(busy)return;string value=code.Text.Trim();if(value.Length==0){Say("请输入独立密码或手机6位动态码。",true);code.Focus();return;}
            if(ChineseDialog.Show(this,"这是5分钟维护授权，不是仅允许当前扩展。期间可批量安装其他软件及扩展，到期自动恢复限制。确定开启？","管理员维护授权",MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.OK)return;
            SetBusy(true);code.Clear();try{
                string reply=await Task.Run(()=>PipeClient.Send("MAINTSTART|5|"+Protocol.EncodeCode(value),5000));
                if(reply!=null&&reply.StartsWith("OK|ACTIVE:",StringComparison.Ordinal)){
                    if(tabs.SelectedIndex==2){lastBrowser="chrome";reloadPolicy.Enabled=true;}
                    Say("维护已授权，请回到浏览器正常安装；到期恢复。",false);
                    ChineseDialog.Show(this,"维护已开启。商城扩展请返回商店正常安装；自研扩展请在 chrome://extensions 中开启开发者模式、加载已解压扩展。若开发者模式仍不可用，请在 chrome://policy 点击 Reload policies，再回到扩展页刷新。到期恢复安装限制；在管理窗口确认需保留的新增扩展。","5分钟维护");
                }else Say(reply!=null&&reply.StartsWith("ERR|",StringComparison.Ordinal)?reply.Substring(4):"维护未确认，请查看主界面状态。",true);
            }catch(Exception e){Say("临时授权未完成，请查看主界面状态。",true);}finally{if(!IsDisposed)SetBusy(false);}
        }
        async Task Submit()
        {
            if(busy)return; if(tabs.SelectedIndex==2){await StartShortMaintenance();return;} string secret=code.Text.Trim();if(secret.Length==0){Say("请输入授权码。",true);code.Focus();return;}
            int mode=tabs.SelectedIndex;string cmd=null, arg=null,url=null;
            if(mode==0){if(fileHash==null){Say("请选择有效安装包。",true);return;}cmd="RUNHASH";arg=fileHash+":"+selectedFile;}
            else if(mode==1){arg=ExtId.Normalize(store.Text);if(arg==null){Say("扩展链接或 ID 无效，请重新输入。",true);return;}cmd="EXT";if(UiLogic.ValidStore(store.Text.Trim()))url=new Uri(store.Text.Trim()).GetLeftPart(UriPartial.Path);lastBrowser=url!=null&&new Uri(url).Host=="microsoftedge.microsoft.com"?"edge":"chrome";bool external;string diag=BrowserPolicyDiagnosis(arg,lastBrowser,out external);ExtReport(arg,"BEFORE_GRANT\n"+diag);if(external){code.Clear();reloadPolicy.Enabled=true;Say("发现原有扩展禁止名单，未消耗授权码；请管理员核查政策页。",true);return;}}
            else return;
            SetBusy(true);code.Clear();Say("正在处理，请不要重复操作。",false);
            try {
                string request=cmd+"|"+arg+"|"+Protocol.EncodeCode(secret);string reply=await Task.Run(()=>PipeClient.Send(request,4000));code.Clear();
                if(reply==null||!reply.StartsWith("OK|",StringComparison.Ordinal)){Say(reply!=null&&reply.StartsWith("ERR|")?reply.Substring(4):"服务没有返回有效结果。",true);return;}
                if(mode==0){Say("已启动安装程序，请在安装窗口继续。",false);busy=false;Close();return;}
                if(mode==1){if(!reply.StartsWith("OK|POLICY_WRITTEN:"+arg+":",StringComparison.Ordinal)){Say("扩展策略回执与请求不匹配，请恢复后重试。",true);return;}lastBrowser=url!=null&&new Uri(url).Host=="microsoftedge.microsoft.com"?"edge":"chrome";reloadPolicy.Enabled=true;
                    bool externalAfter;ExtReport(arg,reply+"\n"+BrowserPolicyDiagnosis(arg,lastBrowser,out externalAfter));Say(externalAfter?"发现原有禁止策略，请管理员核查。":"指定 ID 策略已写入；若仍被拦截，请核查政策页或使用限时维护。",externalAfter);
                    if(url!=null&&url.IndexOfAny(new char[]{'"','\r','\n'})<0){string browser=lastBrowser=="edge"?FindEdge():FindChrome();if(browser!=null)Process.Start(new ProcessStartInfo(browser,"\""+url+"\""){UseShellExecute=false});else Say("请回到原商店页面刷新后确认安装。",false);}return;}
            }catch(Exception e){Say("操作未完成，请重新打开授权窗口后重试。",true);}finally{if(!IsDisposed)SetBusy(false);}
        }
        static string BrowserPolicyDiagnosis(string id,string browser,out bool explicitlyBlocked){
            explicitlyBlocked=false;var b=new System.Text.StringBuilder();
            string path=browser=="edge"?@"SOFTWARE\Policies\Microsoft\Edge":@"SOFTWARE\Policies\Google\Chrome";
            foreach(var hive in new[]{Microsoft.Win32.RegistryHive.LocalMachine,Microsoft.Win32.RegistryHive.CurrentUser})
            foreach(var view in new[]{Microsoft.Win32.RegistryView.Registry64,Microsoft.Win32.RegistryView.Registry32}){
                try{using(var root=Microsoft.Win32.RegistryKey.OpenBaseKey(hive,view))using(var key=root.OpenSubKey(path)){
                    b.Append(hive).Append('/').Append(view).Append(' ');
                    if(key==null){b.AppendLine("absent");continue;}
                    foreach(string name in new[]{"ExtensionInstallBlocklist","ExtensionInstallBlacklist","ExtensionInstallAllowlist","ExtensionInstallWhitelist","ExtensionInstallForcelist","ExtensionInstallSources"})using(var list=key.OpenSubKey(name)){
                        if(list==null)continue;bool exact=false,wildcard=false;foreach(string entry in list.GetValueNames()){string v=list.GetValue(entry) as string;exact|=String.Equals(v,id,StringComparison.Ordinal);wildcard|=v=="*";}
                        b.Append(name).Append(":exact=").Append(exact).Append(",wildcard=").Append(wildcard).Append(' ');
                        if((name=="ExtensionInstallBlocklist"||name=="ExtensionInstallBlacklist")&&exact)explicitlyBlocked=true;
                    }
                    object settings=key.GetValue("ExtensionSettings");string json=settings as string;
                    b.Append("ExtensionSettings_present=").Append(settings!=null).Append(" exact_ID_mentioned=").Append(json!=null&&json.IndexOf("\""+id+"\"",StringComparison.Ordinal)>=0).Append(" settings_subkey=");using(var subkey=key.OpenSubKey("ExtensionSettings"))b.Append(subkey!=null);
                    b.AppendLine();
                }}catch(Exception e){b.AppendLine("read_error="+e.GetType().Name);}
            }
            return b.ToString();
        }
        void ExtReport(string id,string result){/* No automatic legacy extension dump; normal UI uses maintenance authorization. */}
        void OpenPolicy(){try{
            string exe=lastBrowser=="edge"?FindEdge():FindChrome();string page=lastBrowser=="edge"?"edge://policy":"chrome://policy";
            if(exe==null){ChineseDialog.Show("请在对应浏览器打开 "+page+"，点击 Reload policies（重新加载政策）。");return;}
            Process.Start(new ProcessStartInfo(exe,page){UseShellExecute=false});
            if(tabs.SelectedIndex==2){ChineseDialog.Show(this,"在 chrome://policy 点击 Reload policies（重新加载政策），然后回到 chrome://extensions 刷新页面。开发者模式可以保持开启，安装新扩展前需获得授权。","刷新浏览器政策");return;}
            ChineseDialog.Show(this,"在政策页点击 Reload policies（重新加载政策），确认 ExtensionSettings 中的对应 ID 为 allowed。然后切回原安装页再次安装。不需要重新输入授权码。\n\n若仍被禁止，请导出政策页 JSON（检查是否含隐私信息）或保存 ExtensionSettings/Blocklist 的来源、状态截图，并附 IG-Extension-v073-*.txt。自研扩展请直接使用5分钟维护原生加载。","刷新浏览器政策");
        }catch(Exception ex){Say("无法打开浏览器策略页，请手动打开浏览器。",true);}}
        static string FindEdge(){foreach(string root in new string[]{Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)}){if(String.IsNullOrEmpty(root))continue;string p=Path.Combine(root,@"Microsoft\Edge\Application\msedge.exe");if(File.Exists(p))return p;}return null;}
        static string FindChrome(){var roots=new List<string>{Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)};
            // An elevated client must never start a browser from a user-writable path.
            using(var identity=System.Security.Principal.WindowsIdentity.GetCurrent())if(!new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            foreach(string root in roots){if(String.IsNullOrEmpty(root))continue;string p=Path.Combine(root,@"Google\Chrome\Application\chrome.exe");if(File.Exists(p))return p;}return null;}
    }
    // User-session event listener; never authorizes or runs an event path without an explicit code.
    internal sealed class WatchContext : ApplicationContext
    {
        readonly NotifyIcon tray; readonly System.Windows.Forms.Timer timer; readonly Form dispatcher; EventLogWatcher watcher; Mutex single; bool owns; MainForm current; DateTime last; string lastPath; int failed; bool exiting, checking;
        public WatchContext(){bool first;single=new Mutex(true,"Local\\InstallGuardWatch-"+Process.GetCurrentProcess().SessionId,out first);owns=first;
            dispatcher=new Form();var unused=dispatcher.Handle;
            tray=new NotifyIcon{Icon=SystemIcons.Shield,Text="InstallGuard",Visible=first};var menu=new ContextMenuStrip();menu.Items.Add("打开授权窗口",null,delegate{Open(0,null);});menu.Items.Add("退出本次提示（不解除策略）",null,delegate{ExitThread();});tray.ContextMenuStrip=menu;tray.DoubleClick+=delegate{Open(0,null);};
            timer=new System.Windows.Forms.Timer{Interval=15000};timer.Tick+=async delegate{if(checking||exiting)return;checking=true;try{string resp=await Task.Run(()=>PipeClient.Send("STATUS",1000));if(resp==null||!resp.Contains("enabled=1")){ExitThread();return;}failed=0;}catch{if(++failed>=2)ExitThread();}finally{checking=false;}};
            if(!first){dispatcher.BeginInvoke((Action)delegate{ExitThread();});return;}
            try{var query=new EventLogQuery("Application",PathType.LogName,"*[System[Provider[@Name='Microsoft-Windows-SoftwareRestrictionPolicies'] and (EventID=866)]]");watcher=new EventLogWatcher(query);watcher.EventRecordWritten+=OnEvent;watcher.Enabled=true;}
            catch{tray.ShowBalloonTip(5000,"InstallGuard","无法监听拦截事件，请使用右键授权安装。",ToolTipIcon.Warning);}
            timer.Start();
        }
        void OnEvent(object sender,EventRecordWrittenEventArgs e){if(e.EventRecord==null)return;using(var rec=e.EventRecord){try{string profile=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);string p=null;foreach(var prop in rec.Properties){string v=UiLogic.EventPath(prop.Value as string,profile);if(v!=null&&File.Exists(v))p=v;}if(p==null)return;string path=p;dispatcher.BeginInvoke((Action)delegate{if(current!=null&&!current.IsDisposed)return;if(path==lastPath&&(DateTime.UtcNow-last).TotalSeconds<20)return;lastPath=path;last=DateTime.UtcNow;Open(0,path);});}catch{}}}
        void Open(int mode,string path){if(current!=null&&!current.IsDisposed){current.Activate();return;}current=new MainForm(mode,path);current.Show();current.Activate();}
        protected override void ExitThreadCore(){if(exiting)return;exiting=true;timer.Stop();if(watcher!=null)watcher.Dispose();tray.Visible=false;tray.Dispose();if(current!=null&&!current.IsDisposed)current.Dispose();dispatcher.Dispose();if(owns)single.ReleaseMutex();single.Dispose();base.ExitThreadCore();}
    }
}
