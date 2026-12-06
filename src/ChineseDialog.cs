using System;
using System.Drawing;
using System.Windows.Forms;

namespace InstallGuard {
    // Product-owned dialogs: never rely on the Windows display language for buttons.
    internal static class ChineseDialog {
        public static DialogResult Show(string text,string title="InstallGuard",MessageBoxButtons buttons=MessageBoxButtons.OK,MessageBoxIcon icon=MessageBoxIcon.None,MessageBoxDefaultButton defaultButton=MessageBoxDefaultButton.Button1){return Show(null,text,title,buttons,icon,defaultButton);}
        public static DialogResult Show(IWin32Window owner,string text,string title="InstallGuard",MessageBoxButtons buttons=MessageBoxButtons.OK,MessageBoxIcon icon=MessageBoxIcon.None,MessageBoxDefaultButton defaultButton=MessageBoxDefaultButton.Button1){
            if(buttons!=MessageBoxButtons.OK&&buttons!=MessageBoxButtons.OKCancel&&buttons!=MessageBoxButtons.YesNo)throw new ArgumentException("不支持的对话框按钮");
            bool two=buttons!=MessageBoxButtons.OK;
            using(var f=new Form()){
                f.Text="InstallGuard";f.Font=new Font("Microsoft YaHei UI",10F);f.AutoScaleMode=AutoScaleMode.Font;
                f.FormBorderStyle=FormBorderStyle.FixedDialog;f.MaximizeBox=false;f.MinimizeBox=false;f.ShowInTaskbar=false;
                f.StartPosition=owner==null?FormStartPosition.CenterScreen:FormStartPosition.CenterParent;f.BackColor=Color.White;
                const int width=500;var bodyFont=f.Font;
                string message=text??"";int needed=TextRenderer.MeasureText(message,bodyFont,new Size(width-48,10000),TextFormatFlags.WordBreak|TextFormatFlags.TextBoxControl).Height;
                int bodyHeight=Math.Max(65,Math.Min(300,needed+18));int height=bodyHeight+116;
                f.ClientSize=new Size(width,height);
                var header=new Label{Text=title,Left=24,Top=18,Width=452,Height=32,Font=new Font(f.Font.FontFamily,15F,FontStyle.Bold),ForeColor=Color.FromArgb(25,35,48)};f.Controls.Add(header);
                var body=new TextBox{Text=message,Left=24,Top=56,Width=452,Height=bodyHeight,Multiline=true,ReadOnly=true,BorderStyle=BorderStyle.None,BackColor=Color.White,ForeColor=Color.FromArgb(51,65,85),TabStop=false,ScrollBars=needed+18>300?ScrollBars.Vertical:ScrollBars.None};f.Controls.Add(body);
                var yes=new Button{Text=buttons==MessageBoxButtons.YesNo?"是":"确定",DialogResult=buttons==MessageBoxButtons.YesNo?DialogResult.Yes:DialogResult.OK,Left=two?236:348,Top=bodyHeight+70,Width=128,Height=36,FlatStyle=FlatStyle.Flat,BackColor=Color.FromArgb(17,17,17),ForeColor=Color.White,UseVisualStyleBackColor=false};yes.FlatAppearance.BorderSize=0;f.Controls.Add(yes);
                Button no=null;if(two){no=new Button{Text=buttons==MessageBoxButtons.YesNo?"否":"取消",DialogResult=buttons==MessageBoxButtons.YesNo?DialogResult.No:DialogResult.Cancel,Left=374,Top=bodyHeight+70,Width=102,Height=36};f.Controls.Add(no);f.CancelButton=no;}
                else f.CancelButton=yes;
                var initial=two&&defaultButton==MessageBoxDefaultButton.Button2?no:yes;f.AcceptButton=initial;f.Shown+=delegate{initial.Focus();};
                DialogResult result=owner==null?f.ShowDialog():f.ShowDialog(owner);
                if(two&&result!=DialogResult.OK&&result!=DialogResult.Yes)return no.DialogResult;
                return two?result:DialogResult.OK;
            }
        }
    }

    internal static class ErrorReport {
        [System.Runtime.InteropServices.DllImport("advapi32.dll",SetLastError=true)]
        [return:System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        static extern bool GetTokenInformation(IntPtr token,int type,out IntPtr data,int length,out int returned);
        [System.Runtime.InteropServices.DllImport("kernel32.dll",SetLastError=true)]
        static extern bool CloseHandle(IntPtr handle);
        static bool Admin(System.Security.Principal.WindowsIdentity id) { return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator); }
        static string WritePlain(string directory,string contents) {
            if(String.IsNullOrWhiteSpace(directory)||directory.Length>1024)return null;
            string full=System.IO.Path.GetFullPath(directory);
            if(full.Length<3||full[1]!=':'||full.IndexOf(':',2)>=0||!System.IO.Directory.Exists(full))return null;
            for(string x=full;!String.IsNullOrEmpty(x);x=System.IO.Path.GetDirectoryName(x))
                if((System.IO.File.GetAttributes(x)&System.IO.FileAttributes.ReparsePoint)!=0)return null;
            string path=System.IO.Path.Combine(full,"InstallGuard-错误报告-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+"-"+Guid.NewGuid().ToString("N")+".txt");
            using(var stream=new System.IO.FileStream(path,System.IO.FileMode.CreateNew,System.IO.FileAccess.Write,System.IO.FileShare.Read))
            using(var writer=new System.IO.StreamWriter(stream,new System.Text.UTF8Encoding(true)))writer.WriteLine(contents);
            return path;
        }
        // Only export a bounded diagnostic summary; never export secrets or raw process command lines.
        public static string Save(string directory,string category,string detail) {
            try {
                string text="InstallGuard V1.0.0\r\n时间："+DateTime.Now.ToString("o")+"\r\n错误类别："+category+"\r\n"+(detail??"");
                if(text.Length>32768)text=text.Substring(0,32768);
                using(var current=System.Security.Principal.WindowsIdentity.GetCurrent()) {
                    if(current.IsSystem)return null;
                    if(!Admin(current))return WritePlain(directory,text);
                    IntPtr token;int length;
                    if(!GetTokenInformation(current.Token,19,out token,IntPtr.Size,out length)||token==IntPtr.Zero)return null;
                    try {using(var limited=new System.Security.Principal.WindowsIdentity(token)) {
                        if(limited.IsSystem||Admin(limited)||!limited.User.Equals(current.User))return null;
                        using(var context=limited.Impersonate())return WritePlain(directory,text);
                    }} finally { CloseHandle(token); }
                }
            } catch { return null; }
        }
    }
}
