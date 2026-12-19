// Foreground-only Windows Raw Input timing. No HID writes, hooks or keyboard registration.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

public sealed class V6SIntervals : Form
{
    [StructLayout(LayoutKind.Sequential)]
    struct Device { public IntPtr handle; public uint type; }
    [StructLayout(LayoutKind.Sequential)]
    struct Registration { public ushort page, usage; public uint flags; public IntPtr window; }
    [DllImport("user32.dll", SetLastError=true)]
    static extern uint GetRawInputDeviceList([Out] Device[] data, ref uint count, uint bytes);
    [DllImport("user32.dll", EntryPoint="GetRawInputDeviceInfoW", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern uint GetRawInputDeviceInfo(IntPtr device, uint cmd, StringBuilder data, ref uint size);
    [DllImport("user32.dll", SetLastError=true)]
    static extern bool RegisterRawInputDevices(Registration[] items, uint count, uint bytes);
    [DllImport("user32.dll", SetLastError=true)]
    static extern uint GetRawInputData(IntPtr raw, uint cmd, IntPtr buf, ref uint size, uint headerSize);

    const uint Error = 0xffffffff;
    const int Warmup = 2, Seconds = 8;
    static readonly uint Header = (uint)(8 + 2 * IntPtr.Size);
    static readonly Regex Id = new Regex(
        @"VID_(3554&PID_F51[57]|395A&PID_000[BC])(?:&MI_[0-9A-F]{2})?(?:&COL[0-9A-F]{2})?\b",
        RegexOptions.IgnoreCase);

    sealed class Source {
        public readonly string Name;
        public readonly List<long> Times = new List<long>(90000);
        public Source(string name) { Name = name; }
    }

    static Dictionary<IntPtr, Source> Devices() {
        var result = new Dictionary<IntPtr, Source>();
        uint count = 0, sz = (uint)Marshal.SizeOf(typeof(Device));
        if (GetRawInputDeviceList(null, ref count, sz) == Error) throw new Win32Exception();
        var list = new Device[count];
        if (GetRawInputDeviceList(list, ref count, sz) == Error) throw new Win32Exception();
        for (int i = 0; i < count; ++i) {
            if (list[i].type != 0) continue;
            uint n = 0;
            IntPtr handle = list[i].handle;
            if (GetRawInputDeviceInfo(handle, 0x20000007, null, ref n) == Error || n == 0) continue;
            var path = new StringBuilder((int)n + 1);
            if (GetRawInputDeviceInfo(handle, 0x20000007, path, ref n) == Error) continue;
            var match = Id.Match(path.ToString());
            if (match.Success) result[handle] = new Source(match.Value.ToUpperInvariant());
        }
        return result;
    }

    const string Fields = "interface,target_hz,motion_events,span_s,mean_event_hz,p50_us,p95_us,p99_us,p999_us,max_us,over_1.5T,over_2T,over_5ms,over_20ms";
    static double Q(double[] x, double q) { return x[(int)Math.Ceiling(x.Length*q)-1]; }
    static string Summary(Source s, int rate, long freq) {
        var t = s.Times;
        if (t.Count < 2 || t[t.Count-1] <= t[0]) return null;
        double period = 1000000.0/rate, span = (double)(t[t.Count-1]-t[0])/freq;
        var gaps = new double[t.Count-1];
        int late=0, twice=0, five=0, twenty=0;
        for (int i=0; i<gaps.Length; i++) {
            double dt = gaps[i] = (t[i+1]-t[i])*1000000.0/freq;
            if (dt > 1.5*period) ++late;
            if (dt > 2*period) ++twice;
            if (dt > 5000) ++five;
            if (dt > 20000) ++twenty;
        }
        Array.Sort(gaps);
        return string.Format(CultureInfo.InvariantCulture,
            "{0},{1},{2},{3:F3},{4:F1},{5:F1},{6:F1},{7:F1},{8:F1},{9:F1},{10},{11},{12},{13}",
            s.Name, rate, t.Count, span, gaps.Length/span, Q(gaps,.5), Q(gaps,.95),
            Q(gaps,.99), Q(gaps,.999), gaps[gaps.Length-1], late, twice, five, twenty);
    }

    readonly string folder;
    readonly ComboBox rates = new ComboBox();
    readonly Button start = new Button(), save = new Button();
    readonly Label status = new Label();
    readonly TextBox view = new TextBox();
    readonly Timer timer = new Timer();
    readonly Stopwatch watch = new Stopwatch();
    Dictionary<IntPtr,Source> sources;
    IntPtr buffer;
    string csv;
    int rate, errors;
    bool active;

    V6SIntervals(string output) {
        folder = output;
        SuspendLayout();
        Text = "V6S  |  移动事件间隔";
        Font = new Font("Microsoft YaHei UI", 10);
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(705, 435);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        var info = new Label();
        info.SetBounds(20,16,665,55);
        info.Text = "选驱动中已设的回报率（Hz），这里只用它计算阈值。点击开始后持续匀速画圈 10 秒。\r\n前 2 秒预热，后 8 秒计时。切换窗口会取消本次测试。";
        rates.SetBounds(20,78,115,34);
        rates.DropDownStyle = ComboBoxStyle.DropDownList;
        foreach (int v in new int[]{125,250,500,1000,2000,4000,8000}) rates.Items.Add(v);
        rates.SelectedIndex = 3;
        start.SetBounds(154,75,137,36);
        start.Text = "开始测量";
        start.Click += delegate { if (active) Finish(true); else Begin(); };
        save.SetBounds(304,75,150,36);
        save.Text = "保存本次摘要";
        save.Enabled = false;
        save.Click += delegate {
            try {
                Directory.CreateDirectory(folder);
                string file = Path.Combine(folder, DateTime.Now.ToString("yyyyMMdd-HHmmss-fff")+".csv");
                using (var stream = new FileStream(file, FileMode.CreateNew, FileAccess.Write))
                using (var w = new StreamWriter(stream, Encoding.UTF8)) w.Write(csv);
                status.Text = "已保存至 measurements 文件夹  " + Path.GetFileName(file);
                save.Enabled = false;
            } catch (Exception ex) { status.Text = ex.Message; }
        };
        status.SetBounds(20,127,666,30);
        status.Text = "只测本窗口收到的移动事件。数据按接口分开统计。";
        view.SetBounds(20,160,665,195);
        view.Multiline = true; view.ReadOnly = true; view.ScrollBars = ScrollBars.Vertical;
        view.Text = "支持旧通道 3554:F515 / F517 和新通道 395A:000B / 000C。\r\n只保留间隔摘要，不保存按键、移动方向、轨迹或序列号。";
        var note = new Label();
        note.SetBounds(20,369,665,60);
        note.Text = "间隔包含 Windows 调度和移动速度的影响。长间隔不能直接换算为空口丢包或端到端延迟。\r\n测试时保持移动，避免抬鼠。请用相同 DPI 和动作比较有线与无线。";
        Controls.AddRange(new Control[]{info, rates, start, save, status, view, note});
        timer.Interval = 100;
        timer.Tick += delegate {
            double t = watch.Elapsed.TotalSeconds;
            if (t >= Warmup + Seconds) Finish(false);
            else status.Text = (t < Warmup ? "预热中，开始画圈   " : "计时中，保持移动   ")
                + (Warmup + Seconds - t).ToString("F1") + " 秒后结束";
        };
        Deactivate += delegate { if (active) Finish(true); };
        FormClosing += delegate { if (active) Finish(true); };
        ResumeLayout(true);
    }

    void Begin() {
        try {
            sources = Devices();
            if (sources.Count == 0) { status.Text="未检测到匹配的 USB 鼠标接口。"; return; }
            rate = (int)rates.SelectedItem;
            var input = new Registration { page=1, usage=2, flags=0, window=Handle };
            if (!RegisterRawInputDevices(new[]{input},1,(uint)Marshal.SizeOf(input))) throw new Win32Exception();
            buffer = Marshal.AllocHGlobal(128);
            active = true; errors = 0; rates.Enabled = save.Enabled = false;
            start.Text = "取消";
            view.Text = "请保持本窗口处于前台。";
            watch.Restart(); timer.Start();
        } catch (Exception ex) { status.Text=ex.Message; }
    }

    static void Record(IntPtr data, Dictionary<IntPtr,Source> targets, long time) {
        if (Marshal.ReadInt32(data) != 0) return;
        Source s;
        if (targets.TryGetValue(Marshal.ReadIntPtr(data,8),out s)
            && (Marshal.ReadInt16(data,(int)Header)&1)==0
            && (Marshal.ReadInt32(data,(int)Header+12)!=0 ||
                Marshal.ReadInt32(data,(int)Header+16)!=0)) s.Times.Add(time);
    }

    protected override void WndProc(ref Message m) {
        if (active && m.Msg == 0x00FF && m.WParam == IntPtr.Zero) {
            long t = watch.ElapsedTicks;
            if (t >= Warmup*Stopwatch.Frequency && t < (Warmup+Seconds)*Stopwatch.Frequency) {
                uint size=128;
                uint got=GetRawInputData(m.LParam,0x10000003,buffer,ref size,Header);
                if (got==Error || got<Header+24) errors++;
                else Record(buffer,sources,t);
            }
        }
        base.WndProc(ref m);
    }

    void Finish(bool cancel) {
        active=false; timer.Stop(); watch.Stop();
        var remove = new Registration { page=1, usage=2, flags=1, window=IntPtr.Zero };
        bool released=RegisterRawInputDevices(new[]{remove},1,(uint)Marshal.SizeOf(remove));
        Marshal.FreeHGlobal(buffer); buffer=IntPtr.Zero;
        rates.Enabled = true; start.Text = "开始测量";
        view.Clear();
        var lines = new List<string>();
        if (!cancel && released && errors==0) {
            foreach (Source s in sources.Values) {
                string line=Summary(s,rate,Stopwatch.Frequency);
                if (line==null) continue;
                string[] a=line.Split(',');
                lines.Add(line);
                view.AppendText(a[0]+"    "+a[2]+" 个移动事件，跨度 "+a[3]+" s\r\n"
                    +"平均 "+a[4]+" Hz    中位 "+a[5]+" µs    P99 "+a[7]+" µs    P99.9 "+a[8]+" µs\r\n"
                    +"超过 2 个周期 "+a[11]+" 次    超过 5 ms "+a[12]+" 次    最长 "+a[9]+" µs\r\n");
                if (s.Times[s.Times.Count-1]-s.Times[0] < 7*Stopwatch.Frequency || s.Times.Count < 1000)
                    view.AppendText("移动时间或样本偏少，建议重测。\r\n");
            }
        }
        sources.Clear();
        csv = Fields+"\r\n"+string.Join("\r\n",lines)+"\r\n";
        save.Enabled = lines.Count != 0;
        status.Text = !released ? "接口注销失败，请关闭窗口。" :
            cancel ? "已取消，未保存数据。" : errors>0 ? "读取出错，请重测。" :
            lines.Count==0 ? "未检测到足够的移动，请检查设备或移动速度。" : "已完成，摘要仅在点击保存后写入磁盘。";
    }

    public static void Check() {
        var s = new Source("test");
        var targets = new Dictionary<IntPtr,Source>();
        targets.Add(new IntPtr(12),s);
        IntPtr data = Marshal.AllocHGlobal(128);
        try {
            Marshal.Copy(new byte[128],0,data,128);
            Marshal.WriteIntPtr(data,8,new IntPtr(12));
            Record(data,targets,1); // stationary
            Marshal.WriteInt32(data,(int)Header+12,-5);
            Record(data,targets,2);
            Marshal.WriteInt16(data,(int)Header,1);
            Record(data,targets,3); // absolute motion
            Marshal.WriteInt16(data,(int)Header,0);
            Marshal.WriteIntPtr(data,8,new IntPtr(13));
            Record(data,targets,4); // another device
            Marshal.WriteIntPtr(data,8,new IntPtr(12));
            Marshal.WriteInt32(data,1);
            Record(data,targets,5); // not a mouse
            if (s.Times.Count!=1 || s.Times[0]!=2) throw new Exception("Filter test failed");
            s.Times.Clear();
        } finally { Marshal.FreeHGlobal(data); }
        for (long t=0;t<=1000000;t+=125) s.Times.Add(t);
        if (Summary(s,8000,1000000)!="test,8000,8001,1.000,8000.0,125.0,125.0,125.0,125.0,125.0,0,0,0,0")
            throw new Exception("Regular stream test failed");
        s.Times.Add(1000500);
        if (!Summary(s,8000,1000000).EndsWith(",500.0,1,1,0,0"))
            throw new Exception("Gap test failed");
        Console.WriteLine("Synthetic filter and interval tests passed. Matched raw mouse collections:");
        foreach (var d in Devices().Values) Console.WriteLine(d.Name);
    }
    public static void Open(string folder) {
        Application.EnableVisualStyles();
        using (var form = new V6SIntervals(folder)) form.ShowDialog();
    }
}
