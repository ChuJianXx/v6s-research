# Enumerate current V6S HID descriptors using zero-access handles.
# No input, output or feature reports are sent. Unique device paths are omitted.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if (-not ('V6SHidDescriptorInventory' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class V6SHidDescriptorInventory {
    [StructLayout(LayoutKind.Sequential)]
    struct InterfaceData { public int cbSize; public Guid guid; public int flags; public IntPtr reserved; }
    [DllImport("hid.dll")] static extern void HidD_GetHidGuid(out Guid guid);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr SetupDiGetClassDevs(ref Guid guid, string enumerator, IntPtr parent, uint flags);
    [DllImport("setupapi.dll", SetLastError=true)]
    static extern bool SetupDiEnumDeviceInterfaces(IntPtr set, IntPtr device, ref Guid guid, uint index, ref InterfaceData data);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr set, ref InterfaceData data, IntPtr detail, uint bytes, out uint needed, IntPtr device);
    [DllImport("setupapi.dll")] static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("hid.dll")] static extern bool HidD_GetPreparsedData(SafeFileHandle handle, out IntPtr data);
    [DllImport("hid.dll")] static extern bool HidD_FreePreparsedData(IntPtr data);
    [DllImport("hid.dll")] static extern int HidP_GetCaps(IntPtr data, IntPtr caps);
    [DllImport("hid.dll")] static extern int HidP_GetValueCaps(int type, IntPtr caps, ref ushort length, IntPtr data);
    [DllImport("hid.dll")] static extern int HidP_GetButtonCaps(int type, IntPtr caps, ref ushort length, IntPtr data);

    static string ReportIds(IntPtr data, IntPtr caps, int type) {
        int offset = type == 0 ? 46 : type == 1 ? 52 : 58;
        var ids = new SortedSet<int>();
        for (int kind=0; kind<2; kind++) {
            ushort n = (ushort)Marshal.ReadInt16(caps,offset+kind*2);
            if (n==0 || n>1024) continue;
            IntPtr values=Marshal.AllocHGlobal(n*72);
            try {
                int status=kind==0?HidP_GetButtonCaps(type,values,ref n,data):HidP_GetValueCaps(type,values,ref n,data);
                if(status<0) continue;
                for(int i=0;i<n;i++) ids.Add(Marshal.ReadByte(values,i*72+2));
            } finally { Marshal.FreeHGlobal(values); }
        }
        return String.Join(",",ids);
    }
    public static string[] Inspect() {
        Guid guid; HidD_GetHidGuid(out guid);
        IntPtr set=SetupDiGetClassDevs(ref guid,null,IntPtr.Zero,0x12);
        if(set==new IntPtr(-1)) throw new InvalidOperationException("Cannot enumerate HID descriptors");
        var rows=new List<string>();
        try {
            for(uint i=0;;i++) {
                var item=new InterfaceData();item.cbSize=Marshal.SizeOf(item);
                if(!SetupDiEnumDeviceInterfaces(set,IntPtr.Zero,ref guid,i,ref item)) {
                    if(Marshal.GetLastWin32Error()==259) break;
                    throw new InvalidOperationException("HID interface enumeration failed");
                }
                uint bytes; SetupDiGetDeviceInterfaceDetail(set,ref item,IntPtr.Zero,0,out bytes,IntPtr.Zero);
                if(bytes<8 || bytes>65536) continue;
                IntPtr detail=Marshal.AllocHGlobal((int)bytes);
                try {
                    Marshal.WriteInt32(detail,IntPtr.Size==8?8:6);
                    if(!SetupDiGetDeviceInterfaceDetail(set,ref item,detail,bytes,out bytes,IntPtr.Zero)) continue;
                    string path=Marshal.PtrToStringUni(IntPtr.Add(detail,4));
                    var match=System.Text.RegularExpressions.Regex.Match(path,@"vid_(3554)&pid_(f515|f517)|vid_(395a)&pid_(000b|000c)",System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                    if(!match.Success) continue;
                    string identity=System.Text.RegularExpressions.Regex.Match(path,@"vid_[0-9a-f]{4}&pid_[0-9a-f]{4}(?:&mi_[0-9a-f]{2})?(?:&col[0-9a-f]{2})?",System.Text.RegularExpressions.RegexOptions.IgnoreCase).Value.ToUpperInvariant();
                    using(SafeFileHandle handle=CreateFile(path,0,3,IntPtr.Zero,3,0,IntPtr.Zero)) {
                        if(handle.IsInvalid){rows.Add(identity+"|unavailable");continue;}
                        IntPtr data;
                        if(!HidD_GetPreparsedData(handle,out data)){rows.Add(identity+"|no-preparsed-data");continue;}
                        IntPtr caps=Marshal.AllocHGlobal(64);
                        try {
                            if(HidP_GetCaps(data,caps)<0) continue;
                            rows.Add(identity+"|"+((ushort)Marshal.ReadInt16(caps,2)).ToString("X4")+"|"+((ushort)Marshal.ReadInt16(caps,0)).ToString("X4")+"|"+
                                ((ushort)Marshal.ReadInt16(caps,4))+"|"+((ushort)Marshal.ReadInt16(caps,6))+"|"+((ushort)Marshal.ReadInt16(caps,8))+"|"+
                                ReportIds(data,caps,0)+"|"+ReportIds(data,caps,1)+"|"+ReportIds(data,caps,2));
                        } finally {Marshal.FreeHGlobal(caps);HidD_FreePreparsedData(data);}
                    }
                } finally {Marshal.FreeHGlobal(detail);}
            }
        } finally {SetupDiDestroyDeviceInfoList(set);}
        return rows.ToArray();
    }
}
'@
}
$rows = foreach ($line in [V6SHidDescriptorInventory]::Inspect()) {
    $parts = $line.Split('|')
    if ($parts.Length -lt 9) { [pscustomobject]@{interface=$parts[0];status=$parts[1]}; continue }
    [pscustomobject]@{
        interface=$parts[0]
        usage_page=$parts[1]
        usage=$parts[2]
        input_report_bytes=[int]$parts[3]
        output_report_bytes=[int]$parts[4]
        feature_report_bytes=[int]$parts[5]
        input_report_ids=$parts[6]
        output_report_ids=$parts[7]
        feature_report_ids=$parts[8]
    }
}
[pscustomobject]@{observed_utc=[DateTime]::UtcNow.ToString('o');scope='Current HID descriptor metadata. Zero-access handles. No report commands sent. Unique paths omitted.';interfaces=@($rows)} | ConvertTo-Json -Depth 5
