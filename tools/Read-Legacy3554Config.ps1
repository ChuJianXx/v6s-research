# Read-only 3554 Compx/MOUSE HUB configuration dumper.
# Research prototype. The live response parser is not validated and no verified
# configuration dump has been obtained. Use -SelfTest for software-only checks.
#
# Safety boundary
# - Exact normal-mode identities only: 3554:F515 or 3554:F517.
# - Exact FF02/usage 02 management collection with report ID 8.
# - Report size must be 17 bytes including the report ID.
# - Sends only 0x0808 read frames, addresses 0..0xE7 by default.
# - Never sends 0x07 write, 0x09 reset-default, boot/reset, erase or upgrade commands.
# - A timeout closes the handle. No retry sends a different command.
[CmdletBinding()]
param(
    [switch]$SelfTest,
    [switch]$DebugInventory,
    [ValidateSet('mouse','receiver')][string]$Role,
    [string]$OutputPath,
    [int]$Start = 0,
    [int]$Length = 232,
    [int]$TimeoutMilliseconds = 1500
)
$ErrorActionPreference='Stop'
if (-not $OutputPath) {
    $OutputPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'audit\legacy-config-read.json'
}

if (-not ('Legacy3554ReadOnlyNative' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

public static class Legacy3554ReadOnlyNative {
    const uint DIGCF_PRESENT=0x2, DIGCF_DEVICEINTERFACE=0x10;
    const uint GENERIC_READ=0x80000000, GENERIC_WRITE=0x40000000, FILE_SHARE_READ=1, FILE_SHARE_WRITE=2, OPEN_EXISTING=3;
    [StructLayout(LayoutKind.Sequential)] struct InterfaceData { public int cbSize; public Guid guid; public int flags; public IntPtr reserved; }
    [StructLayout(LayoutKind.Sequential)] struct HidAttributes { public int Size; public ushort VendorID; public ushort ProductID; public ushort VersionNumber; }
    [DllImport("hid.dll")] static extern void HidD_GetHidGuid(out Guid guid);
    [DllImport("hid.dll",SetLastError=true)] static extern bool HidD_GetAttributes(SafeFileHandle handle, ref HidAttributes attr);
    [DllImport("hid.dll")] static extern bool HidD_GetPreparsedData(SafeFileHandle handle,out IntPtr data);
    [DllImport("hid.dll")] static extern bool HidD_FreePreparsedData(IntPtr data);
    [DllImport("hid.dll")] static extern int HidP_GetCaps(IntPtr data,IntPtr caps);
    [DllImport("setupapi.dll",SetLastError=true)] static extern IntPtr SetupDiGetClassDevs(ref Guid guid,string enumerator,IntPtr parent,uint flags);
    [DllImport("setupapi.dll",SetLastError=true)] static extern bool SetupDiEnumDeviceInterfaces(IntPtr set,IntPtr dev,ref Guid guid,uint index,ref InterfaceData data);
    [DllImport("setupapi.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr set,ref InterfaceData data,IntPtr detail,uint detailBytes,out uint required,IntPtr dev);
    [DllImport("setupapi.dll")] static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool WriteFile(SafeFileHandle handle,byte[] data,uint count,out uint written,IntPtr overlapped);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool ReadFile(SafeFileHandle handle,[Out]byte[] data,uint count,out uint read,IntPtr overlapped);

    public sealed class DeviceInfo { public string Id; public string Path; public ushort UsagePage; public ushort Usage; public ushort InputBytes; public ushort OutputBytes; public ushort ReportId; }
    static string Identity(ushort vid,ushort pid){return vid.ToString("X4")+":"+pid.ToString("X4");}
    public static List<DeviceInfo> Enumerate(){
        Guid guid;HidD_GetHidGuid(out guid);IntPtr set=SetupDiGetClassDevs(ref guid,null,IntPtr.Zero,DIGCF_PRESENT|DIGCF_DEVICEINTERFACE);
        if(set==new IntPtr(-1))throw new InvalidOperationException("HID interface enumeration failed");
        var result=new List<DeviceInfo>();
        try{for(uint i=0;;i++){
            var item=new InterfaceData();item.cbSize=Marshal.SizeOf(item);
            if(!SetupDiEnumDeviceInterfaces(set,IntPtr.Zero,ref guid,i,ref item)){if(Marshal.GetLastWin32Error()==259)break;continue;}
            uint need;SetupDiGetDeviceInterfaceDetail(set,ref item,IntPtr.Zero,0,out need,IntPtr.Zero);if(need<8||need>65536)continue;
            IntPtr detail=Marshal.AllocHGlobal((int)need);try{
                Marshal.WriteInt32(detail,IntPtr.Size==8?8:6);if(!SetupDiGetDeviceInterfaceDetail(set,ref item,detail,need,out need,IntPtr.Zero))continue;
                string path=Marshal.PtrToStringUni(IntPtr.Add(detail,4));using(SafeFileHandle h=CreateFile(path,0,FILE_SHARE_READ|FILE_SHARE_WRITE,IntPtr.Zero,OPEN_EXISTING,0,IntPtr.Zero)){
                    if(h.IsInvalid)continue;var idMatch=System.Text.RegularExpressions.Regex.Match(path,@"vid_([0-9a-f]{4})&pid_([0-9a-f]{4})",System.Text.RegularExpressions.RegexOptions.IgnoreCase);if(!idMatch.Success)continue;string id=(idMatch.Groups[1].Value+":"+idMatch.Groups[2].Value).ToUpperInvariant();if(id!="3554:F515"&&id!="3554:F517")continue;IntPtr prep;if(!HidD_GetPreparsedData(h,out prep))continue;IntPtr capMem=Marshal.AllocHGlobal(64);try{if(HidP_GetCaps(prep,capMem)<0)continue;result.Add(new DeviceInfo{Id=id,Path=path,UsagePage=(ushort)Marshal.ReadInt16(capMem,2),Usage=(ushort)Marshal.ReadInt16(capMem,0),InputBytes=(ushort)Marshal.ReadInt16(capMem,4),OutputBytes=(ushort)Marshal.ReadInt16(capMem,6),ReportId=8});}finally{Marshal.FreeHGlobal(capMem);HidD_FreePreparsedData(prep);}
                }
            }finally{Marshal.FreeHGlobal(detail);}
        }}finally{SetupDiDestroyDeviceInfoList(set);}return result;
    }
    static byte Checksum(byte[] p){int sum=8;for(int i=0;i<15;i++)sum=(sum+p[i])&255;return (byte)((0x55-sum)&255);}
    public static byte[] Frame(int address,int length){var p=new byte[16];p[0]=8;p[1]=8;p[2]=0;p[3]=(byte)(address>>8);p[4]=(byte)address;p[5]=(byte)length;p[15]=Checksum(p);return p;}
    public static byte[] Read(DeviceInfo d,int address,int length,int timeoutMs){
        if(d.UsagePage!=0xFF02||d.Usage!=2||d.InputBytes!=17||d.OutputBytes!=17||d.ReportId!=8)throw new InvalidOperationException("3554 management descriptor does not match read-only boundary");
        using(var h=CreateFile(d.Path,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,IntPtr.Zero,OPEN_EXISTING,0,IntPtr.Zero)){
            if(h.IsInvalid)throw new IOException("无法打开旧版管理接口");byte[] frame=Frame(address,length),outReport=new byte[17];outReport[0]=8;Buffer.BlockCopy(frame,0,outReport,1,16);uint written;if(!WriteFile(h,outReport,(uint)outReport.Length,out written,IntPtr.Zero)||written!=17)throw new IOException("只读命令发送失败，Win32="+Marshal.GetLastWin32Error()+"，已写入="+written);
            var task=Task.Run(()=>{byte[] input=new byte[17];uint read;if(!ReadFile(h,input,17,out read,IntPtr.Zero)||read!=17)throw new IOException("只读应答读取失败");return input;});if(!task.Wait(timeoutMs))throw new TimeoutException("旧设备只读 Flash 应答超时");byte[] r=task.Result;
            if(r[0]!=8||r[1]!=8||r[3]!=(byte)(address>>8)||r[4]!=(byte)address||r[5]!=length)
                throw new InvalidDataException("旧设备只读 Flash 应答字段不符，bytes="+BitConverter.ToString(r));
            int checksum=0;foreach(byte value in r)checksum=(checksum+value)&255;if(checksum!=0x55)throw new InvalidDataException("旧设备只读 Flash 应答校验不符，bytes="+BitConverter.ToString(r));
            var data=new byte[length];Buffer.BlockCopy(r,7,data,0,length);return data;
        }
    }
}
'@
}

function New-LegacyFrame([int]$Address,[int]$Length) {
    if($Address -lt 0 -or $Address -gt 0xFFFF -or $Length -lt 1 -or $Length -gt 10){throw '只读分块范围无效'}
    $p=[byte[]]::new(16);$p[0]=8;$p[1]=8;$p[2]=0;$p[3]=[byte]($Address -shr 8);$p[4]=[byte]$Address;$p[5]=[byte]$Length;$sum=8;for($i=0;$i -lt 15;$i++){$sum=($sum+$p[$i]) -band 255};$p[15]=[byte]((0x55-$sum)-band 255);return $p
}
if($SelfTest){
    $f=New-LegacyFrame 0 10;if($f[0] -ne 8 -or $f[1] -ne 8 -or $f[5] -ne 10 -or ((8+($f[0..14]|Measure-Object -Sum).Sum+$f[15])-band 255) -ne 85){throw 'Frame self-test failed'}
    $frameCount=0;$plannedBytes=0
    for($i=0;$i -lt 24;$i++){
        $n=if($i -eq 23){2}else{10}
        $frame=New-LegacyFrame ($i*10) $n
        if($frame.Length -ne 16 -or $frame[5] -ne $n){throw 'Read plan self-test failed'}
        $frameCount++;$plannedBytes+=$n
    }
    if($frameCount -ne 24 -or $plannedBytes -ne 232){throw 'Read plan coverage failed'}
    Write-Output ('Passed frame-only self-test. Requests='+$frameCount+'; ConfigBytes='+$plannedBytes+'. No device access.');return
}
if(-not $Role){throw 'Specify -Role mouse or receiver. Use -SelfTest for frame-only tests.'}
if($Start -lt 0 -or $Start -gt 0xE7 -or $Length -lt 1 -or $Length -gt 232 -or $Start+$Length -gt 232){throw '默认只允许读配置区 0..0xE7'}
$expected=if($Role -eq 'mouse'){'3554:F515'}else{'3554:F517'}
$allDevices=[Legacy3554ReadOnlyNative]::Enumerate()
if($DebugInventory){$allDevices|ForEach-Object {Write-Output ('DEV '+$_.Id+' page='+$_.UsagePage+' usage='+$_.Usage+' in='+$_.InputBytes+' out='+$_.OutputBytes+' rid='+$_.ReportId)}}
$devices=$allDevices|Where-Object {$_.Id -eq $expected -and $_.UsagePage -eq 0xFF02 -and $_.Usage -eq 2}
if($DebugInventory){$allDevices|ForEach-Object {Write-Output ('DEV '+$_.Id+' page='+$_.UsagePage+' usage='+$_.Usage+' in='+$_.InputBytes+' out='+$_.OutputBytes+' rid='+$_.ReportId)}}
if(@($devices).Count -ne 1){throw "未找到唯一的 $expected FF02/02 17B 管理接口"}
$all=[byte[]]::new($Length);$hash=New-Object Security.Cryptography.SHA256Managed
for($offset=0;$offset -lt $Length;$offset+=10){$n=[Math]::Min(10,$Length-$offset);$chunk=[Legacy3554ReadOnlyNative]::Read($devices[0],$Start+$offset,$n,$TimeoutMilliseconds);[Array]::Copy($chunk,0,$all,$offset,$n)}
$out=[pscustomobject]@{observed_utc=[DateTime]::UtcNow.ToString('o');role=$Role;usb_id=$expected;start=$Start;length=$Length;sha256=([BitConverter]::ToString($hash.ComputeHash($all))).Replace('-','').ToLowerInvariant();bytes=[Convert]::ToBase64String($all);scope='Read-only 0x0808 configuration-region dump. No write, reset, boot, erase or upgrade command.'}
$json=$out|ConvertTo-Json -Depth 5;$parent=Split-Path -Parent $OutputPath;if($parent){New-Item -ItemType Directory -Force -Path $parent|Out-Null};[IO.File]::WriteAllText($OutputPath,$json,[Text.UTF8Encoding]::new($false));$out|ConvertTo-Json -Depth 5
