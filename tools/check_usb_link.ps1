# Windows USB hub inventory for Scyrox only. Never open a HID device.
# CM_Get_Device_Interface_ListW returns the interface for the matching parent hub.
# IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX is a read-only query to that hub.
# No USB control request is constructed. Exclude serial numbers and instance paths.
[CmdletBinding()]
param([switch]$SelfTest)

$ErrorActionPreference = 'Stop'
if (-not ('ScyroxLink' -as [type])) {
Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.ComponentModel;
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;

public static class ScyroxLink {
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern uint CM_Get_Device_Interface_List_SizeW(out uint size,ref Guid type,string instance,uint flags);
    [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern uint CM_Get_Device_Interface_ListW(ref Guid type,string instance,[Out]char[] paths,uint size,uint flags);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sec, uint create, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool DeviceIoControl(SafeFileHandle h,uint ioctl,byte[] input,uint ilen,[Out]byte[] output,uint olen,out uint n,IntPtr ov);

    public static byte[] Query(string hub,uint port) {
        if(port==0 || port>255) throw new ArgumentException("Invalid hub port");
        Guid type=new Guid("F18A0E88-C30C-11D0-8815-00A0C906BED8");
        uint n;
        uint err=CM_Get_Device_Interface_List_SizeW(out n,ref type,hub,0);
        if(err!=0 || n<2 || n>65536) throw new Exception("No present parent hub interface: "+err);
        char[] buf=new char[n];
        err=CM_Get_Device_Interface_ListW(ref type,hub,buf,n,0);
        string[] paths=new String(buf).Split(new char[]{'\0'},StringSplitOptions.RemoveEmptyEntries);
        if(err!=0 || paths.Length!=1) throw new Exception("Ambiguous hub interface");
        // Zero desired access. Query uses FILE_ANY_ACCESS. No write permission.
        using(SafeFileHandle handle=CreateFile(paths[0],0,3,IntPtr.Zero,3,0,IntPtr.Zero)){
            if(handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            byte[] io=new byte[4096];
            BitConverter.GetBytes(port).CopyTo(io,0);
            byte[] response=new byte[io.Length];
            if(!DeviceIoControl(handle,0x220448,io,(uint)io.Length,response,(uint)response.Length,out n,IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if(n<35 || n>response.Length || BitConverter.ToUInt32(response,0)!=port)
                throw new Exception("Invalid connection response");
            Array.Resize(ref response,(int)n);
            return response;
        }
    }
}
'@
}
function ConvertFrom-ScyroxHubReport {
    param([byte[]]$Data,[string]$Expected)
    # Windows usbioctl.h uses one-byte packing. Size without PipeList is 35.
    if ($Data.Length -lt 35 -or $Data[4] -ne 18 -or $Data[5] -ne 1 -or
        $Data[24] -ne 0 -or [BitConverter]::ToUInt32($Data,31) -ne 1) { throw 'No connected device or unexpected layout.' }
    $id = '{0:X4}:{1:X4}' -f [BitConverter]::ToUInt16($Data,12),[BitConverter]::ToUInt16($Data,14)
    if ($id -ne $Expected -or $id -notin @('3554:F515','3554:F517','395A:000B','395A:000C')) { throw 'USB device changed during query.' }
    $n = [BitConverter]::ToUInt32($Data,27)
    if ($n -gt 32 -or $Data.Length -lt 35+11*$n) { throw 'Unexpected pipe list size.' }
    $speed = [int]$Data[23]
    if($speed -notin 0,1,2,3) {throw 'Unknown speed code.'}
    $pipes = foreach($i in 0..([int]$n-1)) {
        if($n -eq 0) { break }
        $k = 35+11*$i
        if($Data[$k] -lt 7 -or $Data[$k+1] -ne 5) { throw 'Invalid endpoint descriptor.' }
        $addr = [int]$Data[$k+2]
        if(($Data[$k+3] -band 3) -ne 3 -or ($addr -band 128) -eq 0){ continue }
        $bi = [int]$Data[$k+6]
        if($bi -lt 1 -or ($speed -ge 2 -and $bi -gt 16)) {throw 'Invalid interrupt interval.'}
        $interval = if($speed -ge 2) {125 * (1 -shl ($bi-1))} else {1000*$bi}
        [pscustomobject]@{
            endpoint = '0x{0:X2}' -f $addr
            max_packet_bytes = ([BitConverter]::ToUInt16($Data,$k+4) -band 2047)
            bInterval = $bi
            descriptor_service_interval_us = $interval
        }
    }
    [pscustomobject]@{
        usb_id=$id
        bcd_device='{0:X4}' -f [BitConverter]::ToUInt16($Data,16)
        bcd_usb='{0:X4}' -f [BitConverter]::ToUInt16($Data,6)
        speed_ex=@('low','full','high_or_higher','super')[ $speed ]
        interrupt_in=@($pipes)
    }
}
if($SelfTest) {
    $test=[byte[]]::new(46)
    $test[4]=18; $test[5]=1; $test[12]=0x54; $test[13]=0x35
    $test[14]=0x17; $test[15]=0xF5; $test[23]=2; $test[27]=1; $test[31]=1
    $test[35]=7; $test[36]=5; $test[37]=130; $test[38]=3; $test[39]=64; $test[41]=1
    $x=ConvertFrom-ScyroxHubReport $test '3554:F517'
    if($x.interrupt_in[0].descriptor_service_interval_us -ne 125) { throw 'High-speed test failed.' }
    $test[23]=1
    $x=ConvertFrom-ScyroxHubReport $test '3554:F517'
    if($x.interrupt_in[0].descriptor_service_interval_us -ne 1000) { throw 'Full-speed test failed.' }
    $rejected=$false
    try { ConvertFrom-ScyroxHubReport $test '395A:000C' } catch {$rejected=$true}
    if(-not $rejected) { throw 'Expected mismatch rejection.' }
    Write-Output 'Passed simulated USB full/high-speed interval and identity tests.'
    return
}
$result=foreach($device in Get-PnpDevice -Class USB -PresentOnly) {
    if($device.InstanceId -notmatch '^USB\\VID_(3554)&PID_(F515|F517)\\' -and
       $device.InstanceId -notmatch '^USB\\VID_(395A)&PID_(000B|000C)\\') {continue}
    $expected='{0}:{1}' -f $Matches[1],$Matches[2]
    $properties=Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName DEVPKEY_Device_Parent,DEVPKEY_Device_Address
    $parent=($properties | Where-Object KeyName -eq DEVPKEY_Device_Parent).Data
    $address=($properties | Where-Object KeyName -eq DEVPKEY_Device_Address).Data
    if(-not $parent -or -not $address){ throw 'Cannot identify upstream hub or port.' }
    $data=[ScyroxLink]::Query($parent,$address)
    ConvertFrom-ScyroxHubReport $data $expected
}
[pscustomobject]@{
    scope='Current Windows hub connection, not packet timestamps or the rate in a historical capture. USB 2.0 EX speed code 2 also covers later speeds.'
    devices=@($result)
} | ConvertTo-Json -Depth 6
