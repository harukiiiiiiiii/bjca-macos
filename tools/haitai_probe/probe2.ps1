<#
  haitai_probe.ps1 - 海泰 HaiKey (VID 5448) HID 帧探针 (只读)
  用法 (管理员 PowerShell):
      powershell -ExecutionPolicy Bypass -File .\probe.ps1
  输出: 屏幕 + 桌面 probe_log.txt
#>
$ErrorActionPreference = 'Stop'

$code = @'
using System;
using System.Text;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

public static class HaitaiProbe
{
    [StructLayout(LayoutKind.Sequential)]
    struct HIDD_ATTRIBUTES
    {
        public int Size;
        public ushort VendorID;
        public ushort ProductID;
        public ushort VersionNumber;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct HIDP_CAPS
    {
        public ushort Usage;
        public ushort UsagePage;
        public ushort InputReportByteLength;
        public ushort OutputReportByteLength;
        public ushort FeatureReportByteLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 17)]
        public ushort[] Reserved;
        public ushort NumberLinkCollectionNodes;
        public ushort NumberInputButtonCaps;
        public ushort NumberInputValueCaps;
        public ushort NumberInputDataIndices;
        public ushort NumberOutputButtonCaps;
        public ushort NumberOutputValueCaps;
        public ushort NumberOutputDataIndices;
        public ushort NumberFeatureButtonCaps;
        public ushort NumberFeatureValueCaps;
        public ushort NumberFeatureDataIndices;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct SP_DEVICE_INTERFACE_DATA
    {
        public int cbSize;
        public Guid InterfaceClassGuid;
        public int Flags;
        public IntPtr Reserved;
    }

    [DllImport("hid.dll", SetLastError = true)]
    static extern bool HidD_GetHidGuid(out Guid g);
    [DllImport("hid.dll", SetLastError = true)]
    static extern bool HidD_GetAttributes(IntPtr h, ref HIDD_ATTRIBUTES a);
    [DllImport("hid.dll", SetLastError = true)]
    static extern bool HidD_GetPreparsedData(IntPtr h, out IntPtr ppd);
    [DllImport("hid.dll", SetLastError = true)]
    static extern bool HidD_FreePreparsedData(IntPtr ppd);
    [DllImport("hid.dll", SetLastError = true)]
    static extern int HidP_GetCaps(IntPtr ppd, ref HIDP_CAPS caps);
    [DllImport("hid.dll", SetLastError = true)]
    static extern bool HidD_SetFeature(IntPtr h, byte[] buf, int len);
    [DllImport("hid.dll", SetLastError = true)]
    static extern bool HidD_GetFeature(IntPtr h, byte[] buf, int len);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr SetupDiGetClassDevs(ref Guid g, IntPtr enumPtr, IntPtr hwnd, int flags);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiEnumDeviceInterfaces(IntPtr di, IntPtr didd, ref Guid g, int idx, ref SP_DEVICE_INTERFACE_DATA did);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr di, ref SP_DEVICE_INTERFACE_DATA did, IntPtr detail, int size, out int req, IntPtr didd);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr di);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteFile(IntPtr h, byte[] buf, uint n, out uint written, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(IntPtr h, byte[] buf, uint n, out uint read, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CancelIoEx(IntPtr h, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, uint inSize, byte[] outBuf, uint outSize, out uint ret, IntPtr ov);

    static string Hex(byte[] b, int n)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < n && i < b.Length; i++) sb.Append(b[i].ToString("x2"));
        return sb.ToString();
    }

    static byte[] Frame(int rid, int len, byte[] apdu)
    {
        var buf = new byte[len];
        if (len < 8) return buf;
        buf[0] = (byte)rid;
        buf[1] = 0xA1;
        int v = apdu.Length + 1;
        buf[2] = (byte)((v >> 8) & 0xFF);
        buf[3] = (byte)(v & 0xFF);
        Array.Copy(apdu, 0, buf, 4, apdu.Length);
        byte x = 0;
        for (int i = 0; i < apdu.Length; i++) x ^= apdu[i];
        buf[4 + apdu.Length] = x;
        return buf;
    }

    static string ParseResp(byte[] b, int n)
    {
        int len = (b[2] << 8) | b[3];
        int end = 4 + len;
        string sw = "";
        string chk = "";
        if (len >= 3 && end <= n)
        {
            sw = string.Format("{0:x2}{1:x2}", b[4], b[5]);
        }
        if (len >= 3 && end <= n)
        {
            byte x = 0;
            for (int i = 1; i < 4; i++) x ^= b[i];
            for (int i = 4; i < end; i++) x ^= b[i];
            chk = x == 0 ? "checksum OK" : ("checksum BAD x=" + x.ToString("x2"));
        }
        return string.Format("len={0} sw={1} {2} raw[1..20]={3}", len, sw, chk, Hex(b, Math.Min(n, 20)));
    }

    static void TryFeature(IntPtr h, StringBuilder log, int rid, int len, byte[] apdu)
    {
        byte[] buf = Frame(rid, len, apdu);
        bool ok = HidD_SetFeature(h, buf, len);
        int e1 = Marshal.GetLastWin32Error();
        log.AppendLine(string.Format("Feature rid={0} len={1} apdu={2} SetFeature={3} err={4}", rid, len, Hex(apdu, apdu.Length), ok, e1));
        if (!ok) return;
        byte[] resp = new byte[len];
        bool ok2 = HidD_GetFeature(h, resp, len);
        int e2 = Marshal.GetLastWin32Error();
        log.AppendLine(string.Format("   GetFeature={0} err={1} -> {2}", ok2, e2, Hex(resp, len)));
    }

    static void TryWriteRead(IntPtr h, StringBuilder log, int len, byte[] apdu)
    {
        byte[] buf = Frame(0, len, apdu);
        uint w = 0;
        bool ok = WriteFile(h, buf, (uint)len, out w, IntPtr.Zero);
        log.AppendLine(string.Format("WriteFile len={0} apdu={1} -> {2} written={3} err={4}", len, Hex(apdu, apdu.Length), ok, w, Marshal.GetLastWin32Error()));
        if (!ok) return;

        byte[] resp = new byte[len];
        bool[] flag = new bool[1];
        uint[] cnt = new uint[1];
        var t = Task.Run(() =>
        {
            uint rr;
            flag[0] = ReadFile(h, resp, (uint)len, out rr, IntPtr.Zero);
            cnt[0] = rr;
        });
        if (t.Wait(2000))
        {
            log.AppendLine(string.Format("   ReadFile={0} n={1} err={2} -> {3}", flag[0], cnt[0], Marshal.GetLastWin32Error(), Hex(resp, len)));
            if (flag[0])
            {
                try { log.AppendLine("   parse: " + ParseResp(resp, (int)cnt[0])); } catch { }
            }
        }
        else
        {
            CancelIoEx(h, IntPtr.Zero);
            t.Wait(500);
            log.AppendLine("   ReadFile timeout (2s)");
        }
    }

    public static string Run()
    {
        var log = new StringBuilder();
        Guid hidGuid;
        HidD_GetHidGuid(out hidGuid);

        IntPtr di = SetupDiGetClassDevs(ref hidGuid, IntPtr.Zero, IntPtr.Zero, 0x12);
        if (di == IntPtr.Zero || di == new IntPtr(-1))
        {
            log.AppendLine("SetupDiGetClassDevs failed err=" + Marshal.GetLastWin32Error());
            return log.ToString();
        }

        bool found = false;
        for (int i = 0; i < 512; i++)
        {
            SP_DEVICE_INTERFACE_DATA cur = new SP_DEVICE_INTERFACE_DATA();
            cur.cbSize = Marshal.SizeOf(typeof(SP_DEVICE_INTERFACE_DATA));
            if (!SetupDiEnumDeviceInterfaces(di, IntPtr.Zero, ref hidGuid, i, ref cur)) break;

            IntPtr detail = Marshal.AllocHGlobal(1024);
            Marshal.WriteInt32(detail, IntPtr.Size == 8 ? 8 : 6);
            int req = 0;
            bool okd = SetupDiGetDeviceInterfaceDetail(di, ref cur, detail, 1024, out req, IntPtr.Zero);
            string path = okd ? Marshal.PtrToStringUni(detail + (IntPtr.Size == 8 ? 8 : 4)) : null;
            Marshal.FreeHGlobal(detail);
            if (!okd || path == null) continue;

            IntPtr h = CreateFile(path, 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero);
            if (h == new IntPtr(-1) || h == IntPtr.Zero)
            {
                log.AppendLine("open failed: " + path + " err=" + Marshal.GetLastWin32Error());
                continue;
            }

            HIDD_ATTRIBUTES a = new HIDD_ATTRIBUTES();
            a.Size = Marshal.SizeOf(typeof(HIDD_ATTRIBUTES));
            HidD_GetAttributes(h, ref a);
            if (a.VendorID != 0x5448) { CloseHandle(h); continue; }

            found = true;
            log.AppendLine("==========================================");
            log.AppendLine("path: " + path);
            log.AppendLine(string.Format("attr: vid={0:x4} pid={1:x4} ver={2:x4}", a.VendorID, a.ProductID, a.VersionNumber));

            IntPtr ppd;
            if (HidD_GetPreparsedData(h, out ppd))
            {
                HIDP_CAPS caps = new HIDP_CAPS();
                int rc = HidP_GetCaps(ppd, ref caps);
                log.AppendLine(string.Format("caps rc={0} usage={1:x4} usagePage={2:x4} in={3} out={4} feat={5}",
                    rc, caps.Usage, caps.UsagePage, caps.InputReportByteLength, caps.OutputReportByteLength, caps.FeatureReportByteLength));

                byte[] desc = new byte[1024];
                uint got = 0;
                if (DeviceIoControl(h, 0x000B0000, null, 0, desc, 1024, out got, IntPtr.Zero))
                    log.AppendLine("HID report descriptor (" + got + "): " + Hex(desc, (int)got));

                HidD_FreePreparsedData(ppd);

                byte[][] apdus = new byte[][] {
                    new byte[] { 0x00, 0x84, 0x01, 0x00, 0x14 },     // GET CHALLENGE 20
                    new byte[] { 0x00, 0x84, 0x00, 0x00, 0x08 },     // GET CHALLENGE 8
                    new byte[] { 0x00, 0x84, 0x00, 0x00 },           // GET CHALLENGE (naked)
                    new byte[] { 0x80, 0xCA, 0x00, 0x00, 0x01 },     // GET DATA
                };

                int outLen = caps.OutputReportByteLength;
                if (outLen < 8) outLen = 65;
                foreach (byte[] apdu in apdus) TryWriteRead(h, log, outLen, apdu);
            }
            else
            {
                log.AppendLine("HidD_GetPreparsedData failed err=" + Marshal.GetLastWin32Error());
                TryWriteRead(h, log, 65, new byte[] { 0x00, 0x84, 0x01, 0x00, 0x14 });
            }

            CloseHandle(h);
        }

        if (!found) log.AppendLine("NO HaiTai device (VID 5448) found among HID interfaces.");
        SetupDiDestroyDeviceInfoList(di);
        return log.ToString();
    }
}
'@

Add-Type -TypeDefinition $code -Language CSharp

$log = [HaitaiProbe]::Run()
Write-Host $log

$out = Join-Path $env:USERPROFILE 'Desktop\probe_log.txt'
try { $log | Out-File -FilePath $out -Encoding UTF8 } catch { $out = Join-Path $PWD 'probe_log.txt'; $log | Out-File -FilePath $out -Encoding UTF8 }
Write-Host "`nSaved: $out"
