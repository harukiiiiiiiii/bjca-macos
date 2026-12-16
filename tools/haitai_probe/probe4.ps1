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

    static byte[] Frame(int rid, int len, byte[] apdu, int field, bool withChk)
    {
        var buf = new byte[len];
        if (len < 8) return buf;
        buf[0] = (byte)rid;
        buf[1] = 0xA1;
        buf[2] = (byte)((field >> 8) & 0xFF);
        buf[3] = (byte)(field & 0xFF);
        Array.Copy(apdu, 0, buf, 4, apdu.Length);
        if (withChk)
        {
            byte x = 0;
            for (int i = 0; i < apdu.Length; i++) x ^= apdu[i];
            buf[4 + apdu.Length] = x;
        }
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

    static bool TryWriteRead(IntPtr h, StringBuilder log, int len, byte[] apdu, int field, bool withChk)
    {
        byte[] buf = Frame(0, len, apdu, field, withChk);
        byte[] resp = new byte[len];
        bool[] wok = new bool[1]; uint[] wn = new uint[1]; int[] werr = new int[1];
        bool[] rok = new bool[1]; uint[] rn = new uint[1]; int[] rerr = new int[1];
        var t = Task.Run(() =>
        {
            uint w;
            wok[0] = WriteFile(h, buf, (uint)len, out w, IntPtr.Zero);
            wn[0] = w; werr[0] = Marshal.GetLastWin32Error();
            if (!wok[0]) return;
            uint r;
            rok[0] = ReadFile(h, resp, (uint)len, out r, IntPtr.Zero);
            rn[0] = r; rerr[0] = Marshal.GetLastWin32Error();
        });
        log.AppendLine("frame=" + Hex(buf, len));
        if (!t.Wait(3000))
        {
            CancelIoEx(h, IntPtr.Zero);
            t.Wait(600);
            log.AppendLine(string.Format("   TIMEOUT(3s) wok={0} werr={1} rok={2}", wok[0], werr[0], rok[0]));
            return false;
        }
        log.AppendLine(string.Format("   Write ok={0} n={1} err={2}", wok[0], wn[0], werr[0]));
        if (!wok[0]) return false;
        log.AppendLine(string.Format("   Read  ok={0} n={1} err={2} -> {3}", rok[0], rn[0], rerr[0], Hex(resp, len)));
        if (rok[0])
        {
            try { log.AppendLine("   parse: " + ParseResp(resp, (int)rn[0])); } catch { }
            return true;
        }
        return false;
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

            string rawPath = path;
            if (!path.StartsWith("\\\\?\\"))
            {
                path = "\\\\?\\" + path.TrimStart('?', '\\');
                log.AppendLine("path repaired: " + rawPath + " -> " + path);
            }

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
                    new byte[] { 0x00, 0x84, 0x01, 0x00, 0x14 },
                    new byte[] { 0x00, 0x84, 0x00, 0x00, 0x08 },
                    new byte[] { 0x00, 0x84, 0x01, 0x00 },
                    new byte[] { 0x80, 0xCA, 0x00, 0x00, 0x01 },
                };
                int outLen = caps.OutputReportByteLength;
                if (outLen < 8) outLen = 65;
                bool anyOk = false;
                foreach (byte[] apdu in apdus)
                {
                    log.AppendLine("=== mode len apdu=" + Hex(apdu, apdu.Length));
                    if (TryWriteRead(h, log, outLen, apdu, apdu.Length, false)) anyOk = true;
                }
                if (!anyOk)
                {
                    foreach (byte[] apdu in apdus)
                    {
                        log.AppendLine("=== mode len+1+chk apdu=" + Hex(apdu, apdu.Length));
                        if (TryWriteRead(h, log, outLen, apdu, apdu.Length + 1, true)) anyOk = true;
                    }
                }
            }
            else
            {
                log.AppendLine("HidD_GetPreparsedData failed err=" + Marshal.GetLastWin32Error());
                TryWriteRead(h, log, 65, new byte[] { 0x00, 0x84, 0x01, 0x00, 0x14 }, 5, false);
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
