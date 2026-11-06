// kzep: подпись и проверка ЭЦП НУЦ РК на Windows через KalkanCrypt из SDK НУЦ РК
// https://github.com/Dee0n/kzep, лицензия MIT (библиотеки SDK в неё не входят, их берут у НУЦ РК)
//
//   kzep sign-ui <запрос.json> <результат.json>                 окно выбора ключа и подпись CMS (см. kzep_ui.cs)
//   kzep verify-cms <данные|-> <подпись.cms> <результат.json> CMS detached; вместо данных «-» для attached
//   kzep verify-xml <подпись.xml> <результат.json> [данные]     XMLDSig, исходные данные в элементе <Base64>
//   kzep cert <сертификат.cer> <результат.json>                 свойства сертификата и статус по OCSP
//   kzep help                                                     справка
//
// корневые и промежуточные сертификаты НУЦ в папках certs\gost и certs\rsa рядом с exe
// root_*.cer корневые, остальные промежуточные
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

static partial class Kzep
{
    const int KC_SIGN_CMS = 0x2, KC_IN_PEM = 0x4, KC_IN_DER = 0x8, KC_IN_BASE64 = 0x10, KC_IN2_BASE64 = 0x20,
        KC_DETACHED_DATA = 0x40, KC_WITH_CERT = 0x80, KC_OUT_PEM = 0x200, KC_OUT_BASE64 = 0x800, KC_NOCHECKCERTTIME = 0x10000;
    const int KC_CERT_DER = 0x101, KC_CERT_PEM = 0x102, KC_CERT_B64 = 0x104;
    const int KC_CERT_CA = 0x201, KC_CERT_INTERMEDIATE = 0x202;
    const int KC_USE_OCSP = 0x404;
    const int P_ISSUER_CN = 0x806, P_SUBJECT_CN = 0x80a, P_GIVEN = 0x80b, P_SURNAME = 0x80c, P_SERIAL = 0x80d,
        P_EMAIL = 0x80e, P_ORG = 0x80f, P_ORGUNIT = 0x810, P_NOTBEFORE = 0x813, P_NOTAFTER = 0x814, P_KEYUSAGE = 0x815,
        P_CERT_SN = 0x819, P_SUBJECT_DN = 0x81b, P_SIGALG = 0x81c;
    // для тестового УЦ НУЦ РК адреса меняют переменными окружения KZEP_OCSP_URL и KZEP_TSA_URL
    static readonly string OCSP_URL = Env("KZEP_OCSP_URL", "http://ocsp.pki.gov.kz");
    static string Env(string name, string def) { string v = Environment.GetEnvironmentVariable(name); return string.IsNullOrEmpty(v) ? def : v; }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_Init();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_LoadFile(byte[] path, int type);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_GetInfo(byte[] cert, int len, int prop, byte[] outData, ref int outLen);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_Validate(byte[] cert, int len, int validType, byte[] validPath, long checkTime, byte[] outInfo, ref int outInfoLen, int flag, byte[] resp, ref int respLen);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_VerifyData(byte[] alias, int flags, byte[] inData, int inDataLen, byte[] sign, int signLen, byte[] outData, ref int outDataLen, byte[] outInfo, ref int outInfoLen, int certId, byte[] outCert, ref int outCertLen);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_VerifyXML(byte[] alias, int flags, byte[] inData, int len, byte[] outInfo, ref int outInfoLen);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_CertFromXML(byte[] xml, int len, int signId, byte[] outCert, ref int outLen);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_LastErr();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_LastErrStr(byte[] buf, ref int size);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate void D_Void();
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_TimeFromSig(byte[] data, int len, int flags, int sigId, ref long t);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_CertFromCMS(byte[] cms, int len, int signId, int flags, byte[] outCert, ref int outLen);

    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr LoadLibraryW(string name);
    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Ansi)] static extern IntPtr GetProcAddress(IntPtr h, string name);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int D_GetFunctionList(out IntPtr table);

    static IntPtr[] slots;
    static T Fn<T>(int i) where T : class { return Marshal.GetDelegateForFunctionPointer(slots[i], typeof(T)) as T; }

    static readonly Dictionary<string, object> R = new Dictionary<string, object>();
    static readonly List<string> Log = new List<string>();

    [STAThread]
    static int Main(string[] a)
    {
        string outPath = null;
        try
        {
            if (a.Length == 0 || a[0] == "help" || a[0] == "-h" || a[0] == "--help" || a[0] == "/?") { Help(); return 0; }
            if (a[0] == "version" || a[0] == "--version") { Print(Version()); return 0; }
            if (a.Length < 3) { Help(); return 2; }
            string mode = a[0];
            if (mode == "sign-ui") { outPath = a[2]; return SignUi(a[1], a[2]); }
#if KZEP_TEST
            if (mode == "test") return TestMain(a[1]);
            if (mode == "shot") return ShotMain(a[1]);
#endif
            outPath = mode == "verify-cms" ? a[3] : a[2];
            Init(DetectSet(mode, a));
            if (mode == "verify-cms") VerifyCms(a[1] == "-" ? null : File.ReadAllBytes(a[1]), File.ReadAllBytes(a[2]));
            else if (mode == "verify-xml") VerifyXml(File.ReadAllBytes(a[1]), a.Length > 3 ? File.ReadAllBytes(a[3]) : null);
            else if (mode == "cert") { R["ok"] = true; CertInfo(ToPemBytes(File.ReadAllBytes(a[1]))); }
            else throw new Exception("unknown mode " + mode);
        }
        catch (Exception e)
        {
            R["ok"] = false;
            R["error"] = e.Message;
        }
        R["log"] = Log;
        string json = Json(R);
        if (outPath != null) File.WriteAllText(outPath, json, new UTF8Encoding(false));
        else Console.WriteLine(json);
        return 0;
    }

    // exe собран как winexe, чтобы окно подписи не открывало консоль; справку печатаем в консоль родителя
    [DllImport("kernel32")] static extern bool AttachConsole(int pid);
    static void Print(string text)
    {
        AttachConsole(-1);
        Console.WriteLine(text);
    }
    static string Version() { return "kzep " + typeof(Kzep).Assembly.GetName().Version; }
    static void Help()
    {
        Print(Version() + @", подпись и проверка ЭЦП НУЦ РК

  kzep sign-ui <request.json> <result.json>
      окно выбора ключа, подпись CMS detached с меткой времени
  kzep verify-cms <data|-> <signature.cms> <result.json>
      проверка CMS; вместо data «-», если данные внутри подписи
  kzep verify-xml <signature.xml> <result.json> [data]
      проверка XMLDSig
  kzep cert <certificate.cer> <result.json>
      свойства сертификата и статус по OCSP
  kzep version

Результат пишется в JSON, код выхода 0, успех в поле ok.
Рядом с kzep.exe нужны KalkanCrypt64.dll, KalkanCryptCOM.dll и Interop.KalkanCryptCOMLib.dll
из SDK НУЦ РК и папка certs. Подробности: https://github.com/Dee0n/kzep");
    }

    static void Init(string set)
    {
        InitLib();
        string dir = AppDomain.CurrentDomain.BaseDirectory;
        // Kalkan держит один корневой сертификат, поэтому грузим пару ГОСТ или RSA под алгоритм подписанта
        string certs = Path.Combine(Path.Combine(dir, "certs"), set);
        R["certSet"] = set;
        if (Directory.Exists(certs))
            foreach (string f in OrderRootsFirst(Directory.GetFiles(certs, "*.cer")))
            {
                bool isRoot = Path.GetFileName(f).StartsWith("root", StringComparison.OrdinalIgnoreCase);
                uint lr = Fn<D_LoadFile>(4)(Z(f), isRoot ? KC_CERT_CA : KC_CERT_INTERMEDIATE);
                Log.Add("load " + set + "/" + Path.GetFileName(f) + ": " + (lr == 0 ? "ok" : Err(lr)));
            }
        else Log.Add("нет папки " + certs);
    }

    static void InitLib()
    {
        string dir = AppDomain.CurrentDomain.BaseDirectory;
        string local = Path.Combine(dir, "KalkanCrypt64.dll");
        IntPtr h = LoadLibraryW(File.Exists(local) ? local : "KalkanCrypt64.dll");
        if (h == IntPtr.Zero) throw new Exception("Не найдена KalkanCrypt64.dll (код " + Marshal.GetLastWin32Error() + ")");
        IntPtr p = GetProcAddress(h, "KC_GetFunctionList");
        if (p == IntPtr.Zero) throw new Exception("В KalkanCrypt64.dll нет KC_GetFunctionList");
        var gfl = (D_GetFunctionList)Marshal.GetDelegateForFunctionPointer(p, typeof(D_GetFunctionList));
        IntPtr table;
        int rc = gfl(out table);
        if (rc != 0 || table == IntPtr.Zero) throw new Exception("KC_GetFunctionList вернула " + rc);
        slots = new IntPtr[31];
        for (int i = 0; i < slots.Length; i++) slots[i] = Marshal.ReadIntPtr(table, i * IntPtr.Size);
        uint r = Fn<D_Init>(0)();
        if (r != 0) throw new Exception("KC_Init: " + Err(r));
    }

    // алгоритм подписанта без Kalkan, X509Certificate2 и SignedCms только для разбора
    static string DetectSet(string mode, string[] a)
    {
        try
        {
            System.Security.Cryptography.X509Certificates.X509Certificate2 c = null;
            if (mode == "cert")
            {
                byte[] b = File.ReadAllBytes(a[1]);
                string s = Encoding.ASCII.GetString(b);
                if (s.Contains("-----BEGIN")) b = Convert.FromBase64String(Base64Only(s));
                c = new System.Security.Cryptography.X509Certificates.X509Certificate2(b);
            }
            else if (mode == "verify-xml")
            {
                string s = Encoding.UTF8.GetString(File.ReadAllBytes(a[1]));
                int i = s.IndexOf("X509Certificate>"), j = s.IndexOf("</", i + 1);
                if (i >= 0 && j > i)
                    c = new System.Security.Cryptography.X509Certificates.X509Certificate2(Convert.FromBase64String(Base64Only(s.Substring(i + 16, j - i - 16))));
            }
            else if (mode == "verify-cms")
            {
                // SignedCms ГОСТ РК не разбирает, ищем OID алгоритма прямо в байтах подписи
                byte[] b = File.ReadAllBytes(a[2]);
                if (IsBase64Text(b)) b = Convert.FromBase64String(Base64Only(Encoding.ASCII.GetString(b)));
                bool gost = IndexOf(b, new byte[] { 0x2A, 0x83, 0x0E, 0x03, 0x0A }) >= 0;
                bool rsa = IndexOf(b, new byte[] { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01 }) >= 0;
                return rsa && !gost ? "rsa" : "gost";
            }
            if (c != null && c.SignatureAlgorithm.Value != null && c.SignatureAlgorithm.Value.StartsWith("1.2.840.113549")) return "rsa";
        }
        catch (Exception e) { Log.Add("алгоритм сертификата не определен: " + e.Message); }
        return "gost";
    }

    static int IndexOf(byte[] h, byte[] n)
    {
        for (int i = 0; i + n.Length <= h.Length; i++)
        {
            int k = 0; while (k < n.Length && h[i + k] == n[k]) k++;
            if (k == n.Length) return i;
        }
        return -1;
    }

    static string Base64Only(string s)
    {
        s = s.Replace("-----BEGIN CERTIFICATE-----", "").Replace("-----END CERTIFICATE-----", "");
        var sb = new StringBuilder();
        foreach (char ch in s) if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' || ch == '=') sb.Append(ch);
        return sb.ToString();
    }
    static List<string> OrderRootsFirst(string[] files)
    {
        var r = new List<string>();
        foreach (string f in files) if (Path.GetFileName(f).StartsWith("root", StringComparison.OrdinalIgnoreCase)) r.Add(f);
        foreach (string f in files) if (!Path.GetFileName(f).StartsWith("root", StringComparison.OrdinalIgnoreCase)) r.Add(f);
        return r;
    }

    // ---------- CMS ----------
    static void VerifyCms(byte[] data, byte[] sig)
    {
        if (sig == null || sig.Length < 256) throw new Exception("Подпись пустая или обрезана (" + (sig == null ? 0 : sig.Length) + " байт)");
        byte[] sig64 = Z(IsBase64Text(sig) ? Encoding.ASCII.GetString(sig).Trim() : Convert.ToBase64String(sig));
        // data == null attached CMS, данные Kalkan достает из подписи
        byte[] data64 = data == null ? Z("") : Z(Convert.ToBase64String(data));
        int flags = data == null ? KC_SIGN_CMS | KC_IN_BASE64 | KC_WITH_CERT | KC_OUT_BASE64
            : KC_SIGN_CMS | KC_IN_BASE64 | KC_IN2_BASE64 | KC_DETACHED_DATA | KC_WITH_CERT | KC_OUT_BASE64;
        uint rc = 0; byte[] cert = null; string info = null;
        foreach (int id in new[] { 1, 0 })
        {
            byte[] outData = new byte[data == null ? 64 * 1024 * 1024 : 64], outInfo = new byte[65536], outCert = new byte[65536];
            int lData = outData.Length, lInfo = outInfo.Length, lCert = outCert.Length;
            rc = Fn<D_VerifyData>(13)(Z(""), flags, data64, data64.Length - 1, sig64, sig64.Length - 1,
                outData, ref lData, outInfo, ref lInfo, id, outCert, ref lCert);
            if (rc == 0) { cert = Cut(outCert, lCert); info = Str(outInfo, lInfo); Log.Add("VerifyData id=" + id + " ok"); break; }
            Log.Add("VerifyData id=" + id + ": " + Err(rc));
        }
        R["format"] = "CMS";
        R["ok"] = true;
        R["mathOk"] = rc == 0;
        if (rc != 0) R["mathError"] = Err(rc);
        if (info != null) R["verifyInfo"] = info;
        if (cert == null)
        {
            byte[] c = new byte[65536]; int lc = c.Length;
            uint cr = Fn<D_CertFromCMS>(24)(sig64, sig64.Length - 1, 1, KC_IN_BASE64 | KC_OUT_PEM, c, ref lc);
            if (cr != 0) { lc = c.Length; cr = Fn<D_CertFromCMS>(24)(sig64, sig64.Length - 1, 0, KC_IN_BASE64 | KC_OUT_PEM, c, ref lc); }
            if (cr == 0) cert = Cut(c, lc); else Log.Add("GetCertFromCMS: " + Err(cr));
        }
        long t = 0;
        uint tr = Fn<D_TimeFromSig>(22)(sig64, sig64.Length - 1, KC_IN_BASE64, 0, ref t);
        if (tr == 0 && t > 0) R["signTime"] = DateTimeOffset.FromUnixTimeSeconds(t).ToLocalTime().ToString("yyyy-MM-ddTHH:mm:ss");
        else Log.Add("GetTimeFromSig: " + (tr == 0 ? "нет метки времени" : Err(tr)));
        if (cert != null) CertInfo(ToPemBytes(cert));
    }

    // ---------- XMLDSig ----------
    static void VerifyXml(byte[] xml, byte[] data)
    {
        byte[] x = Z(Encoding.UTF8.GetString(xml));
        byte[] outInfo = new byte[65536]; int lInfo = outInfo.Length;
        uint rc = Fn<D_VerifyXML>(14)(Z(""), 0, x, x.Length - 1, outInfo, ref lInfo);
        R["format"] = "XML";
        R["ok"] = true;
        R["mathOk"] = rc == 0;
        if (rc != 0) R["mathError"] = Err(rc); else R["verifyInfo"] = Str(outInfo, lInfo);
        if (data != null)
        {
            // если исходный файл лежит в <Base64> внутри XML, сверяем его с переданными данными: подпись могла быть от другой версии
            string s = Encoding.UTF8.GetString(xml);
            int b = s.IndexOf("<Base64>"), e = s.IndexOf("</Base64>");
            if (b >= 0 && e > b)
            {
                string inner = s.Substring(b + 8, e - b - 8).Replace("\r", "").Replace("\n", "").Replace(" ", "");
                bool same;
                try { same = Convert.ToBase64String(Convert.FromBase64String(inner)) == Convert.ToBase64String(data); }
                catch { same = false; }
                R["dataMatch"] = same;
            }
        }
        byte[] c = new byte[65536]; int lc = c.Length;
        uint cr = Fn<D_CertFromXML>(15)(x, x.Length - 1, 1, c, ref lc);
        if (cr != 0) { lc = c.Length; cr = Fn<D_CertFromXML>(15)(x, x.Length - 1, 0, c, ref lc); }
        if (cr == 0) CertInfo(ToPemBytes(Cut(c, lc)));
        else Log.Add("getCertFromXML: " + Err(cr));
        Fn<D_Void>(19)();
    }

    // ---------- сертификат ----------
    static void CertInfo(byte[] pem)
    {
        var ci = new Dictionary<string, object>();
        ci["subjectCN"] = Prop(pem, P_SUBJECT_CN);
        ci["surname"] = Prop(pem, P_SURNAME);
        ci["givenName"] = Prop(pem, P_GIVEN);
        ci["serialNumber"] = Prop(pem, P_SERIAL);
        ci["org"] = Prop(pem, P_ORG);
        ci["orgUnit"] = Prop(pem, P_ORGUNIT);
        ci["email"] = Prop(pem, P_EMAIL);
        ci["issuerCN"] = Prop(pem, P_ISSUER_CN);
        ci["subjectDN"] = Prop(pem, P_SUBJECT_DN);
        ci["notBefore"] = Prop(pem, P_NOTBEFORE);
        ci["notAfter"] = Prop(pem, P_NOTAFTER);
        ci["keyUsage"] = Prop(pem, P_KEYUSAGE);
        ci["certSN"] = Prop(pem, P_CERT_SN);
        ci["sigAlg"] = Prop(pem, P_SIGALG);
        ci["pem"] = Encoding.ASCII.GetString(pem).TrimEnd('\0');
        try
        {
            var x = new System.Security.Cryptography.X509Certificates.X509Certificate2(Convert.FromBase64String(Base64Only(Encoding.ASCII.GetString(pem))));
            var eku = new List<string>();
            foreach (var ext in x.Extensions)
            {
                var e = ext as System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension;
                if (e != null) foreach (var o in e.EnhancedKeyUsages) eku.Add(o.Value);
                if (ext.Oid.Value == "2.5.29.17") ci["san"] = ext.Format(false);
            }
            ci["eku"] = eku;
            ci["thumbprintSha1"] = x.Thumbprint;
        }
        catch (Exception e) { Log.Add("EKU: " + e.Message); }
        R["cert"] = ci;

        byte[] outInfo = new byte[65536], resp = new byte[131072];
        int lInfo = outInfo.Length, lResp = resp.Length;
        uint vr = Fn<D_Validate>(8)(pem, pem.Length - 1, KC_USE_OCSP, Z(OCSP_URL), 0, outInfo, ref lInfo, KC_NOCHECKCERTTIME, resp, ref lResp);
        R["ocspOk"] = vr == 0;
        R["ocspInfo"] = vr == 0 ? Str(outInfo, lInfo) : Err(vr);
    }

    static string Prop(byte[] pem, int id)
    {
        byte[] o = new byte[8192]; int l = o.Length;
        uint r = Fn<D_GetInfo>(7)(pem, pem.Length - 1, id, o, ref l);
        return r == 0 ? Str(o, l).Trim() : null;
    }

    // ---------- вспомогательное ----------
    static byte[] ToPemBytes(byte[] c)
    {
        string s = Encoding.ASCII.GetString(c).TrimEnd('\0');
        string b64;
        if (s.Contains("-----BEGIN"))
        {
            // переносы в сертификате из XML какие угодно, base64 собираем заново
            s = s.Replace("-----BEGIN CERTIFICATE-----", "").Replace("-----END CERTIFICATE-----", "");
            var only = new StringBuilder();
            foreach (char ch in s) if (char.IsLetterOrDigit(ch) || ch == '+' || ch == '/' || ch == '=') only.Append(ch);
            b64 = only.ToString();
        }
        else b64 = IsBase64Text(c) ? s.Replace("\r", "").Replace("\n", "").Replace(" ", "").Trim() : Convert.ToBase64String(c);
        var sb = new StringBuilder("-----BEGIN CERTIFICATE-----\n");
        for (int i = 0; i < b64.Length; i += 64) sb.Append(b64.Substring(i, Math.Min(64, b64.Length - i))).Append('\n');
        sb.Append("-----END CERTIFICATE-----\n");
        return Z(sb.ToString());
    }

    static bool IsBase64Text(byte[] b)
    {
        if (b.Length == 0) return false;
        foreach (byte x in b)
            if (!((x >= 'A' && x <= 'Z') || (x >= 'a' && x <= 'z') || (x >= '0' && x <= '9') || x == '+' || x == '/' || x == '=' || x == '\r' || x == '\n' || x == ' ' || x == 0))
                return false;
        return true;
    }

    static byte[] Z(string s) { byte[] b = Encoding.UTF8.GetBytes(s); Array.Resize(ref b, b.Length + 1); return b; }
    static byte[] Cut(byte[] b, int l) { if (l < 0 || l > b.Length) l = Array.IndexOf(b, (byte)0); if (l < 0) l = b.Length; byte[] r = new byte[l + 1]; Array.Copy(b, r, l); return r; }
    static string Str(byte[] b, int l)
    {
        int n = Array.IndexOf(b, (byte)0); if (n < 0) n = b.Length;
        if (l > 0 && l < n) n = l;
        return Encoding.UTF8.GetString(b, 0, n);
    }

    static string Err(uint rc)
    {
        string text = "";
        try
        {
            byte[] buf = new byte[8192]; int l = buf.Length;
            Fn<D_LastErrStr>(18)(buf, ref l);
            text = Str(buf, l).Trim();
        }
        catch { }
        return "0x" + rc.ToString("X8") + (text.Length > 0 ? " " + text : "");
    }

    static string Json(object o)
    {
        if (o == null) return "null";
        if (o is bool) return (bool)o ? "true" : "false";
        if (o is string) return Q((string)o);
        var d = o as Dictionary<string, object>;
        if (d != null)
        {
            var sb = new StringBuilder("{"); bool first = true;
            foreach (var kv in d) { if (!first) sb.Append(','); first = false; sb.Append(Q(kv.Key)).Append(':').Append(Json(kv.Value)); }
            return sb.Append('}').ToString();
        }
        var l = o as List<string>;
        if (l != null) { var sb = new StringBuilder("["); for (int i = 0; i < l.Count; i++) { if (i > 0) sb.Append(','); sb.Append(Q(l[i])); } return sb.Append(']').ToString(); }
        return Q(o.ToString());
    }

    static string Q(string s)
    {
        var sb = new StringBuilder("\"");
        foreach (char c in s)
        {
            if (c == '"') sb.Append("\\\""); else if (c == '\\') sb.Append("\\\\");
            else if (c == '\n') sb.Append("\\n"); else if (c == '\r') sb.Append("\\r"); else if (c == '\t') sb.Append("\\t");
            else if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4"));
            else sb.Append(c);
        }
        return sb.Append('"').ToString();
    }
}
