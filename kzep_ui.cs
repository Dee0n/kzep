// kzep sign-ui <запрос.json> <результат.json> окно выбора ключа и подпись CMS, как в NCALayer
// работает в сеансе пользователя, в том числе на терминальном сервере; пароль и путь к ключу
// не выходят из процесса, ни в файлы, ни в реестр, в HKCU запоминается только последняя папка
//
// Запрос: {"files":["путь к данным", ...], "title":"что подписываем", "caption":"заголовок окна",
//          "signer":"ФИО того, кто должен подписать", "bin":"БИН организации"}
// обязательно только files; без bin подходят ключи любой организации и физических лиц
// Результат: {"ok":true,"signatures":["base64 CMS", ...],"tsaError":"..."} или {"ok":false,"cancel":true}
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

static partial class Kzep
{
    const int KC_WITH_TIMESTAMP = 0x100, KC_HASH_GOST15_256 = 0x100000, KC_HASH_GOST15_512 = 0x200000, KC_IN_FILE = 0x8000;
    const int KCST_PKCS12 = 1, KCST_KZIDCARD = 2, KCST_KAZTOKEN = 4, KCST_ETOKEN72K = 8, KCST_JACARTA = 0x10, KCST_AKEY = 0x40, KCST_ETOKEN5110 = 0x80;
    static readonly string TSA_URL = Env("KZEP_TSA_URL", "http://tsp.pki.gov.kz:80");
    const string REG_KEY = @"Software\kzep";

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_GetTokens(uint storage, byte[] tokens, ref uint count);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_GetCertList(byte[] certs, ref uint count);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_LoadKeyStore(int storage, byte[] password, int passLen, byte[] container, int containerLen, byte[] alias);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_ExportCert(byte[] alias, int flag, byte[] outCert, ref int outLen);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_HashData(byte[] algo, int flags, byte[] inData, int inLen, byte[] outData, ref int outLen);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_SignHash(byte[] alias, int flags, byte[] inHash, int inLen, byte[] outSign, ref int outLen);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_SignDataP(byte[] alias, int flags, byte[] inData, int inLen, IntPtr inSign, int inSignLen, byte[] outSign, ref int outLen);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate uint D_SignData(byte[] alias, int flags, byte[] inData, int inLen, byte[] inSign, int inSignLen, byte[] outSign, ref int outLen);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate void D_SetUrl(byte[] url);

    class Storage { public int Type; public string Name; public string Token; public override string ToString() { return Name; } }
    class KeyItem { public string Alias; public string Pem; public string Fio, Org, Bin, Iin, Role, Until, Problem; public DateTime NotAfter; public bool Rsa, Auth; }

    static string requestBin = "", requestSigner = "", requestCaption = "Подписание ЭЦП";

    // файл есть всегда, токены и удостоверение только если Kalkan их видит
    static List<Storage> Storages()
    {
        var r = new List<Storage>();
        r.Add(new Storage { Type = KCST_PKCS12, Name = "Файл ключа PKCS#12 (.p12)" });
        var kinds = new[] {
            new KeyValuePair<int, string>(KCST_KAZTOKEN, "Казтокен"),
            new KeyValuePair<int, string>(KCST_KZIDCARD, "Удостоверение личности"),
            new KeyValuePair<int, string>(KCST_ETOKEN72K, "eToken 72K"),
            new KeyValuePair<int, string>(KCST_ETOKEN5110, "eToken 5110"),
            new KeyValuePair<int, string>(KCST_JACARTA, "JaCarta"),
            new KeyValuePair<int, string>(KCST_AKEY, "aKey") };
        foreach (var k in kinds)
        {
            try
            {
                byte[] buf = new byte[8192]; uint n = 0;
                uint rc = Fn<D_GetTokens>(1)((uint)k.Key, buf, ref n);
                if (rc != 0 || n == 0) continue;
                foreach (string t in Str(buf, -1).Split(new[] { ';', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    r.Add(new Storage { Type = k.Key, Name = k.Value + ": " + t.Trim(), Token = t.Trim() });
            }
            catch (Exception e) { Log.Add("GetTokens " + k.Value + ": " + e.Message); }
        }
        return r;
    }

    // лог шагов подписи без пароля, кладётся в %TEMP%\kzep_sign.log
    static void Trace(string t)
    {
        Log.Add(t);
        try { File.AppendAllText(Path.Combine(Path.GetTempPath(), "kzep_sign.log"), DateTime.Now.ToString("dd.MM HH:mm:ss ") + t + Environment.NewLine, new UTF8Encoding(false)); } catch { }
    }
    [System.Runtime.InteropServices.DllImport("kernel32", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    static extern IntPtr GetModuleHandleW(string name);
    [System.Runtime.InteropServices.DllImport("kernel32", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    static extern int GetModuleFileNameW(IntPtr h, StringBuilder b, int size);
    static string KalkanPath()
    {
        var b = new StringBuilder(1024);
        IntPtr h = GetModuleHandleW("KalkanCrypt64.dll");
        if (h == IntPtr.Zero) return "?";
        GetModuleFileNameW(h, b, b.Capacity);
        string f = b.ToString();
        try { return f + " " + System.Diagnostics.FileVersionInfo.GetVersionInfo(f).FileVersion + " " + new FileInfo(f).Length; } catch { return f; }
    }

    // Kalkan с нуля перед ключом: иначе хранилища копятся, а корневые после ключа ломают подпись
    static void FreshLib()
    {
        try { Fn<D_Void>(20)(); } catch (Exception e) { Trace("Finalize: " + e.Message); }
        uint r = Fn<D_Init>(0)();
        Trace("Init " + r + ", dll " + KalkanPath());
        LoadCerts("gost");
        Trace("корневые ГОСТ из certs загружены");
    }

    static List<KeyItem> LoadKeys(Storage st, string container, string password)
    {
        FreshLib();
        byte[] pw = Encoding.UTF8.GetBytes(password), pwz = new byte[pw.Length + 1];
        Array.Copy(pw, pwz, pw.Length);
        byte[] cont = Z(container ?? "");
        // Kalkan пишет сюда алиас ключа: нужен буфер, 1 байт портил память
        byte[] aliasBuf = new byte[1024];
        uint rc = Fn<D_LoadKeyStore>(3)(st.Type, pwz, pw.Length, cont, cont.Length - 1, aliasBuf);
        Array.Clear(pwz, 0, pwz.Length); Array.Clear(pw, 0, pw.Length);
        Trace("LoadKeyStore тип " + st.Type + ", файл " + Path.GetFileName(container ?? "") + ": " + (rc == 0 ? "0" : Err(rc)));
        if (rc != 0) throw new Exception(KeyStoreError(rc));

        var aliases = new List<string>();
        try
        {
            byte[] buf = new byte[65536]; uint n = (uint)buf.Length;
            if (Fn<D_GetCertList>(2)(buf, ref n) == 0 && n > 0)
                foreach (string s in Str(buf, -1).Split(new[] { ';', '\n' }, StringSplitOptions.RemoveEmptyEntries)) aliases.Add(s.Trim());
        }
        catch (Exception e) { Log.Add("GetCertificatesList: " + e.Message); }
        Trace("алиасов в хранилище: " + aliases.Count + (aliases.Count > 0 ? " (длины " + string.Join(",", aliases.ConvertAll(a => a.Length.ToString()).ToArray()) + ")" : ""));
        string loaded = Str(aliasBuf, -1).Trim();
        Trace("алиас из LoadKeyStore: длина " + loaded.Length);
        if (aliases.Count == 0 && loaded.Length > 0) aliases.Add(loaded);
        if (aliases.Count == 0) aliases.Add("");

        var keys = new List<KeyItem>();
        foreach (string al in aliases)
        {
            byte[] c = new byte[65536]; int l = c.Length;
            uint er = Fn<D_ExportCert>(6)(Z(al), KC_CERT_PEM, c, ref l);
            if (er != 0) { Log.Add("ExportCertificate " + al + ": " + Err(er)); continue; }
            keys.Add(Describe(al, ToPemBytes(Cut(c, l))));
        }
        if (keys.Count == 0) throw new Exception("В хранилище нет ключей для подписи.");
        return keys;
    }

    static string KeyStoreError(uint rc)
    {
        string e = Err(rc);
        string low = e.ToLowerInvariant();
        if (low.Contains("password") || low.Contains("пароль") || (rc & 0xFFF) == 0x6) return "Неверный пароль, или это не файл ключа НУЦ РК.\n\n" + e;
        return "Ключ не открылся.\n\n" + e;
    }

    static KeyItem Describe(string alias, byte[] pem)
    {
        var k = new KeyItem { Alias = alias, Pem = Encoding.ASCII.GetString(pem).TrimEnd('\0') };
        string cn = Clean(Prop(pem, P_SUBJECT_CN) ?? ""), given = Clean(Prop(pem, P_GIVEN) ?? "");
        // в CN уже ФАМИЛИЯ ИМЯ, отчество GN дописываем если нет
        if (given.Length > 0 && cn.Contains(given)) given = "";
        k.Fio = (cn + " " + given).Trim();
        k.Org = Clean(Prop(pem, P_ORG) ?? "");
        string ou = Clean(Prop(pem, P_ORGUNIT) ?? ""), sn = Clean(Prop(pem, P_SERIAL) ?? "");
        k.Bin = ou.StartsWith("BIN") ? ou.Substring(3) : "";
        k.Iin = sn.StartsWith("IIN") ? sn.Substring(3) : sn;
        k.Role = "";
        try
        {
            var x = new X509Certificate2(Convert.FromBase64String(Base64Only(k.Pem)));
            k.NotAfter = x.NotAfter;
            k.Rsa = x.SignatureAlgorithm.Value != null && x.SignatureAlgorithm.Value.StartsWith("1.2.840.113549");
            var roles = new Dictionary<string, string> {
                { "1.2.398.3.3.4.1.2.1", "первый руководитель" }, { "1.2.398.3.3.4.1.2.2", "право подписи" },
                { "1.2.398.3.3.4.1.2.3", "финансовые документы" }, { "1.2.398.3.3.4.1.2.4", "отдел кадров" },
                { "1.2.398.3.3.4.1.2.5", "сотрудник" }, { "1.2.398.3.3.4.1.2.6", "информационная система" } };
            bool phys = false, clientAuth = false, emailProt = false, nonRep = true;
            foreach (var ext in x.Extensions)
            {
                var ku = ext as X509KeyUsageExtension;
                if (ku != null) nonRep = (ku.KeyUsages & X509KeyUsageFlags.NonRepudiation) != 0;
                var e = ext as X509EnhancedKeyUsageExtension;
                if (e == null) continue;
                foreach (var o in e.EnhancedKeyUsages)
                {
                    if (roles.ContainsKey(o.Value)) k.Role = roles[o.Value];
                    if (o.Value == "1.2.398.3.3.4.1.1") phys = true;
                    if (o.Value == "1.3.6.1.5.5.7.3.2") clientAuth = true;
                    if (o.Value == "1.3.6.1.5.5.7.3.4") emailProt = true;
                }
            }
            // ключ AUTH только для входа на сайты, подписывать им нельзя
            k.Auth = clientAuth && !emailProt || !nonRep;
            if (k.Role.Length == 0 && phys) k.Role = "физическое лицо";
        }
        catch (Exception e) { Log.Add("сертификат: " + e.Message); }
        k.Until = k.NotAfter == DateTime.MinValue ? "" : k.NotAfter.ToString("dd.MM.yyyy");
        if (k.NotAfter != DateTime.MinValue && k.NotAfter < DateTime.Now) k.Problem = "срок ключа истек";
        else if (k.Auth) k.Problem = "это ключ для входа на сайты (AUTH), для подписи выберите другой файл из той же папки, обычно GOST512_...";
        else if (requestBin.Length > 0 && k.Bin != requestBin) k.Problem = k.Bin.Length == 0 ? "ключ физического лица" : "ключ другой организации";
        return k;
    }

    // Kalkan отдает свойство с префиксом CN=ИВАНОВ ИВАН, OU=BIN123456789012, режем
    static string Clean(string s)
    {
        int eq = s.IndexOf('=');
        if (eq > 0 && eq < 16 && s.Substring(0, eq).Trim().Length == eq) s = s.Substring(eq + 1);
        s = s.Replace("\"", "").Replace("\\", "").Trim();
        return s.Replace("Акционерное общество", "АО");
    }

    static string SignAll(KeyItem k, List<byte[]> data, List<string> sigs)
    {
        // корневые Kalkan ищет в хранилище Windows, пусто, подсовываем из certs и снова
        // корневые загружены при запуске окна, до ключа (см. SignUi); после открытия ключа Kalkan их грузить не даёт
        bool certsLoaded = true;
        string tsaError = null;
        Fn<D_SetUrl>(21)(Z(TSA_URL));
        foreach (byte[] d in data)
        {
            byte[] d64 = Z(Convert.ToBase64String(d));
            int flags = KC_SIGN_CMS | KC_IN_BASE64 | KC_OUT_BASE64 | KC_DETACHED_DATA | KC_WITH_CERT;
            string s = null, e2 = null;
            for (int attempt = 0; attempt < 2 && s == null; attempt++)
            {
                if (tsaError == null)
                {
                    s = Sign(k.Alias, flags | KC_WITH_TIMESTAMP, d64, out e2);
                    if (s == null && !NoRoots(e2)) { tsaError = e2; Log.Add("с меткой времени: " + e2); }
                }
                if (s == null && tsaError != null) s = Sign(k.Alias, flags, d64, out e2);
                if (s == null && NoRoots(e2) && !certsLoaded) { LoadCerts(k.Rsa ? "rsa" : "gost"); certsLoaded = true; Log.Add("корневые из certs"); continue; }
                if (s == null) break;
            }
            if (s == null) throw new Exception("Подпись не создана: " + e2);
            // Kalkan вернул 0, а подписи нет: ключу ГОСТ 2015 нужен флаг хеша; пробуем 512 и 256, с меткой времени и без
            if (s.Length < 300)
            {
                // как gokalkan: без KC_WITH_CERT (сертификат Kalkan кладёт сам), затем флаги хеша ГОСТ 2015
                foreach (int hash in new[] { -1, 0, KC_HASH_GOST15_512, KC_HASH_GOST15_256 })
                {
                    int f = hash == -1 ? flags & ~KC_WITH_CERT : flags | hash;
                    if (tsaError == null) s = Sign(k.Alias, f | KC_WITH_TIMESTAMP, d64, out e2) ?? "";
                    if (s.Length < 300) s = Sign(k.Alias, f, d64, out e2) ?? "";
                    if (s.Length >= 300) { Trace("подписано, флаги " + f.ToString("X")); flags = f; break; }
                }
            }
            if (s.Length < 300) s = Battery(k.Alias, d, flags) ?? "";
            if (s.Length < 300) throw new Exception("Kalkan вернул пустую подпись (" + LastDiag + "). Журнал: " + Path.Combine(Path.GetTempPath(), "kzep_sign.log"));
            sigs.Add(s);
        }
        return tsaError;
    }

    // перебор вариантов вызова для журнала; первый, давший подпись, возвращаем (base64)
    static string Battery(string alias, byte[] raw, int baseFlags)
    {
        byte[] b64 = Z(Convert.ToBase64String(raw));
        var tries = new List<KeyValuePair<string, int>> {
            new KeyValuePair<string, int>("gokalkan", KC_SIGN_CMS | KC_IN_BASE64 | KC_OUT_BASE64 | KC_DETACHED_DATA),
            new KeyValuePair<string, int>("gokalkan+NULL", KC_SIGN_CMS | KC_IN_BASE64 | KC_OUT_BASE64 | KC_DETACHED_DATA),
            new KeyValuePair<string, int>("вход DER", KC_SIGN_CMS | KC_IN_DER | KC_OUT_BASE64 | KC_DETACHED_DATA),
            new KeyValuePair<string, int>("без DETACHED", KC_SIGN_CMS | KC_IN_BASE64 | KC_OUT_BASE64),
            new KeyValuePair<string, int>("выход DER", KC_SIGN_CMS | KC_IN_BASE64 | 0x400 | KC_DETACHED_DATA),
            new KeyValuePair<string, int>("вход DER, выход DER", KC_SIGN_CMS | KC_IN_DER | 0x400 | KC_DETACHED_DATA),
            new KeyValuePair<string, int>("DRAFT", 0x1 | KC_IN_BASE64 | KC_OUT_BASE64) };
        int baseF = KC_SIGN_CMS | KC_IN_BASE64 | KC_OUT_BASE64 | KC_DETACHED_DATA;
        for (int bit = 0x80000; bit <= 0x8000000; bit <<= 1) tries.Add(new KeyValuePair<string, int>("бит " + bit.ToString("X"), baseF | bit));
        tries.Add(new KeyValuePair<string, int>("малые данные", baseF | 0x40000000));
        tries.Add(new KeyValuePair<string, int>("вход файлом", baseF | KC_IN_FILE));
        tries.Add(new KeyValuePair<string, int>("SignHash", 0x20000000));
        foreach (var t in tries)
        {
            try
            {
                bool der = (t.Value & KC_IN_DER) != 0;
                byte[] input = der ? raw : b64;
                int inLen = der ? raw.Length : b64.Length - 1;
                int tv = t.Value;
                if ((tv & 0x40000000) != 0) { tv &= ~0x40000000; input = Z(Convert.ToBase64String(Encoding.ASCII.GetBytes("test"))); inLen = input.Length - 1; }
                if ((tv & KC_IN_FILE) != 0)
                {
                    string tmp = Path.Combine(Path.GetTempPath(), "kzep_in_" + Guid.NewGuid().ToString("N") + ".bin");
                    File.WriteAllBytes(tmp, raw); input = Z(tmp); inLen = input.Length - 1; tv &= ~KC_IN_BASE64;
                }
                if (tv == 0x20000000)
                {
                    byte[] h = new byte[4096]; int hl = h.Length;
                    uint hr = Fn<D_HashData>(9)(Z("Gost34311_2015_512"), KC_IN_BASE64 | KC_OUT_BASE64, b64, b64.Length - 1, h, ref hl);
                    uint hr2 = 0; int hl2 = 4096; byte[] h2 = new byte[4096];
                    if (hr != 0) hr2 = Fn<D_HashData>(9)(Z("Gost34311_95"), KC_IN_BASE64 | KC_OUT_BASE64, b64, b64.Length - 1, h2, ref hl2);
                    Trace("HashData 2015: rc " + hr + (hr != 0 ? " " + Err(hr) : " длина " + hl) + "; 95: rc " + hr2 + " длина " + hl2);
                    byte[] hh = hr == 0 ? h : h2; int hhl = hr == 0 ? hl : hl2;
                    byte[] so = new byte[65536]; int sl = so.Length;
                    uint sr = Fn<D_SignHash>(10)(Z(alias), KC_IN_BASE64 | KC_OUT_BASE64, hh, hhl, so, ref sl);
                    uint last2 = 0; try { last2 = Fn<D_LastErr>(17)(); } catch { }
                    Trace("SignHash: rc " + sr + (sr != 0 ? " " + Err(sr) : "") + ", длина " + sl + ", первый байт " + (sl > 0 && sl <= so.Length ? so[0].ToString() : "-") + ", LastError " + last2.ToString("X"));
                    continue;
                }
                int size = 50000 + 2 * inLen;
                byte[] o = new byte[size]; int l = size;
                uint rc;
                if (t.Key.EndsWith("NULL")) rc = Fn<D_SignDataP>(11)(Z(alias), tv, input, inLen, IntPtr.Zero, 0, o, ref l);
                else { byte[] none = Z(""); rc = Fn<D_SignData>(11)(Z(alias), tv, input, inLen, none, 0, o, ref l); }
                uint last = 0; try { last = Fn<D_LastErr>(17)(); } catch { }
                Trace("проба «" + t.Key + "» флаги " + t.Value.ToString("X") + ": rc " + rc + (rc != 0 ? " " + Err(rc) : "") + ", длина " + l + " из " + size + ", первый байт " + (l > 0 && l <= o.Length ? o[0].ToString() : "-") + ", LastError " + last.ToString("X"));
                if (rc == 0 && l > 0 && l < size && o[0] != 0)
                {
                    bool outDer = (t.Value & 0x400) != 0;
                    if (outDer || o[0] == 0x30) return Convert.ToBase64String(o, 0, l);
                    if ((t.Value & KC_DETACHED_DATA) != 0) return Encoding.ASCII.GetString(o, 0, l).TrimEnd((char)0).Trim();
                }
            }
            catch (Exception e) { Trace("проба «" + t.Key + "»: " + e.Message); }
        }
        return null;
    }

    static bool NoRoots(string e) { return e != null && e.ToUpperInvariant().Contains("8F00040"); }

    static string Sign(string alias, int flags, byte[] d64, out string error)
    {
        error = null;
        int size = d64.Length + 262144;
        byte[] o = new byte[size]; int l = size;
        byte[] none = new byte[16];
        uint rc = Fn<D_SignData>(11)(Z(alias), flags, d64, d64.Length - 1, none, 0, o, ref l);
        Trace("SignData флаги " + flags.ToString("X") + ", алиас " + (alias ?? "").Length + ", вход " + (d64.Length - 1) + ": rc " + rc + (rc != 0 ? " " + Err(rc) : "") + ", длина " + l + ", первый байт " + (l > 0 && l <= o.Length ? o[0].ToString() : "-"));
        LastDiag = "rc " + rc + ", длина " + l + ", первый байт " + (l > 0 && l <= o.Length ? o[0].ToString() : "-") + ", алиас " + (alias ?? "").Length + ", флаги " + flags.ToString("X");
        if (rc != 0) { error = Err(rc); return null; }
        // длину берём у Kalkan, а не до первого нуля; двоичный CMS (0x30) кодируем сами
        if (l > 0 && l <= o.Length)
        {
            if (o[0] == 0x30) return Convert.ToBase64String(o, 0, l);
            return Encoding.UTF8.GetString(o, 0, l).TrimEnd((char)0).Replace("\r", "").Replace("\n", "").Trim();
        }
        return Str(o, l).Replace("\r", "").Replace("\n", "").Trim();
    }
    static string LastDiag = "";

    static void LoadCerts(string set)
    {
        string certs = Path.Combine(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "certs"), set);
        if (!Directory.Exists(certs)) return;
        foreach (string f in OrderRootsFirst(Directory.GetFiles(certs, "*.cer")))
        {
            bool isRoot = Path.GetFileName(f).StartsWith("root", StringComparison.OrdinalIgnoreCase);
            uint lr = Fn<D_LoadFile>(4)(Z(f), isRoot ? KC_CERT_CA : KC_CERT_INTERMEDIATE);
            Trace("сертификат " + Path.GetFileName(f) + ": " + (lr == 0 ? "0" : Err(lr)));
        }
    }

    // ---------- окно ----------
    static int SignUi(string requestPath, string resultPath)
    {
        string req = File.ReadAllText(requestPath, Encoding.UTF8);
        var files = JsonStrings(req, "files");
        string title = JsonString(req, "title") ?? "Подписание ЭЦП";
        requestSigner = JsonString(req, "signer") ?? "";
        requestBin = (JsonString(req, "bin") ?? "").Trim();
        requestCaption = JsonString(req, "caption") ?? requestCaption;
        if (files.Count == 0) throw new Exception("В запросе нет файлов для подписи (поле files)");
        var data = new List<byte[]>();
        foreach (string f in files) data.Add(File.ReadAllBytes(f));

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        InitLib();
        Trace("kzep " + typeof(Kzep).Assembly.GetName().Version + ", окно подписи, файлов " + data.Count + ", движок " + (UseCom ? "KalkanCryptCOM" : "KalkanCrypt C"));
        var form = new SignForm(title, Storages(), data);
        Application.Run(form);
        R["ok"] = form.Signatures != null;
        if (form.Signatures == null) R["cancel"] = true;
        else
        {
            R["signatures"] = form.Signatures;
            if (form.TsaError != null) R["tsaError"] = form.TsaError;
        }
        R["log"] = Log;
        File.WriteAllText(resultPath, Json(R), new UTF8Encoding(false));
        return 0;
    }

    static readonly Color Brand = Color.FromArgb(1, 50, 114);

    class SignForm : Form
    {
        public List<string> Signatures;
        public string TsaError;
        readonly List<byte[]> data;
        readonly ComboBox storage = new ComboBox();
        readonly TextBox path = new TextBox(), password = new TextBox();
        readonly Button browse = new Button(), show = new Button(), sign = new Button(), cancel = new Button();
        readonly ListView list = new ListView();
        readonly Label info = new Label(), pathLabel = new Label();
        List<KeyItem> keys = new List<KeyItem>();

        const int L = 20, F = 140, W = 600;   // левый отступ, начало полей, ширина рабочей области

        public SignForm(string title, List<Storage> storages, List<byte[]> data)
        {
            this.data = data;
            Text = requestCaption;
            Font = new Font("Segoe UI", 10f);
            AutoScaleMode = AutoScaleMode.Font;
            FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.White;
            ClientSize = new Size(L * 2 + W, 470);
            try { Icon = new Icon(typeof(Kzep).Assembly.GetManifestResourceStream("kzep.ico")); } catch { }

            // шапка: знак (logo_white.png в ресурсах, если собран с ним) и что подписываем
            var head = new Panel { Dock = DockStyle.Top, Height = 64, BackColor = Brand };
            var logo = new PictureBox { Left = L, Top = 14, Width = 36, Height = 36, SizeMode = PictureBoxSizeMode.Zoom, BackColor = Brand };
            try { var st = typeof(Kzep).Assembly.GetManifestResourceStream("logo_white.png"); if (st != null) logo.Image = Image.FromStream(st); } catch { }
            int textLeft = logo.Image != null ? L + 48 : L;
            var caption = new Label { Text = "Подписание ЭЦП НУЦ РК", Left = textLeft, Top = 10, Width = W + L - textLeft, Height = 22, ForeColor = Color.White, BackColor = Brand, Font = new Font("Segoe UI Semibold", 11f) };
            var subject = new Label { Text = title, Left = textLeft, Top = 33, Width = W + L - textLeft, Height = 20, ForeColor = Color.FromArgb(205, 218, 238), BackColor = Brand, AutoEllipsis = true };
            head.Controls.AddRange(new Control[] { caption, subject });
            if (logo.Image != null) head.Controls.Add(logo);

            int y = 84, h = 28;
            var stLabel = Caption("Хранилище", y);
            storage.SetBounds(F, y, W + L - F, h); storage.DropDownStyle = ComboBoxStyle.DropDownList; storage.FlatStyle = FlatStyle.System;
            foreach (var s in storages) storage.Items.Add(s);
            storage.SelectedIndex = 0;
            storage.SelectedIndexChanged += (o, e) => UpdateStorage();

            y += 40;
            pathLabel.Text = "Файл ключа"; pathLabel.SetBounds(L, y + 4, F - L - 8, h);
            path.SetBounds(F, y + 1, W + L - F - 104, h);
            Plain(browse, "Обзор…"); browse.SetBounds(W + L - 96, y, 96, h + 2); browse.Click += (o, e) => Browse();

            y += 40;
            var pwLabel = Caption("Пароль", y);
            password.SetBounds(F, y + 1, W + L - F - 160, h); password.UseSystemPasswordChar = true;
            password.KeyDown += (o, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; ShowKeys(); } };
            Plain(show, "Показать ключи"); show.SetBounds(W + L - 152, y, 152, h + 2); show.Click += (o, e) => ShowKeys();

            y += 48;
            list.SetBounds(L, y, W, 150); list.View = View.Details; list.FullRowSelect = true; list.MultiSelect = false; list.HideSelection = false;
            list.HeaderStyle = ColumnHeaderStyle.Nonclickable; list.ShowItemToolTips = true; list.BorderStyle = BorderStyle.FixedSingle;
            list.Columns.Add("Владелец ключа", 330); list.Columns.Add("Роль", 150); list.Columns.Add("Действует до", 112);
            list.SelectedIndexChanged += (o, e) => UpdateInfo();
            list.DoubleClick += (o, e) => { if (sign.Enabled) DoSign(); };

            y += 158;
            info.SetBounds(L, y, W, 44); info.ForeColor = Color.FromArgb(80, 80, 80);

            Plain(cancel, "Отмена"); cancel.SetBounds(W + L - 110, 420, 110, 34); cancel.Click += (o, e) => Close();
            sign.Text = "Подписать"; sign.SetBounds(W + L - 110 - 10 - 140, 420, 140, 34);
            sign.FlatStyle = FlatStyle.Flat; sign.FlatAppearance.BorderSize = 0; sign.BackColor = Brand; sign.ForeColor = Color.White;
            sign.Font = new Font("Segoe UI Semibold", 10f); sign.Cursor = Cursors.Hand;
            sign.EnabledChanged += (o, e) => { sign.BackColor = sign.Enabled ? Brand : Color.FromArgb(160, 172, 196); };
            sign.Enabled = false; sign.Click += (o, e) => DoSign();
            CancelButton = cancel;

            Controls.AddRange(new Control[] { stLabel, storage, pathLabel, path, browse, pwLabel, password, show, list, info, sign, cancel, head });
            UpdateStorage();
            Shown += (o, e) => { Activate(); (path.Visible ? (Control)browse : password).Focus(); };
        }

        Label Caption(string text, int y)
        {
            return new Label { Text = text, Left = L, Top = y + 4, Width = F - L - 8, Height = 24 };
        }

        static void Plain(Button b, string text)
        {
            b.Text = text; b.FlatStyle = FlatStyle.System; b.BackColor = SystemColors.Control; b.UseVisualStyleBackColor = true;
        }

        Storage Current { get { return (Storage)storage.SelectedItem; } }

        void UpdateStorage()
        {
            bool file = Current.Type == KCST_PKCS12;
            pathLabel.Visible = path.Visible = browse.Visible = file;
            list.Items.Clear(); keys.Clear(); sign.Enabled = false; Say(null, false);
        }

        void Say(string text, bool error)
        {
            info.Text = text ?? "";
            info.ForeColor = error ? Color.Firebrick : Color.FromArgb(70, 70, 70);
        }

        void Browse()
        {
            using (var d = new OpenFileDialog())
            {
                d.Title = "Файл ключа ЭЦП";
                d.Filter = "Ключ ЭЦП (*.p12;*.pfx)|*.p12;*.pfx|Все файлы (*.*)|*.*";
                d.CheckFileExists = true; d.RestoreDirectory = true; d.AutoUpgradeEnabled = true;
                string last = null;
                try { using (var rk = Registry.CurrentUser.OpenSubKey(REG_KEY)) if (rk != null) last = rk.GetValue("LastDir") as string; } catch { }
                if (!string.IsNullOrEmpty(last) && Directory.Exists(last)) d.InitialDirectory = last;
                else d.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                if (d.ShowDialog(this) != DialogResult.OK) return;
                path.Text = d.FileName;
                try { using (var rk = Registry.CurrentUser.CreateSubKey(REG_KEY)) rk.SetValue("LastDir", Path.GetDirectoryName(d.FileName)); } catch { }
                password.Focus();
            }
        }

        void ShowKeys()
        {
            list.Items.Clear(); keys.Clear(); sign.Enabled = false; Say(null, false);
            if (Current.Type == KCST_PKCS12 && !File.Exists(path.Text)) { Say("Укажите файл ключа кнопкой «Обзор».", true); return; }
            if (password.Text.Length == 0) { Say("Введите пароль ключа.", true); password.Focus(); return; }
            try
            {
                Cursor = Cursors.WaitCursor;
                keys = UseCom ? LoadKeysCom(Current, Current.Type == KCST_PKCS12 ? path.Text : Current.Token, password.Text)
                    : LoadKeys(Current, Current.Type == KCST_PKCS12 ? path.Text : Current.Token, password.Text);
            }
            catch (Exception e) { Say(e.Message.Split('\n')[0], true); return; }
            finally { Cursor = Cursors.Default; }
            foreach (var k in keys)
            {
                var it = new ListViewItem(new[] { k.Fio, k.Role, k.Until });
                it.ToolTipText = (k.Org.Length > 0 ? k.Org + ", " : "") + (k.Bin.Length > 0 ? "БИН " + k.Bin : "ИИН " + k.Iin);
                if (k.Problem != null) it.ForeColor = Color.Gray;
                list.Items.Add(it);
            }
            int good = keys.FindIndex(k => k.Problem == null);
            list.Items[good >= 0 ? good : 0].Selected = true;
            list.Focus();
            UpdateInfo();
        }

        KeyItem Selected { get { return list.SelectedIndices.Count == 0 ? null : keys[list.SelectedIndices[0]]; } }

        void UpdateInfo()
        {
            var k = Selected;
            sign.Enabled = k != null && k.Problem == null;
            if (k == null) { Say(null, false); return; }
            if (k.Problem != null) { Say("Этим ключом подписать нельзя: " + k.Problem + ". Нужен ключ организации с БИН " + requestBin + ".", true); return; }
            string text = "Подпись от имени: " + k.Fio + ", " + k.Org + " (БИН " + k.Bin + "), " + k.Role;
            if (requestSigner.Length > 0 && !SameName(k.Fio, requestSigner)) { Say(text + "\nКлюч выдан не тому, кто должен подписать (" + requestSigner + ").", true); return; }
            Say(text, false);
        }

        void DoSign()
        {
            var k = Selected;
            if (k == null || k.Problem != null) return;
            try
            {
                Cursor = Cursors.WaitCursor; Enabled = false;
                var sigs = new List<string>();
                TsaError = UseCom ? SignAllCom(k, data, sigs) : SignAll(k, data, sigs);
                Signatures = sigs;
            }
            catch (Exception e) { Enabled = true; Cursor = Cursors.Default; Say(e.Message, true); return; }
            password.Text = "";
            Close();
        }
    }

    // фамилия и имя из ключа должны быть в ФИО исполнителя, регистр и йо не важны, чтобы не подписали чужим ключом
    static bool SameName(string keyFio, string user)
    {
        Func<string, string> n = s => s.ToUpperInvariant().Replace('Ё', 'Е');
        string u = n(user);
        string[] parts = n(keyFio).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        int hit = 0;
        for (int i = 0; i < parts.Length && i < 2; i++) if (u.Contains(parts[i])) hit++;
        return parts.Length > 0 && hit == Math.Min(2, parts.Length);
    }

    // ---------- простой разбор JSON, библиотеку ради трех полей не тащим ----------
    static string JsonString(string json, string name)
    {
        int i = json.IndexOf("\"" + name + "\"");
        if (i < 0) return null;
        i = json.IndexOf(':', i); if (i < 0) return null;
        i = json.IndexOf('"', i); if (i < 0) return null;
        return ReadJsonString(json, ref i);
    }

    static List<string> JsonStrings(string json, string name)
    {
        var r = new List<string>();
        int i = json.IndexOf("\"" + name + "\"");
        if (i < 0) return r;
        i = json.IndexOf('[', i); int end = json.IndexOf(']', i);
        while (true)
        {
            i = json.IndexOf('"', i);
            if (i < 0 || i > end) break;
            r.Add(ReadJsonString(json, ref i));
            end = json.IndexOf(']', i);
        }
        return r;
    }

    static string ReadJsonString(string s, ref int i)
    {
        var sb = new StringBuilder(); i++;
        while (i < s.Length && s[i] != '"')
        {
            if (s[i] == '\\' && i + 1 < s.Length)
            {
                i++;
                char c = s[i];
                if (c == 'n') sb.Append('\n'); else if (c == 't') sb.Append('\t'); else if (c == 'r') sb.Append('\r');
                else if (c == 'u' && i + 4 < s.Length) { sb.Append((char)Convert.ToInt32(s.Substring(i + 1, 4), 16)); i += 4; }
                else sb.Append(c);
            }
            else sb.Append(s[i]);
            i++;
        }
        i++;
        return sb.ToString();
    }
}
