// Подпись через KalkanCryptCOM 3.0.3.1 (SDK НУЦ): умеет ГОСТ 2015 (GOST512), старая KalkanCrypt 2.0.0.3 нет.
// Объект COM берётся без реестра: KalkanCryptCOM.dll рядом с exe, класс описан в манифесте kzep.manifest.
// Проверка подписей (verify-cms) остаётся на старой библиотеке, там всё работает.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using KalkanCryptCOMLib;

static partial class Kzep
{
    static IKalkanCryptCOM com;

    static string ComDllPath { get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "KalkanCryptCOM.dll"); } }
    static bool UseCom { get { return File.Exists(ComDllPath); } }

    static IKalkanCryptCOM Com()
    {
        if (com != null) return com;
        var c = (IKalkanCryptCOM)new KalkanCryptCOM();
        c.Init();
        string ver = "";
        try { ver = System.Diagnostics.FileVersionInfo.GetVersionInfo(ComDllPath).FileVersion; } catch { }
        Trace("KalkanCryptCOM " + ver + " из " + ComDllPath + ": Init " + ComErr(c));
        c.TSASetUrl(TSA_URL);
        // корневые НУЦ до ключа, по паре под алгоритм
        foreach (string set in new[] { "gost", "rsa" })
        {
            string certs = Path.Combine(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "certs"), set);
            if (!Directory.Exists(certs)) continue;
            foreach (string f in OrderRootsFirst(Directory.GetFiles(certs, "*.cer")))
            {
                bool isRoot = Path.GetFileName(f).StartsWith("root", StringComparison.OrdinalIgnoreCase);
                c.X509LoadCertificateFromFile(f, isRoot ? KC_CERT_CA : KC_CERT_INTERMEDIATE);
                Trace("COM сертификат " + Path.GetFileName(f) + ": " + ComErr(c));
            }
        }
        com = c;
        return com;
    }

    static string ComErr() { return ComErr(com); }
    static string ComErr(IKalkanCryptCOM c)
    {
        string text; uint rc = c.GetLastError(out text);
        return rc == 0 ? "0" : "0x" + rc.ToString("X8") + " " + (text ?? "").Trim();
    }
    static uint ComCode(IKalkanCryptCOM c, out string text)
    {
        uint rc = c.GetLastError(out text);
        text = rc == 0 ? "" : "0x" + rc.ToString("X8") + " " + (text ?? "").Trim();
        return rc;
    }

    static List<KeyItem> LoadKeysCom(Storage st, string container, string password)
    {
        var c = Com();
        c.LoadKeyStore(st.Type, password, container ?? "", " ");
        string err; uint rc = ComCode(c, out err);
        Trace("COM LoadKeyStore тип " + st.Type + ", файл " + Path.GetFileName(container ?? "") + ": " + (rc == 0 ? "0" : err));
        if (rc != 0) throw new Exception(KeyStoreError(rc, err));

        var aliases = new List<string>();
        try
        {
            string list; int n;
            c.GetCertAliases(out list, out n);
            if (!string.IsNullOrEmpty(list))
                foreach (string s in list.Split(new[] { ';', '\n' }, StringSplitOptions.RemoveEmptyEntries)) aliases.Add(s.Trim());
        }
        catch (Exception e) { Trace("GetCertAliases: " + e.Message); }
        Trace("COM алиасов: " + aliases.Count);
        // у файла p12 список алиасов приходит мусором, пустой алиас = единственный ключ
        aliases.Add("");

        var keys = new List<KeyItem>();
        foreach (string al in aliases)
        {
            if (al.Length == 0 && keys.Count > 0) break;
            string pem;
            c.X509ExportCertificateFromStore(al, KC_CERT_PEM, out pem);
            rc = ComCode(c, out err);
            if (rc != 0 || string.IsNullOrEmpty(pem)) { Trace("COM ExportCertificate «" + al + "»: " + err); continue; }
            keys.Add(Describe(al, ToPemBytes(Encoding.ASCII.GetBytes(pem))));
        }
        if (keys.Count == 0) throw new Exception("В хранилище нет ключей для подписи.");
        return keys;
    }

    static string KeyStoreError(uint rc, string text)
    {
        string low = (text ?? "").ToLowerInvariant();
        if (low.Contains("password") || low.Contains("парол") || (rc & 0xFFF) == 0x9) return "Неверный пароль, или это не файл ключа НУЦ РК.\n\n" + text;
        return "Ключ не открылся.\n\n" + text;
    }

    // detached CMS в base64, сначала с меткой времени НУЦ, если TSA не отвечает - без неё
    static string SignAllCom(KeyItem k, List<byte[]> data, List<string> sigs)
    {
        var c = Com();
        string tsaError = null;
        int flags = KC_SIGN_CMS | KC_IN_BASE64 | KC_OUT_BASE64 | KC_DETACHED_DATA | KC_WITH_CERT;
        foreach (byte[] d in data)
        {
            string b64 = Convert.ToBase64String(d);
            string s = null, err = "";
            if (tsaError == null)
            {
                s = SignCom(c, k.Alias, flags | KC_WITH_TIMESTAMP, b64, out err);
                if (s == null) { tsaError = err; Trace("с меткой времени: " + err); }
            }
            if (s == null) s = SignCom(c, k.Alias, flags, b64, out err);
            if (s == null) throw new Exception("Подпись не создана: " + err);
            sigs.Add(s);
        }
        return tsaError;
    }

    static string SignCom(IKalkanCryptCOM c, string alias, int flags, string b64, out string err)
    {
        string outSign = "";
        c.SignData(alias ?? "", flags, b64, ref outSign);
        uint rc = ComCode(c, out err);
        string s = (outSign ?? "").Replace("\r", "").Replace("\n", "").Trim();
        Trace("COM SignData флаги " + flags.ToString("X") + ", алиас " + (alias ?? "").Length + ", вход " + b64.Length + ": " + (rc == 0 ? "0" : err) + ", длина " + s.Length);
        if (rc != 0) return null;
        if (s.Length < 300) { err = "Kalkan вернул пустую подпись"; return null; }
        return s;
    }
}
