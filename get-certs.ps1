# Скачивает корневые и промежуточные сертификаты НУЦ РК с pki.gov.kz в папку certs рядом со скриптом.
# Сертификаты не лежат в репозитории: их публикует НУЦ РК, берите свежие с официального сайта.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$root = Join-Path $PSScriptRoot 'certs'
$files = @{
    'gost' = @('root_gost_2022.cer', 'nca_gost_2022.cer')
    'rsa'  = @('root_rsa_2020.cer', 'nca_rsa_2022.cer')
}
foreach ($set in $files.Keys) {
    $dir = Join-Path $root $set
    New-Item -ItemType Directory -Force $dir | Out-Null
    foreach ($f in $files[$set]) {
        $out = Join-Path $dir $f
        Invoke-WebRequest -UseBasicParsing "https://pki.gov.kz/cert/$f" -OutFile $out
        $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $out
        '{0}\{1}: {2}, до {3:dd.MM.yyyy}' -f $set, $f, $c.Subject, $c.NotAfter
    }
}
